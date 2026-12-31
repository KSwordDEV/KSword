#include "SystemTimePage.h"
#include "../../UI/AsyncOperation.h"
#include "../../UI/InlineProgressStrip.h"
#include "../../UI/InlineProgressRun.h"
#include <QPointer>
#include "../../UI/PrimaryPageStyle.h"
#include "../../UI/ParameterWorkspace.h"
#include "../../UI/ParameterForm.h"
#include "../../UI/ToolbarMetrics.h"

#include "../../ArkDriverClient/ArkDriverClient.h"
#include "../../Internationalization/LanguageManager.h"
#include "../../theme.h"

#include <QCheckBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QEvent>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHideEvent>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QProcess>
#include <QPushButton>
#include <QRadioButton>
#include <QShowEvent>
#include <QSpinBox>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <limits>

namespace
{
    enum class SystemTimeBodyText
    {
        Warning, Persistence, Backend, Hyperv, HypervDescription, Hal, HalDescription,
        Scheme, Compat, CompatDescription, Guarded, GuardedDescription, Control,
        SpeedUp, SlowDown, Factor, Acknowledge, Refresh, TimeSync, Apply, Reset,
        Status, Clock, CurrentMode, Operation,
        // 以下为分区说明与字段说明行，顺序必须与 kSystemTimeBody 末尾的新增条目一致。
        BackendNote, SchemeNote, ControlNote, SpeedUpHelp, SlowDownHelp, FactorHelp, AcknowledgeHelp
    };
    struct SystemTimeBodyEntry
    {
        const char* target;
        const char* source;
        bool mnemonic;
    };
    // Keep the original source text on controls; the cold projection uses the
    // same definitions through the existing compatibility translation path.
    constexpr SystemTimeBodyEntry kSystemTimeBody[] = {
        {"ks_system_time_warning", "⚠ 系统全局变速会接管内核性能计数器；Hyper-V 后端还会改写"
                "当前 Windows 分区的共享 QPC 倍率与偏置。它可能导致动画、超时、"
                "音视频、网络协议、游戏和安全软件异常，"
                "严重时会造成冻结或蓝屏。请先保存工作，强烈建议仅在虚拟机中使用。", false},
        {"ks_system_time_persistence", "关闭页面不会自动恢复速度；请使用“恢复 1x”。"
                "恢复 1x 会保留连续计数接管以避免回跳；驱动卸载时才恢复原始路径。", false},
        {"ks_system_time_backend", "计时后端", false},
        {"ks_system_time_hyperv", "Hyper-V 共享 QPC（推荐）", true},
        {"ks_system_time_hyperv_description", "要求 Microsoft Hyper-V 与共享 QPC 页均可用。用户态通过共享页变速，"
                "内核态通过 HAL 计数器钩子同步；任一校验失败都不会静默切到其它后端。", false},
        {"ks_system_time_hal", "HAL 兼容后端（显式回退）", true},
        {"ks_system_time_hal_description", "保留原有实现：关闭用户态快速旁路，使用户态和内核态都进入 HAL 计数器钩子。"
                "仅在你明确选择后启用，不会由 Hyper-V 后端自动降级。", false},
        {"ks_system_time_scheme", "实现模式", false},
        {"ks_system_time_compat", "兼容模式（默认）", true},
        {"ks_system_time_compat_description", "使用基于系统版本特征的 HAL 计数器函数指针接管路径，"
                "兼容性最高；仍保留 KSword 的恢复与冲突监控。", false},
        {"ks_system_time_guarded", "安全模式（即使安全一些但是仍然可能导致严重后果）", true},
        {"ks_system_time_guarded_description", "使用相同接管原理，但在写入前额外验证描述符、函数槽和处理器表；"
                "校验不通过时拒绝启用。该模式只能降低部分风险，仍可能冻结或蓝屏。", false},
        {"ks_system_time_control", "计时倍率", false},
        {"ks_system_time_speed_up", "加速 N 倍", true},
        {"ks_system_time_slow_down", "减速到 1/N", true},
        {"ks_system_time_factor_label", "倍率", false},
        {"ks_system_time_acknowledge", "我已保存工作，并理解该功能可能使系统不稳定", true},
        {"ks_system_time_refresh", "刷新状态", true},
        {"ks_system_time_time_sync", "从时间服务器更新时间", true},
        {"ks_system_time_apply", "应用变速", true},
        {"ks_system_time_reset", "恢复 1x", true},
        {"ks_system_time_status", "当前状态", false},
        {"ks_system_time_clock", "校准后时间：等待倍率状态", false},
        {"ks_system_time_current_mode", "当前：等待查询", false},
        {"ks_system_time_operation", "尚未查询 R0 状态", false},
        // 分区说明：写明每个分区决定什么，以及何时不能更改。
        // 驱动接管后 STATE_ACTIVE 一直置位（恢复 1x 也保留接管），驱动卸载才清除，
        // 期间后端与模式单选保持禁用，说明里写明“驱动卸载前”。
        {"ks_system_time_backend_note", "决定变速写入的位置；应用变速后，驱动卸载前不能更换", false},
        {"ks_system_time_scheme_note", "决定定位 HAL 计数器的方式；应用变速后，驱动卸载前不能更换", false},
        {"ks_system_time_control_note", "选择方向与倍数，点击“应用变速”后才生效", false},
        // 字段说明行：方向、倍率单位与取值范围、风险确认的作用。
        {"ks_system_time_speed_up_help", "系统计时以 N 倍速度前进", false},
        {"ks_system_time_slow_down_help", "系统计时以 1/N 速度前进", false},
        {"ks_system_time_factor_help", "即上面的 N，整数 2 到 64，默认 2", false},
        {"ks_system_time_acknowledge_help", "勾选后才能应用变速；恢复 1x 不需要勾选", false}
    };
    const SystemTimeBodyEntry& systemTimeBodyEntry(SystemTimeBodyText id)
    {
        return kSystemTimeBody[static_cast<int>(id)];
    }
    QString systemTimeBodySource(SystemTimeBodyText id)
    {
        return QString::fromUtf8(systemTimeBodyEntry(id).source);
    }
    QString systemTimeBodyTarget(SystemTimeBodyText id)
    {
        return QString::fromLatin1(systemTimeBodyEntry(id).target);
    }
    // tagSystemTimeLabel：
    // - 作用：给标签设置稳定 objectName，使全局搜索仍能定位到原文字；
    // - 调用方式：分区说明、字段标签或字段说明行创建后立即调用；
    // - 传入：label 为目标标签（可为空，空时跳过）；id 为该标签文字的编号；
    // - 传出：无。
    void tagSystemTimeLabel(QLabel* label, const SystemTimeBodyText id)
    {
        if (label != nullptr)
        {
            label->setObjectName(systemTimeBodyTarget(id));
        }
    }
    // tagSystemTimeHelp：
    // - 作用：把原独立说明标签的 objectName 移到字段说明行上；
    // - 调用方式：addField/addWideField 之后立即调用；
    // - 传入：row 为行句柄（可为空）；helpId 为说明行文字编号；
    // - 传出：无。
    void tagSystemTimeHelp(ks::ui::ParameterFieldRow* row, const SystemTimeBodyText helpId)
    {
        if (row != nullptr)
        {
            tagSystemTimeLabel(row->helpLabel(), helpId);
        }
    }
    QString originalSpeedText()
    {
        return ks::i18n::sourceText(QStringLiteral("原始速度 1x"));
    }
    QString calibratedClockText(qint64 epochMs, const QString& calibrationMode)
    {
        const QString time = QDateTime::fromMSecsSinceEpoch(epochMs)
            .toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"));
        return ks::i18n::sourceText(QStringLiteral("校准后时间：%1（按当前 %2 校准）"))
            .arg(time, calibrationMode);
    }

    constexpr int kStatusRefreshIntervalMs = 2000;
    constexpr int kClockRefreshIntervalMs = 250;
    constexpr int kTimeSyncTimeoutMs = 15000;

    // addressText：把 R0 诊断地址转换为固定宽度十六进制文本。
    QString addressText(const unsigned long long address)
    {
        return address == 0ULL
            ? ks::i18n::sourceText(QStringLiteral("不可用"))
            : QStringLiteral("0x%1")
                .arg(address, 16, 16, QLatin1Char('0'))
                .toUpper();
    }

    // hexValueText：显示允许为零的 Hyper-V 锁、倍率或偏置值。
    QString hexValueText(const unsigned long long value)
    {
        return QStringLiteral("0x%1")
            .arg(value, 16, 16, QLatin1Char('0'))
            .toUpper();
    }
    // operationStatusText：把稳定协议状态码转换为场景化错误提示。
    QString operationStatusText(
        const unsigned long status,
        const long lastStatus)
    {
        QString reason;
        switch (status)
        {
        case KSWORD_ARK_SYSTEM_TIME_STATUS_OK:
            reason = QStringLiteral("操作成功");
            break;
        case KSWORD_ARK_SYSTEM_TIME_STATUS_CONFIRMATION_REQUIRED:
            reason = QStringLiteral("安全策略要求重新确认");
            break;
        case KSWORD_ARK_SYSTEM_TIME_STATUS_UNSUPPORTED_BUILD:
        case KSWORD_ARK_SYSTEM_TIME_STATUS_RESOLVE_FAILED:
            reason = QStringLiteral("当前 Windows 构建无法安全解析计时器");
            break;
        case KSWORD_ARK_SYSTEM_TIME_STATUS_PATCH_FAILED:
            reason = QStringLiteral("计时器接管失败，已回滚");
            break;
        case KSWORD_ARK_SYSTEM_TIME_STATUS_CONFLICT:
            reason = QStringLiteral("检测到其它计时器钩子，已失败关闭");
            break;
        case KSWORD_ARK_SYSTEM_TIME_STATUS_STALE_GENERATION:
            reason = QStringLiteral("状态已被其它控制者更新，请刷新后重试");
            break;
        case KSWORD_ARK_SYSTEM_TIME_STATUS_HYPERV_NOT_PRESENT:
            reason = QStringLiteral("未检测到 Microsoft Hyper-V，未启用变速");
            break;
        case KSWORD_ARK_SYSTEM_TIME_STATUS_HYPERV_PAGE_UNAVAILABLE:
            reason = QStringLiteral("Hyper-V 共享 QPC 页不可用，未启用变速");
            break;
        case KSWORD_ARK_SYSTEM_TIME_STATUS_HYPERV_VALIDATION_FAILED:
            reason = QStringLiteral("Hyper-V 共享 QPC 页校验冲突，已失败关闭");
            break;
        case KSWORD_ARK_SYSTEM_TIME_STATUS_HYPERV_WRITE_FAILED:
            reason = QStringLiteral("Hyper-V 共享 QPC 页写入失败，已回滚");
            break;
        case KSWORD_ARK_SYSTEM_TIME_STATUS_INVALID_REQUEST:
            reason = QStringLiteral("倍率或控制参数无效");
            break;
        default:
            reason = QStringLiteral("系统变速状态不可用");
            break;
        }
        return ks::i18n::sourceText(QStringLiteral("%1；NTSTATUS=0x%2"))
            .arg(ks::i18n::sourceText(reason))
            .arg(
                static_cast<unsigned long>(lastStatus),
                8,
                16,
                QLatin1Char('0'))
            .toUpper();
    }

    // showOpaqueMessage：为高风险页面的消息框显式设置不透明主题背景。
    void showOpaqueMessage(
        QWidget* parent,
        const QMessageBox::Icon icon,
        const QString& title,
        const QString& text)
    {
        QMessageBox messageBox(parent);
        messageBox.setObjectName(
            QStringLiteral("ksSystemTimeMessageBox"));
        messageBox.setStyleSheet(
            KswordTheme::OpaqueDialogStyle(
                messageBox.objectName()));
        messageBox.setIcon(icon);
        messageBox.setWindowTitle(title);
        messageBox.setText(text);
        messageBox.setStandardButtons(QMessageBox::Ok);
        messageBox.exec();
    }
}

namespace ks::misc
{
    QVector<ks::ui::PageSearchBodyText> SystemTimePage::coldSearchBody()
    {
        QVector<ks::ui::PageSearchBodyText> body;
        body.reserve(32);
        const auto text = [](SystemTimeBodyText id)
        {
            return ks::i18n::sourceText(systemTimeBodySource(id));
        };
        const auto append = [&body, &text](SystemTimeBodyText id, const QStringList& groups = {})
        {
            body.append({text(id), systemTimeBodyTarget(id), groups, systemTimeBodyEntry(id).mnemonic});
        };
        append(SystemTimeBodyText::Warning);
        append(SystemTimeBodyText::Persistence);
        // ParameterColumns reparents the original three sections, then the
        // fixed actions and result-side controls follow in QObject order.
        // 每个分区先登记标题，再按页面阅读顺序登记分区说明、字段与字段说明行。
        append(SystemTimeBodyText::Backend);
        const QStringList backend{text(SystemTimeBodyText::Backend)};
        for (const auto id : {SystemTimeBodyText::BackendNote,
            SystemTimeBodyText::Hyperv, SystemTimeBodyText::HypervDescription,
            SystemTimeBodyText::Hal, SystemTimeBodyText::HalDescription}) append(id, backend);
        append(SystemTimeBodyText::Scheme);
        const QStringList scheme{text(SystemTimeBodyText::Scheme)};
        for (const auto id : {SystemTimeBodyText::SchemeNote,
            SystemTimeBodyText::Compat, SystemTimeBodyText::CompatDescription,
            SystemTimeBodyText::Guarded, SystemTimeBodyText::GuardedDescription}) append(id, scheme);
        append(SystemTimeBodyText::Control);
        const QStringList control{text(SystemTimeBodyText::Control)};
        for (const auto id : {SystemTimeBodyText::ControlNote,
            SystemTimeBodyText::SpeedUp, SystemTimeBodyText::SpeedUpHelp,
            SystemTimeBodyText::SlowDown, SystemTimeBodyText::SlowDownHelp,
            SystemTimeBodyText::Factor, SystemTimeBodyText::FactorHelp,
            SystemTimeBodyText::Acknowledge, SystemTimeBodyText::AcknowledgeHelp}) append(id, control);
        append(SystemTimeBodyText::Apply);
        append(SystemTimeBodyText::Reset);
        append(SystemTimeBodyText::Refresh);
        append(SystemTimeBodyText::TimeSync);
        append(SystemTimeBodyText::Status);
        const QStringList status{text(SystemTimeBodyText::Status)};
        // The real constructor replaces the waiting caption via its original
        // resetCalibratedClock path. Capture a fresh wall-clock value here;
        // an independently later constructor has its own original clock anchor.
        body.append({calibratedClockText(QDateTime::currentMSecsSinceEpoch(), originalSpeedText()),
            systemTimeBodyTarget(SystemTimeBodyText::Clock), status, false});
        append(SystemTimeBodyText::CurrentMode, status);
        append(SystemTimeBodyText::Operation, status);
        return body;
    }

    SystemTimePage::SystemTimePage(QWidget* parent)
        : QWidget(parent)
    {
        m_statusOperation = new ks::ui::AsyncOperation(this);
        m_controlOperation = new ks::ui::AsyncOperation(this);
        initializeUi();
        initializeConnections();
        m_statusOperation->setStateChangedCallback([this]() {
            if (m_statusPending && !m_statusOperation->isInFlight())
            {
                m_statusPending = false;
                // 状态读取没有回执就结束：收起状态读取的进度行。
                ks::ui::FinishInlineProgressOwner(m_progressStrip, QStringLiteral("time_status"));
                setBusy(false);
                showAsyncFailure();
            }
        });
        m_controlOperation->setStateChangedCallback([this]() {
            if (m_controlPending && !m_controlOperation->isInFlight())
            {
                m_controlPending = false;
                // 控制事务没有回执就结束：收起控制事务的进度行。
                ks::ui::FinishInlineProgressOwner(m_progressStrip, QStringLiteral("time_control"));
                setBusy(false);
                showAsyncFailure();
            }
        });
    }

    SystemTimePage::~SystemTimePage()
    {
        m_statusOperation->close();
        m_controlOperation->close();
    }

    void SystemTimePage::showEvent(QShowEvent* event)
    {
        QWidget::showEvent(event);
        // 只有首次显示的状态读取显示进度行；之后的重新显示与定时轮询保持安静。
        const bool firstStatusRead = !m_initialStatusShown;
        m_initialStatusShown = true;
        refreshStatus(firstStatusRead);
        m_refreshTimer->start();
        updateCalibratedTimeDisplay();
        m_clockTimer->start();
    }

    void SystemTimePage::hideEvent(QHideEvent* event)
    {
        m_refreshTimer->stop();
        m_clockTimer->stop();
        QWidget::hideEvent(event);
    }

    void SystemTimePage::changeEvent(QEvent* event)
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
    // - 处理：下发永久警告横幅样式，构造期与主题切换后走同一条路径；
    // - 返回：无，横幅尚未创建时静默跳过。
    void SystemTimePage::applyWarningBannerStyle()
    {
        if (m_warningLabel == nullptr)
        {
            return;
        }
        m_warningLabel->setStyleSheet(
            QStringLiteral(
                "QLabel{padding:10px;border:1px solid %1;border-radius:5px;"
                "background:%2;color:%3;font-weight:600;}")
                .arg(KswordTheme::WarningHex())
                .arg(KswordTheme::ThemeColorName(
                    KswordTheme::WarningBackgroundColor()))
                .arg(KswordTheme::TextPrimaryHex()));
    }

    void SystemTimePage::initializeUi()
    {
        auto* rootLayout = new QVBoxLayout(this);
        ks::ui::StyleWorkspacePage(this, 0);
        rootLayout->setSpacing(10);

        // 风险说明保留独立 16px 留白，工作区不再叠加外层边距。
        auto* introduction = new QWidget(this); // 固定说明区不随参数滚走。
        auto* introductionLayout = new QVBoxLayout(introduction);
        introductionLayout->setContentsMargins(16, 16, 16, 0);
        introductionLayout->setSpacing(8);
        rootLayout->addWidget(introduction);

        // 永久警告不随确认消失，确保活动状态下始终能看到风险边界。
        m_warningLabel = new QLabel(
            systemTimeBodySource(SystemTimeBodyText::Warning),
            this);
        m_warningLabel->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Warning));
        m_warningLabel->setWordWrap(true);
        applyWarningBannerStyle();
        introductionLayout->addWidget(m_warningLabel);

        m_persistenceLabel = new QLabel(
            systemTimeBodySource(SystemTimeBodyText::Persistence),
            this);
        m_persistenceLabel->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Persistence));
        m_persistenceLabel->setWordWrap(true);
        m_persistenceLabel->setStyleSheet(
            QStringLiteral("color:%1;")
                .arg(KswordTheme::TextSecondaryHex()));
        introductionLayout->addWidget(m_persistenceLabel);

        // 后端与倍率独立滚动；状态和固定恢复按钮不随参数滚走。
        auto* workspace = new ks::ui::ParameterWorkspace(this, 500);
        workspace->useWideParameterLayout(62);
        rootLayout->addWidget(workspace, 1);

        // 后端组要求用户明确选择 Hyper-V 共享页或原 HAL 兼容路径。
        auto* backendGroup = new QGroupBox(
            systemTimeBodySource(SystemTimeBodyText::Backend),
            this);
        backendGroup->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Backend));
        auto* backendLayout = new QVBoxLayout(backendGroup);
        // 后端、实现模式和倍率保留原分区，标题使用中性层次而非整块强调。
        ks::ui::StylePrimaryGroup(backendGroup);
        // 分区说明插在标题下方；随后的字段表单负责单选项与说明行的排版。
        tagSystemTimeLabel(
            ks::ui::SetParameterSectionDescription(
                backendGroup, systemTimeBodySource(SystemTimeBodyText::BackendNote)),
            SystemTimeBodyText::BackendNote);
        auto* backendForm = new ks::ui::ParameterForm(backendGroup); // 后端单选与说明行的表单。
        backendLayout->addWidget(backendForm);
        // 两个单选同属一个表单父控件，仍然互斥；原说明文字改为各自的说明行。
        m_hypervBackendRadio = new QRadioButton(
            systemTimeBodySource(SystemTimeBodyText::Hyperv),
            backendForm);
        m_hypervBackendRadio->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Hyperv));
        m_hypervBackendRadio->setToolTip(
            QStringLiteral(
                "保留用户态 QPC 快速路径，接管 Hyper-V 共享倍率与偏置，并同步内核 HAL 计数器"));
        tagSystemTimeHelp(
            backendForm->addWideField(
                m_hypervBackendRadio,
                systemTimeBodySource(SystemTimeBodyText::HypervDescription)),
            SystemTimeBodyText::HypervDescription);
        m_halBackendRadio = new QRadioButton(
            systemTimeBodySource(SystemTimeBodyText::Hal),
            backendForm);
        m_halBackendRadio->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Hal));
        m_halBackendRadio->setToolTip(
            QStringLiteral(
                "关闭用户态 QPC 快速旁路，并使用原有 HAL 计数器接管路径"));
        tagSystemTimeHelp(
            backendForm->addWideField(
                m_halBackendRadio,
                systemTimeBodySource(SystemTimeBodyText::HalDescription)),
            SystemTimeBodyText::HalDescription);
        m_hypervBackendRadio->setChecked(true);
        ks::ui::StyleParameterSection(backendGroup);
        workspace->parameters()->addWidget(backendGroup);
        // 模式组明确区分兼容定位和写入前增强校验定位。
        auto* schemeGroup = new QGroupBox(
            systemTimeBodySource(SystemTimeBodyText::Scheme),
            this);
        schemeGroup->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Scheme));
        auto* schemeLayout = new QVBoxLayout(schemeGroup);
        ks::ui::StylePrimaryGroup(schemeGroup);
        tagSystemTimeLabel(
            ks::ui::SetParameterSectionDescription(
                schemeGroup, systemTimeBodySource(SystemTimeBodyText::SchemeNote)),
            SystemTimeBodyText::SchemeNote);
        auto* schemeForm = new ks::ui::ParameterForm(schemeGroup); // 实现模式单选与说明行的表单。
        schemeLayout->addWidget(schemeForm);
        // 兼容与安全模式同样作为整行单选，原说明文字放到各自下方。
        m_compatRadio = new QRadioButton(
            systemTimeBodySource(SystemTimeBodyText::Compat),
            schemeForm);
        m_compatRadio->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Compat));
        m_compatRadio->setToolTip(
            QStringLiteral(
                "按当前系统版本特征定位并接管 HAL 计数器函数指针"));
        tagSystemTimeHelp(
            schemeForm->addWideField(
                m_compatRadio,
                systemTimeBodySource(SystemTimeBodyText::CompatDescription)),
            SystemTimeBodyText::CompatDescription);
        m_guardedResolutionRadio = new QRadioButton(
            systemTimeBodySource(SystemTimeBodyText::Guarded),
            schemeForm);
        m_guardedResolutionRadio->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Guarded));
        m_guardedResolutionRadio->setToolTip(
            QStringLiteral(
                "使用相同接管原理，但在写入前验证描述符、函数槽和处理器表"));
        tagSystemTimeHelp(
            schemeForm->addWideField(
                m_guardedResolutionRadio,
                systemTimeBodySource(SystemTimeBodyText::GuardedDescription)),
            SystemTimeBodyText::GuardedDescription);
        m_compatRadio->setChecked(true);
        ks::ui::StyleParameterSection(schemeGroup);
        workspace->parameters()->addWidget(schemeGroup);

        // 倍率组只提供同一原理下的 N 倍加速和 1/N 减速。
        auto* controlGroup = new QGroupBox(
            systemTimeBodySource(SystemTimeBodyText::Control),
            this);
        controlGroup->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Control));
        auto* controlLayout = new QVBoxLayout(controlGroup);
        ks::ui::StylePrimaryGroup(controlGroup);
        tagSystemTimeLabel(
            ks::ui::SetParameterSectionDescription(
                controlGroup, systemTimeBodySource(SystemTimeBodyText::ControlNote)),
            SystemTimeBodyText::ControlNote);
        auto* controlForm = new ks::ui::ParameterForm(controlGroup); // 方向、倍率与风险确认的表单。
        controlLayout->addWidget(controlForm);
        // 方向：加速与减速互斥，各自说明 N 的含义。
        m_speedUpRadio = new QRadioButton(
            systemTimeBodySource(SystemTimeBodyText::SpeedUp),
            controlForm);
        m_speedUpRadio->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::SpeedUp));
        tagSystemTimeHelp(
            controlForm->addWideField(
                m_speedUpRadio,
                systemTimeBodySource(SystemTimeBodyText::SpeedUpHelp)),
            SystemTimeBodyText::SpeedUpHelp);
        m_slowDownRadio = new QRadioButton(
            systemTimeBodySource(SystemTimeBodyText::SlowDown),
            controlForm);
        m_slowDownRadio->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::SlowDown));
        tagSystemTimeHelp(
            controlForm->addWideField(
                m_slowDownRadio,
                systemTimeBodySource(SystemTimeBodyText::SlowDownHelp)),
            SystemTimeBodyText::SlowDownHelp);
        m_speedUpRadio->setChecked(true);
        // 倍率：取值范围与默认值沿用原设置，说明行写明单位与范围。
        m_factorSpin = new QSpinBox(controlForm);
        m_factorSpin->setRange(
            static_cast<int>(KSWORD_ARK_SYSTEM_TIME_MIN_FACTOR),
            static_cast<int>(KSWORD_ARK_SYSTEM_TIME_MAX_FACTOR));
        m_factorSpin->setValue(2);
        m_factorSpin->setSuffix(QStringLiteral(" ×"));
        m_factorSpin->setToolTip(
            QStringLiteral("设置 2 到 64 的整数倍率"));
        ks::ui::ParameterFieldRow* factorRow = controlForm->addField(
            systemTimeBodySource(SystemTimeBodyText::Factor),
            m_factorSpin,
            systemTimeBodySource(SystemTimeBodyText::FactorHelp)); // factorRow：倍率字段行。
        tagSystemTimeLabel(factorRow->label(), SystemTimeBodyText::Factor);
        tagSystemTimeHelp(factorRow, SystemTimeBodyText::FactorHelp);

        // 风险确认：勾选后才允许应用变速，说明行写明它只约束“应用变速”。
        m_acknowledgeCheck = new QCheckBox(
            systemTimeBodySource(SystemTimeBodyText::Acknowledge),
            controlForm);
        m_acknowledgeCheck->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Acknowledge));
        tagSystemTimeHelp(
            controlForm->addWideField(
                m_acknowledgeCheck,
                systemTimeBodySource(SystemTimeBodyText::AcknowledgeHelp)),
            SystemTimeBodyText::AcknowledgeHelp);

        auto* buttonLayout = new QHBoxLayout();
        m_refreshButton = new QPushButton(
            QIcon(QStringLiteral(":/Icon/process_refresh.svg")),
            systemTimeBodySource(SystemTimeBodyText::Refresh),
            controlGroup);
        m_refreshButton->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Refresh));
        m_timeSyncButton = new QPushButton(
            QIcon(QStringLiteral(":/Icon/process_refresh.svg")),
            systemTimeBodySource(SystemTimeBodyText::TimeSync),
            controlGroup);
        m_timeSyncButton->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::TimeSync));
        m_applyButton = new QPushButton(
            QIcon(QStringLiteral(":/Icon/process_start.svg")),
            systemTimeBodySource(SystemTimeBodyText::Apply),
            controlGroup);
        m_applyButton->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Apply));
        m_resetButton = new QPushButton(
            QIcon(QStringLiteral(":/Icon/codeeditor_replace.svg")),
            systemTimeBodySource(SystemTimeBodyText::Reset),
            controlGroup);
        m_resetButton->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Reset));
        m_refreshButton->setToolTip(
            QStringLiteral("重新查询 R0 计时器接管状态"));
        m_timeSyncButton->setToolTip(
            QStringLiteral("调用 Windows 时间服务，从已配置的时间服务器立即同步系统时间"));
        m_applyButton->setToolTip(
            QStringLiteral("经过双重确认后应用当前模式和倍率"));
        m_resetButton->setToolTip(
            QStringLiteral("立即停止变速并以连续计数保持 1x"));
        for (QPushButton* button :
             { m_refreshButton, m_timeSyncButton, m_applyButton, m_resetButton })
        {
            button->setStyleSheet(
                KswordTheme::ThemedButtonStyle());
        }
        buttonLayout->addWidget(m_refreshButton);
        buttonLayout->addWidget(m_timeSyncButton);
        workspace->actions()->addWidget(m_applyButton);
        workspace->actions()->addWidget(m_resetButton);
        // 进度行：固定在动作栏里，默认隐藏不占位；状态读取、变速控制与时间同步共用，
        // 均为不可拆分的单次请求，不显示取消按钮。
        m_progressStrip = new ks::ui::InlineProgressStrip(this);
        workspace->actions()->addWidget(m_progressStrip, 1);
        workspace->actions()->addStretch(1);
        buttonLayout->addStretch(1);
        ks::ui::NormalizeToolbarRow(buttonLayout);
        workspace->results()->addLayout(buttonLayout);
        ks::ui::StyleParameterSection(controlGroup);
        workspace->parameters()->addWidget(controlGroup);

        // 状态组同时显示用户结论与可核对的解析证据。
        auto* statusGroup = new QGroupBox(
            systemTimeBodySource(SystemTimeBodyText::Status),
            this);
        statusGroup->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Status));
        auto* statusLayout = new QVBoxLayout(statusGroup);
        ks::ui::StylePrimaryGroup(statusGroup);
        m_calibratedTimeLabel = new QLabel(
            systemTimeBodySource(SystemTimeBodyText::Clock),
            statusGroup);
        m_calibratedTimeLabel->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Clock));
        m_calibratedTimeLabel->setStyleSheet(
            QStringLiteral("font-size:15px;font-weight:650;color:%1;")
                .arg(KswordTheme::PrimaryBlueHex));
        m_currentModeLabel = new QLabel(
            systemTimeBodySource(SystemTimeBodyText::CurrentMode),
            statusGroup);
        m_currentModeLabel->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::CurrentMode));
        m_currentModeLabel->setStyleSheet(
            QStringLiteral("font-size:16px;font-weight:700;color:%1;")
                .arg(KswordTheme::TextPrimaryHex()));
        m_backendLabel = new QLabel(statusGroup);
        m_backendLabel->setWordWrap(true);
        m_diagnosticLabel = new QLabel(statusGroup);
        m_diagnosticLabel->setWordWrap(true);
        m_diagnosticLabel->setTextInteractionFlags(
            Qt::TextSelectableByMouse);
        m_operationLabel = new QLabel(
            systemTimeBodySource(SystemTimeBodyText::Operation),
            statusGroup);
        m_operationLabel->setObjectName(systemTimeBodyTarget(SystemTimeBodyText::Operation));
        m_operationLabel->setWordWrap(true);
        statusLayout->addWidget(m_calibratedTimeLabel);
        statusLayout->addWidget(m_currentModeLabel);
        statusLayout->addWidget(m_backendLabel);
        statusLayout->addWidget(m_diagnosticLabel);
        statusLayout->addWidget(m_operationLabel);
        ks::ui::StyleParameterSection(statusGroup);
        workspace->results()->addWidget(statusGroup);
        workspace->results()->addStretch(1);
        // 说明较多的后端选择与实际倍率互补并排；风险确认始终展开。
        ks::ui::ArrangeParameterColumns(workspace->parameters(),
            { backendGroup, schemeGroup }, { controlGroup }, 300);
        workspace->finish();

        m_refreshTimer = new QTimer(this);
        m_refreshTimer->setInterval(
            kStatusRefreshIntervalMs);
        m_clockTimer = new QTimer(this);
        m_clockTimer->setInterval(kClockRefreshIntervalMs);
        resetCalibratedClock();
        updateButtons();
    }

    void SystemTimePage::initializeConnections()
    {
        connect(
            m_timeSyncButton,
            &QPushButton::clicked,
            this,
            [this]() { synchronizeFromTimeServer(); });
        connect(
            m_refreshButton,
            &QPushButton::clicked,
            this,
            [this]() { refreshStatus(true); });
        connect(
            m_applyButton,
            &QPushButton::clicked,
            this,
            [this]() { applyRequestedMode(); });
        connect(
            m_resetButton,
            &QPushButton::clicked,
            this,
            [this]() { resetSystemTime(); });
        connect(
            m_acknowledgeCheck,
            &QCheckBox::toggled,
            this,
            [this](const bool) { updateButtons(); });
        connect(
            m_hypervBackendRadio,
            &QRadioButton::toggled,
            this,
            [this](const bool) { updateButtons(); });
        connect(
            m_refreshTimer,
            &QTimer::timeout,
            this,
            [this]() { refreshStatus(); });
        connect(
            m_clockTimer,
            &QTimer::timeout,
            this,
            [this]() { updateCalibratedTimeDisplay(); });
    }

    void SystemTimePage::showAsyncFailure()
    {
        m_operationLabel->setText(ks::i18n::text(QStringLiteral("misc.async.receipt_missing"),
            QStringLiteral("后台任务未返回有效回执，请刷新状态。")));
    }

    void SystemTimePage::refreshStatus(const bool showProgress)
    {
        if (m_busy) return;
        m_statusPending = true;
        setBusy(true);
        // progressRun：本次状态读取在进度行上的轮次号；周期轮询不显示进度行，轮次号为 0（收尾自动忽略）。
        const quint64 progressRun = showProgress
            ? ks::ui::BeginInlineProgressRun(
                m_progressStrip,
                QStringLiteral("time_status"),
                QStringLiteral("正在读取变速状态"),
                0)
            : quint64(0);
        m_statusOperation->submit<int, ksword::ark::SystemTimeQueryResult>(0,
            [](const int&, const ks::ui::AsyncOperationToken& token) {
                if (token.isCanceled()) return ksword::ark::SystemTimeQueryResult{};
                return ksword::ark::DriverClient{}.querySystemTime();
            },
            [this, progressRun](const ksword::ark::SystemTimeQueryResult& result, std::uint64_t) {
                m_statusPending = false;
                // 状态已返回：收起本轮进度行。
                ks::ui::FinishInlineProgressRun(m_progressStrip, progressRun);
                setBusy(false);
                applyQueryResult(result);
                return true;
            },
            [this, progressRun](std::exception_ptr) {
                m_statusPending = false;
                // 后台异常：收起本轮进度行。
                ks::ui::FinishInlineProgressRun(m_progressStrip, progressRun);
                setBusy(false);
                showAsyncFailure();
            });
    }

    void SystemTimePage::applyQueryResult(const ksword::ark::SystemTimeQueryResult& result)
    {
        if (!result.io.ok)
        {
            m_supported = false;
            m_hypervAvailable = false;
            m_operationLabel->setText(
                result.unsupported
                    ? ks::i18n::sourceText(QStringLiteral(
                        "当前 KswordARK 驱动不支持系统全局变速，请更新 R0。"))
                    : ks::i18n::sourceText(QStringLiteral("R0 查询失败：%1"))
                        .arg(QString::fromStdString(
                            result.io.message)));
            updateButtons();
            return;
        }

        m_generation = result.response.generation;
        m_supported =
            (result.response.stateFlags &
                KSWORD_ARK_SYSTEM_TIME_STATE_SUPPORTED) != 0UL;
        updateStatusDisplay(
            result.response.status,
            result.response.stateFlags,
            result.response.generation,
            result.response.command,
            result.response.factor,
            result.response.osBuildNumber,
            result.response.lastStatus,
            result.response.resolutionMode,
            result.response.backend,
            result.response.counterSourceAddress,
            result.response.primarySlotAddress,
            result.response.secondarySlotAddress,
            result.response.hypervisorSharedPageAddress,
            result.response.hypervisorTimeUpdateLock,
            result.response.hypervisorOriginalMultiplier,
            result.response.hypervisorOriginalBias,
            result.response.hypervisorCurrentMultiplier,
            result.response.hypervisorCurrentBias);
        updateButtons();
    }

    void SystemTimePage::applyRequestedMode()
    {
        if (m_busy) return;
        const unsigned long factor =
            static_cast<unsigned long>(m_factorSpin->value());
        const unsigned long command =
            m_speedUpRadio->isChecked()
            ? KSWORD_ARK_SYSTEM_TIME_COMMAND_SPEED_UP
            : KSWORD_ARK_SYSTEM_TIME_COMMAND_SLOW_DOWN;
        const QString modeText = ks::i18n::sourceText(
            m_speedUpRadio->isChecked()
            ? QStringLiteral("加速")
            : QStringLiteral("减速"));
        const unsigned long backend =
            m_hypervBackendRadio->isChecked()
            ? KSWORD_ARK_SYSTEM_TIME_BACKEND_HYPERV_SHARED_QPC
            : KSWORD_ARK_SYSTEM_TIME_BACKEND_HAL_COMPAT;
        const QString backendText = ks::i18n::sourceText(
            m_hypervBackendRadio->isChecked()
            ? QStringLiteral("Hyper-V 共享 QPC")
            : QStringLiteral("HAL 兼容后端"));
        const unsigned long resolutionMode =
            m_compatRadio->isChecked()
            ? KSWORD_ARK_SYSTEM_TIME_RESOLUTION_ORIGINAL_COMPAT
            : KSWORD_ARK_SYSTEM_TIME_RESOLUTION_GUARDED;
        const QString schemeText = ks::i18n::sourceText(
            m_compatRadio->isChecked()
            ? QStringLiteral("兼容模式")
            : QStringLiteral("安全模式"));

        if (!m_acknowledgeCheck->isChecked() ||
            !confirmHighRisk(
                modeText,
                backendText,
                schemeText,
                factor))
        {
            return;
        }

        runControl(QStringLiteral("正在应用系统变速"),
            [command, factor, backend, resolutionMode, modeText, backendText, schemeText]() {
            ControlReceipt receipt;
            ksword::ark::DriverClient client;
            receipt.before = client.querySystemTime();
            kLogEvent controlEvent;
            if (!receipt.before.io.ok)
            {
                warn << controlEvent << "[SystemTimePage] 控制前状态查询失败: "
                    << receipt.before.io.message << eol;
                return receipt;
            }
            receipt.result = client.controlSystemTime(command, factor, backend,
                resolutionMode, receipt.before.response.generation, true);
            if (!receipt.result.io.ok || receipt.result.response.status != KSWORD_ARK_SYSTEM_TIME_STATUS_OK)
            {
                warn << controlEvent << "[SystemTimePage] 系统变速失败: "
                    << receipt.result.io.message << eol;
            }
            else
            {
                info << controlEvent << "[SystemTimePage] 系统变速已应用, mode="
                    << modeText.toStdString() << ", backend=" << backendText.toStdString()
                    << ", scheme=" << schemeText.toStdString() << ", factor=" << factor << eol;
            }
            receipt.after = client.querySystemTime();
            receipt.hasAfter = true;
            return receipt;
        }, [this, modeText, backendText, schemeText, factor](const ControlReceipt& receipt) {
            const auto& freshStatus = receipt.before;
            const auto& result = receipt.result;
            if (!freshStatus.io.ok)
            {
                showOpaqueMessage(
                    this,
                    QMessageBox::Critical,
                    ks::i18n::sourceText(QStringLiteral("系统全局变速")),
                    ks::i18n::sourceText(
                        QStringLiteral("控制前无法读取 R0 状态，未执行任何修改。")));
                return;
            }

            if (!result.io.ok ||
                result.response.status !=
                    KSWORD_ARK_SYSTEM_TIME_STATUS_OK)
            {
                showOpaqueMessage(
                    this,
                    QMessageBox::Critical,
                    ks::i18n::sourceText(QStringLiteral("系统全局变速")),
                    result.io.ok
                        ? operationStatusText(
                            result.response.status,
                            result.response.lastStatus)
                        : ks::i18n::sourceText(QStringLiteral("R0 控制失败：%1"))
                            .arg(QString::fromStdString(
                                result.io.message)));
                return;
            }

            m_operationLabel->setText(
                ks::i18n::sourceText(QStringLiteral("已应用：%1；%2；%3 %4 倍"))
                    .arg(backendText)
                    .arg(schemeText)
                    .arg(modeText)
                    .arg(factor));
        });
    }

    void SystemTimePage::resetSystemTime()
    {
        if (m_busy) return;
        const auto backend = m_currentBackend;
        const auto resolution = m_compatRadio->isChecked()
            ? KSWORD_ARK_SYSTEM_TIME_RESOLUTION_ORIGINAL_COMPAT
            : KSWORD_ARK_SYSTEM_TIME_RESOLUTION_GUARDED;
        const auto generation = m_generation;
        runControl(QStringLiteral("正在恢复 1x 计时"),
            [backend, resolution, generation]() {
            ControlReceipt receipt;
            ksword::ark::DriverClient client;
            receipt.result = client.controlSystemTime(KSWORD_ARK_SYSTEM_TIME_COMMAND_RESET,
                1UL, backend, resolution, generation, false);
            kLogEvent resetEvent;
            if (!receipt.result.io.ok || receipt.result.response.status != KSWORD_ARK_SYSTEM_TIME_STATUS_OK)
            {
                warn << resetEvent << "[SystemTimePage] 恢复 1x 失败: "
                    << receipt.result.io.message << eol;
            }
            else
            {
                info << resetEvent << "[SystemTimePage] 已停止变速并切换到连续 1x 计时。" << eol;
            }
            receipt.after = client.querySystemTime();
            receipt.hasAfter = true;
            return receipt;
        }, [this](const ControlReceipt& receipt) {
            const auto& result = receipt.result;
            if (!result.io.ok ||
                result.response.status !=
                    KSWORD_ARK_SYSTEM_TIME_STATUS_OK)
            {
                showOpaqueMessage(
                    this,
                    QMessageBox::Critical,
                    ks::i18n::sourceText(QStringLiteral("恢复系统计时")),
                    result.io.ok
                        ? operationStatusText(
                            result.response.status,
                            result.response.lastStatus)
                        : ks::i18n::sourceText(QStringLiteral("R0 控制失败：%1"))
                            .arg(QString::fromStdString(
                                result.io.message)));
                return;
            }

            m_operationLabel->setText(ks::i18n::sourceText(
                QStringLiteral("已停止变速，当前以连续计数保持 1x")));
            m_acknowledgeCheck->setChecked(false);
        });
    }

    void SystemTimePage::runControl(const QString& stageSource,
        std::function<ControlReceipt()> operation,
        std::function<void(const ControlReceipt&)> applyReceipt)
    {
        if (m_busy) return;
        m_statusPending = false;
        m_statusOperation->cancel();
        m_controlPending = true;
        setBusy(true);
        // progressRun：本次控制事务在进度行上的轮次号；R0 控制请求不可中途停止，不设取消按钮。
        const quint64 progressRun = ks::ui::BeginInlineProgressRun(
            m_progressStrip,
            QStringLiteral("time_control"),
            stageSource,
            0);
        using Operation = std::function<ControlReceipt()>;
        const auto accepted = m_controlOperation->submitTransaction<Operation, ControlReceipt>(std::move(operation),
            [](const Operation& execute) { return execute(); },
            [this, progressRun, applyReceipt = std::move(applyReceipt)](const ControlReceipt& receipt, std::uint64_t) {
                m_controlPending = false;
                // 回执已到：在可能弹出的结果提示之前收起进度行。
                ks::ui::FinishInlineProgressRun(m_progressStrip, progressRun);
                // Keep status timer and control admission blocked throughout any receipt modal.
                const QPointer<SystemTimePage> alive(this);
                applyReceipt(receipt);
                if (alive)
                {
                    if (receipt.hasAfter) alive->applyQueryResult(receipt.after);
                    alive->setBusy(false);
                }
                return true;
            },
            [this, progressRun](std::exception_ptr) {
                m_controlPending = false;
                // 后台异常：收起本次控制事务的进度行。
                ks::ui::FinishInlineProgressRun(m_progressStrip, progressRun);
                setBusy(false);
                showAsyncFailure();
            });
        if (accepted == 0)
        {
            m_controlPending = false;
            // 事务未被接受：立即收起刚开始的进度行。
            ks::ui::FinishInlineProgressRun(m_progressStrip, progressRun);
            setBusy(false);
            showAsyncFailure();
        }
    }

    void SystemTimePage::synchronizeFromTimeServer()
    {
        if (m_busy || m_timeSyncProcess != nullptr)
        {
            return;
        }

        setBusy(true);
        m_operationLabel->setText(ks::i18n::sourceText(
            QStringLiteral("正在请求 Windows 时间服务器同步...")));
        // 进度行：w32tm 最长等待 15 秒；同步请求一旦发出无法撤回，不设取消按钮。
        // 收尾统一在 completeTimeSynchronization 里按所有者结束。
        ks::ui::BeginInlineProgressRun(
            m_progressStrip,
            QStringLiteral("time_sync"),
            QStringLiteral("正在向时间服务器同步"),
            0);

        auto* process = new QProcess(this);
        m_timeSyncProcess = process;
        process->setProcessChannelMode(QProcess::MergedChannels);
        process->setProgram(QStringLiteral("w32tm.exe"));
        process->setArguments({
            QStringLiteral("/resync"),
            QStringLiteral("/rediscover") });

        auto* timeoutTimer = new QTimer(process);
        timeoutTimer->setSingleShot(true);
        timeoutTimer->setInterval(kTimeSyncTimeoutMs);
        connect(
            timeoutTimer,
            &QTimer::timeout,
            process,
            [this, process]()
            {
                if (m_timeSyncProcess != process)
                {
                    return;
                }
                process->setProperty("ksTimeSyncTimedOut", true);
                process->kill();
            });
        connect(
            process,
            &QProcess::errorOccurred,
            this,
            [this, process](const QProcess::ProcessError error)
            {
                if (error != QProcess::FailedToStart ||
                    m_timeSyncProcess != process)
                {
                    return;
                }
                completeTimeSynchronization(
                    process,
                    false,
                    ks::i18n::sourceText(
                        QStringLiteral("无法启动 Windows 时间服务命令 w32tm.exe")));
            });
        connect(
            process,
            qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
            this,
            [this, process](
                const int exitCode,
                const QProcess::ExitStatus exitStatus)
            {
                if (m_timeSyncProcess != process)
                {
                    return;
                }
                const bool timedOut =
                    process->property("ksTimeSyncTimedOut").toBool();
                const QString output = QString::fromLocal8Bit(
                    process->readAll()).trimmed();
                completeTimeSynchronization(
                    process,
                    !timedOut &&
                        exitStatus == QProcess::NormalExit &&
                        exitCode == 0,
                    timedOut
                        ? ks::i18n::sourceText(
                            QStringLiteral("等待时间服务器响应超时（15 秒）"))
                        : output);
            });

        timeoutTimer->start();
        process->start();
    }

    void SystemTimePage::completeTimeSynchronization(
        QProcess* process,
        const bool success,
        const QString& detailText)
    {
        if (process == nullptr || m_timeSyncProcess != process)
        {
            return;
        }

        m_timeSyncProcess = nullptr;
        process->deleteLater();
        // 同步已结束（成功、失败或超时）：在可能弹出的失败提示之前收起进度行。
        ks::ui::FinishInlineProgressOwner(m_progressStrip, QStringLiteral("time_sync"));
        setBusy(false);

        kLogEvent timeSyncEvent;
        if (success)
        {
            resetCalibratedClock();
            m_operationLabel->setText(ks::i18n::sourceText(
                QStringLiteral("已从 Windows 时间服务器同步系统时间")));
            info << timeSyncEvent
                << "[SystemTimePage] Windows 时间服务器同步成功。"
                << eol;
            return;
        }

        const QString failureDetail = detailText.trimmed().isEmpty()
            ? ks::i18n::sourceText(
                QStringLiteral("Windows 时间服务未返回详细错误"))
            : detailText.trimmed();
        warn << timeSyncEvent
            << "[SystemTimePage] Windows 时间服务器同步失败: "
            << failureDetail.toStdString() << eol;
        m_operationLabel->setText(
            ks::i18n::sourceText(QStringLiteral("时间服务器同步失败：%1"))
                .arg(failureDetail));
        showOpaqueMessage(
            this,
            QMessageBox::Warning,
            ks::i18n::sourceText(QStringLiteral("更新时间失败")),
            ks::i18n::sourceText(QStringLiteral(
                "未能从 Windows 已配置的时间服务器更新时间。\n\n%1\n\n"
                "请确认 Windows Time 服务正在运行，并以管理员身份重试。"))
                .arg(failureDetail));
    }

    void SystemTimePage::resetCalibratedClock()
    {
        m_calibratedAnchorEpochMs =
            QDateTime::currentMSecsSinceEpoch();
        m_calibratedElapsedTimer.start();
        updateCalibratedTimeDisplay();
    }

    void SystemTimePage::updateCalibratedTimeDisplay()
    {
        if (m_calibratedTimeLabel == nullptr)
        {
            return;
        }
        if (!m_calibratedElapsedTimer.isValid())
        {
            m_calibratedAnchorEpochMs =
                QDateTime::currentMSecsSinceEpoch();
            m_calibratedElapsedTimer.start();
        }

        const qint64 measuredElapsedMs =
            std::max<qint64>(0, m_calibratedElapsedTimer.elapsed());
        qint64 calibratedElapsedMs = measuredElapsedMs;
        QString calibrationMode = originalSpeedText();
        if (m_active &&
            m_currentCommand ==
                KSWORD_ARK_SYSTEM_TIME_COMMAND_SPEED_UP &&
            m_currentFactor > 1UL)
        {
            calibratedElapsedMs /=
                static_cast<qint64>(m_currentFactor);
            calibrationMode = ks::i18n::sourceText(
                QStringLiteral("加速 %1 倍"))
                .arg(m_currentFactor);
        }
        else if (m_active &&
                 m_currentCommand ==
                    KSWORD_ARK_SYSTEM_TIME_COMMAND_SLOW_DOWN &&
                 m_currentFactor > 1UL)
        {
            const qint64 factor =
                static_cast<qint64>(m_currentFactor);
            calibratedElapsedMs = measuredElapsedMs >
                std::numeric_limits<qint64>::max() / factor
                ? std::numeric_limits<qint64>::max()
                : measuredElapsedMs * factor;
            calibrationMode = ks::i18n::sourceText(
                QStringLiteral("减速到 1/%1"))
                .arg(m_currentFactor);
        }

        const qint64 maximumAddition =
            std::numeric_limits<qint64>::max() -
            m_calibratedAnchorEpochMs;
        const qint64 calibratedEpochMs =
            m_calibratedAnchorEpochMs +
            std::min(calibratedElapsedMs, maximumAddition);
        m_calibratedTimeLabel->setText(
            calibratedClockText(calibratedEpochMs, calibrationMode));
    }

    bool SystemTimePage::confirmHighRisk(
        const QString& modeText,
        const QString& backendText,
        const QString& schemeText,
        const unsigned long factor)
    {
        QMessageBox warningBox(this);
        warningBox.setObjectName(
            QStringLiteral("ksSystemTimeRiskDialog"));
        warningBox.setStyleSheet(
            KswordTheme::OpaqueDialogStyle(
                warningBox.objectName()));
        warningBox.setIcon(QMessageBox::Warning);
        warningBox.setWindowTitle(ks::i18n::sourceText(
            QStringLiteral("系统全局变速风险确认")));
        warningBox.setText(
            ks::i18n::sourceText(QStringLiteral(
                "即将使用“%1”后端与“%2”，对整个系统%3 %4 倍。\n\n"
                "此操作会改变全局性能计数器的时间流速，"
                "可能破坏超时、同步、网络、音视频和安全软件行为。\n"
                "请确认已保存工作，并准备在异常时立即恢复 1x。"))
                .arg(backendText)
                .arg(schemeText)
                .arg(modeText)
                .arg(factor));
        warningBox.setStandardButtons(
            QMessageBox::Ok | QMessageBox::Cancel);
        warningBox.setDefaultButton(QMessageBox::Cancel);
        if (warningBox.exec() != QMessageBox::Ok)
        {
            return false;
        }

        // 最终确认改为直接点击：不再要求输入确认短语，默认聚焦“否”避免误触。
        QMessageBox finalBox(this);
        finalBox.setIcon(QMessageBox::Warning);
        finalBox.setWindowTitle(ks::i18n::sourceText(QStringLiteral("最终确认")));
        finalBox.setText(ks::i18n::sourceText(
            QStringLiteral("确认修改系统时间相关设置？该操作会影响全局时间行为。")));
        finalBox.setStandardButtons(QMessageBox::Yes | QMessageBox::No);
        finalBox.setDefaultButton(QMessageBox::No);
        return finalBox.exec() == QMessageBox::Yes;
    }

    void SystemTimePage::updateStatusDisplay(
        const unsigned long status,
        const unsigned long stateFlags,
        const unsigned long generation,
        const unsigned long command,
        const unsigned long factor,
        const unsigned long osBuildNumber,
        const long lastStatus,
        const unsigned long resolutionMode,
        const unsigned long backend,
        const unsigned long long counterSourceAddress,
        const unsigned long long primarySlotAddress,
        const unsigned long long secondarySlotAddress,
        const unsigned long long hypervisorSharedPageAddress,
        const unsigned long long hypervisorTimeUpdateLock,
        const unsigned long long hypervisorOriginalMultiplier,
        const unsigned long long hypervisorOriginalBias,
        const unsigned long long hypervisorCurrentMultiplier,
        const unsigned long long hypervisorCurrentBias)
    {
        const bool active =
            (stateFlags &
                KSWORD_ARK_SYSTEM_TIME_STATE_ACTIVE) != 0UL;
        const bool conflict =
            (stateFlags &
                KSWORD_ARK_SYSTEM_TIME_STATE_CONFLICT) != 0UL;
        const bool hypervPresent =
            (stateFlags &
                KSWORD_ARK_SYSTEM_TIME_STATE_HYPERV_PRESENT) != 0UL;
        const bool hypervSharedPage =
            (stateFlags &
                KSWORD_ARK_SYSTEM_TIME_STATE_HYPERV_SHARED_PAGE) != 0UL;
        const bool hypervActive =
            (stateFlags &
                KSWORD_ARK_SYSTEM_TIME_STATE_HYPERV_ACTIVE) != 0UL;
        const bool calibrationChanged =
            !m_calibratedElapsedTimer.isValid() ||
            m_calibrationGeneration != generation ||
            m_active != active ||
            m_currentCommand != command ||
            m_currentFactor != factor ||
            m_currentBackend != backend;
        const QString schemeText = ks::i18n::sourceText(
            resolutionMode ==
                KSWORD_ARK_SYSTEM_TIME_RESOLUTION_GUARDED
            ? QStringLiteral("安全模式")
            : resolutionMode ==
                KSWORD_ARK_SYSTEM_TIME_RESOLUTION_ORIGINAL_COMPAT
                ? QStringLiteral("兼容模式")
                : QStringLiteral("未知"));
        const QString backendText = ks::i18n::sourceText(
            backend ==
                KSWORD_ARK_SYSTEM_TIME_BACKEND_HYPERV_SHARED_QPC
            ? QStringLiteral("Hyper-V 共享 QPC")
            : backend ==
                KSWORD_ARK_SYSTEM_TIME_BACKEND_HAL_COMPAT
                ? QStringLiteral("HAL 兼容后端")
                : QStringLiteral("未知"));
        const QString hypervStateText = ks::i18n::sourceText(hypervActive
            ? QStringLiteral("共享页已接管")
            : hypervSharedPage
                ? QStringLiteral("共享页可用")
                : hypervPresent
                    ? QStringLiteral("已检测，但共享页不可用")
                    : QStringLiteral("未检测到 Microsoft Hyper-V"));
        const QString kernelPathText = ks::i18n::sourceText(
            (stateFlags &
                KSWORD_ARK_SYSTEM_TIME_STATE_HANDLER_TABLE) != 0UL
            ? QStringLiteral("HAL 处理器表")
            : QStringLiteral("HAL 计数器槽"));

        m_hypervAvailable = hypervPresent && hypervSharedPage;
        m_active = active;
        m_currentCommand = active
            ? command
            : KSWORD_ARK_SYSTEM_TIME_COMMAND_RESET;
        m_currentFactor = active
            ? std::max(1UL, factor)
            : 1UL;
        m_currentBackend = backend;
        m_calibrationGeneration = generation;
        if (calibrationChanged)
        {
            resetCalibratedClock();
        }
        else
        {
            updateCalibratedTimeDisplay();
        }
        if (active)
        {
            m_hypervBackendRadio->setChecked(
                backend ==
                    KSWORD_ARK_SYSTEM_TIME_BACKEND_HYPERV_SHARED_QPC);
            m_halBackendRadio->setChecked(
                backend ==
                    KSWORD_ARK_SYSTEM_TIME_BACKEND_HAL_COMPAT);
            m_compatRadio->setChecked(
                resolutionMode ==
                    KSWORD_ARK_SYSTEM_TIME_RESOLUTION_ORIGINAL_COMPAT);
            m_guardedResolutionRadio->setChecked(
                resolutionMode ==
                    KSWORD_ARK_SYSTEM_TIME_RESOLUTION_GUARDED);
        }
        else if (!m_hypervAvailable &&
                 m_hypervBackendRadio->isChecked())
        {
            m_halBackendRadio->setChecked(true);
        }

        if (active &&
            command == KSWORD_ARK_SYSTEM_TIME_COMMAND_SPEED_UP)
        {
            m_currentModeLabel->setText(
                ks::i18n::sourceText(QStringLiteral("当前：全局加速 %1 倍"))
                    .arg(factor));
        }
        else if (active &&
                 command ==
                    KSWORD_ARK_SYSTEM_TIME_COMMAND_SLOW_DOWN)
        {
            m_currentModeLabel->setText(
                ks::i18n::sourceText(QStringLiteral("当前：全局减速到 1/%1"))
                    .arg(factor));
        }
        else
        {
            m_currentModeLabel->setText(ks::i18n::sourceText(
                QStringLiteral("当前：原始速度 1x")));
        }

        m_currentModeLabel->setStyleSheet(
            QStringLiteral("font-size:16px;font-weight:700;color:%1;")
                .arg(conflict
                    ? KswordTheme::ErrorHex()
                    : active
                        ? KswordTheme::WarningHex()
                        : KswordTheme::SuccessHex()));
        m_backendLabel->setText(
            ks::i18n::sourceText(QStringLiteral(
                "Windows 构建：%1；后端：%2；实现模式：%3；"
                "内核计时路径：%4；Hyper-V：%5；状态代次：%6"))
                .arg(osBuildNumber)
                .arg(backendText)
                .arg(schemeText)
                .arg(kernelPathText)
                .arg(hypervStateText)
                .arg(generation));
        if (hypervSharedPage)
        {
            m_diagnosticLabel->setText(
                ks::i18n::sourceText(QStringLiteral(
                    "计时描述符：%1；主槽：%2；辅助槽：%3；"
                    "Hyper-V 共享页：%4；更新锁：%5；"
                    "原倍率：%6；当前倍率：%7；原偏置：%8；当前偏置：%9"))
                    .arg(addressText(counterSourceAddress))
                    .arg(addressText(primarySlotAddress))
                    .arg(addressText(secondarySlotAddress))
                    .arg(addressText(hypervisorSharedPageAddress))
                    .arg(hexValueText(hypervisorTimeUpdateLock))
                    .arg(hexValueText(hypervisorOriginalMultiplier))
                    .arg(hexValueText(hypervisorCurrentMultiplier))
                    .arg(hexValueText(hypervisorOriginalBias))
                    .arg(hexValueText(hypervisorCurrentBias)));
        }
        else
        {
            m_diagnosticLabel->setText(
                ks::i18n::sourceText(QStringLiteral(
                    "计时描述符：%1；主槽：%2；辅助槽：%3；"
                    "Hyper-V 共享页：不可用"))
                    .arg(addressText(counterSourceAddress))
                    .arg(addressText(primarySlotAddress))
                    .arg(addressText(secondarySlotAddress)));
        }
        m_operationLabel->setText(
            operationStatusText(status, lastStatus));
    }

    void SystemTimePage::updateButtons()
    {
        m_refreshButton->setEnabled(!m_busy);
        m_timeSyncButton->setEnabled(
            !m_busy && m_timeSyncProcess == nullptr);
        m_applyButton->setEnabled(
            !m_busy &&
            m_supported &&
            m_acknowledgeCheck->isChecked() &&
            (!m_hypervBackendRadio->isChecked() ||
                m_hypervAvailable));
        m_resetButton->setEnabled(
            !m_busy &&
            m_supported);
        m_factorSpin->setEnabled(!m_busy);
        m_speedUpRadio->setEnabled(!m_busy);
        m_slowDownRadio->setEnabled(!m_busy);
        m_hypervBackendRadio->setEnabled(
            !m_busy && !m_active && m_hypervAvailable);
        m_halBackendRadio->setEnabled(
            !m_busy && !m_active);
        m_compatRadio->setEnabled(
            !m_busy && !m_active);
        m_guardedResolutionRadio->setEnabled(
            !m_busy && !m_active);
        m_acknowledgeCheck->setEnabled(!m_busy);
    }

    void SystemTimePage::setBusy(const bool busy)
    {
        m_busy = busy;
        updateButtons();
    }
}
