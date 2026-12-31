#include "AutostartPanel.h"

#include "../Framework.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/SegmentedControl.h"
#include "../UI/TablePresentation.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/VisibleTableWidget.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QButtonGroup>
#include <QDateTime>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QShowEvent>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QToolButton>
#include <QVBoxLayout>

#include <exception>
#include <iterator>

namespace ks::taskbar_companion
{
    namespace
    {
        using ks::autostart::ActionOutcome;
        using ks::autostart::ActionResult;
        using ks::autostart::EntryState;
        using ks::autostart::Method;
        using ks::autostart::MethodStatus;
        using ks::autostart::Target;
        using ks::autostart::TargetStatus;

        // 表格列序号。
        constexpr int kColumnMethod = 0;
        constexpr int kColumnSetup = 1;
        constexpr int kColumnLogin = 2;
        constexpr int kColumnState = 3;
        constexpr int kColumnCount = 4;
        // E_ACCESSDENIED 与 ERROR_ACCESS_DENIED：读取被拒绝时给出“需要管理员”而不是错误码。
        constexpr quint32 kAccessDeniedResult = 0x80070005u;
        constexpr quint32 kAccessDeniedError = 5u;

        // ActionRequest：一次写入/撤销请求，只含值，可以安全交给工作线程。
        struct ActionRequest
        {
            Target target = Target::Taskbar; // 目标程序。
            Method method = Method::RunKey;  // 自启方式。
            bool enable = true;              // true 写入，false 撤销。
            quintptr ownerWindow = 0;        // 管理员确认框归属的窗口句柄。
        };

        // ActionReceipt：工作线程返回的请求与结果。
        struct ActionReceipt
        {
            ActionRequest request; // 原始请求。
            ActionResult result;   // 执行结果。
        };

        // allMethods：表格行顺序，与后端返回的 methods 顺序一致。
        const Method kAllMethods[] = { Method::RunKey, Method::StartupFolder, Method::ScheduledTask };

        // targetName：程序的界面名称。
        QString targetName(const Target target)
        {
            switch (target)
            {
            case Target::MainProgram:
                return ks::i18n::sourceText(QStringLiteral("KSword 主程序"));
            case Target::Hud:
                return QStringLiteral("HUD");
            case Target::Taskbar:
            default:
                return ks::i18n::sourceText(QStringLiteral("Taskbar"));
            }
        }

        // methodName：方式的界面名称。
        QString methodName(const Method method)
        {
            switch (method)
            {
            case Method::StartupFolder:
                return ks::i18n::sourceText(QStringLiteral("启动文件夹快捷方式"));
            case Method::ScheduledTask:
                return ks::i18n::sourceText(QStringLiteral("登录时计划任务"));
            case Method::RunKey:
            default:
                return ks::i18n::sourceText(QStringLiteral("当前用户 Run 键"));
            }
        }

        // setupRequirement：写入这种方式时是否需要管理员。
        QString setupRequirement(const Method method)
        {
            if (method == Method::ScheduledTask)
            {
                return ks::i18n::sourceText(QStringLiteral("需要管理员确认"));
            }
            return ks::i18n::sourceText(QStringLiteral("无需管理员"));
        }

        // loginEffect：登录后程序以什么权限启动。
        QString loginEffect(const Method method)
        {
            if (method == Method::ScheduledTask)
            {
                return ks::i18n::sourceText(QStringLiteral("以最高权限启动，不弹确认"));
            }
            return ks::i18n::sourceText(QStringLiteral("普通权限启动"));
        }

        // methodExplanation：选中方式时显示的一句话区别说明。
        QString methodExplanation(const Method method)
        {
            switch (method)
            {
            case Method::StartupFolder:
                return ks::i18n::sourceText(QStringLiteral("在启动文件夹放一个快捷方式，在资源管理器里就能看到和删除。"));
            case Method::ScheduledTask:
                return ks::i18n::sourceText(QStringLiteral(
                    "写入任务计划程序，账户是管理员时登录后直接以管理员运行。程序须放在只有管理员能改的目录（如 Program Files），写入和撤销各需确认一次管理员权限。"));
            case Method::RunKey:
            default:
                return ks::i18n::sourceText(QStringLiteral("写入当前用户的 Run 注册表项，可在“设置 > 应用 > 启动”里开关。"));
            }
        }

        // stateText：状态列文字。
        QString stateText(const MethodStatus& status)
        {
            switch (status.state)
            {
            case EntryState::PointsHere:
                return ks::i18n::sourceText(QStringLiteral("已开启"));
            case EntryState::PointsElsewhere:
                return ks::i18n::sourceText(QStringLiteral("指向其他位置"));
            case EntryState::Disabled:
                return ks::i18n::sourceText(QStringLiteral("已被关闭"));
            case EntryState::OtherAccount:
                return ks::i18n::sourceText(QStringLiteral("属于其他账户"));
            case EntryState::Unreadable:
                if (status.errorCode == kAccessDeniedResult || status.errorCode == kAccessDeniedError)
                {
                    return ks::i18n::sourceText(QStringLiteral("需要管理员才能查看"));
                }
                return ks::i18n::sourceText(QStringLiteral("读取失败（0x%1）"))
                    .arg(status.errorCode, 8, 16, QLatin1Char('0'));
            case EntryState::Missing:
            default:
                return ks::i18n::sourceText(QStringLiteral("未设置"));
            }
        }

        // errorCodeText：错误码显示，小数值按十进制，HRESULT 等大数值按十六进制。
        QString errorCodeText(const quint32 errorCode)
        {
            if (errorCode <= 0xFFFFu)
            {
                return QString::number(errorCode);
            }
            return QStringLiteral("0x%1").arg(errorCode, 8, 16, QLatin1Char('0'));
        }

        // methodIndex：方式在表格中的行号。
        int methodIndex(const Method method)
        {
            return static_cast<int>(method);
        }

        // unsafeLocationText：计划任务方式被位置检查拒绝时的说明。
        QString unsafeLocationText(const ks::autostart::LocationSafety safety)
        {
            if (safety == ks::autostart::LocationSafety::UserWritable)
            {
                return ks::i18n::sourceText(QStringLiteral(
                    "不能用此方式：程序所在目录普通权限也能改写，以管理员权限运行的程序可能被替换。请把 KSword 放到 Program Files 这类只有管理员能改的目录。"));
            }
            return ks::i18n::sourceText(QStringLiteral(
                "不能用此方式：无法确认程序所在目录只有管理员能改。请把 KSword 放到 Program Files 这类只有管理员能改的目录。"));
        }
    }

    AutostartPanel::AutostartPanel(QWidget* parent)
        : QWidget(parent)
    {
        // 两个控制器都以本页为父对象；析构时先 close() 再由 Qt 删除。
        m_queryOperation = new ks::ui::AsyncOperation(this);
        m_actionOperation = new ks::ui::AsyncOperation(this);
        buildUi();
    }

    AutostartPanel::~AutostartPanel()
    {
        // 先关闭投递门禁，已提交的写入仍会在工作线程完成，但不再回调本页。
        if (m_queryOperation != nullptr)
        {
            m_queryOperation->close();
        }
        if (m_actionOperation != nullptr)
        {
            m_actionOperation->close();
        }
    }

    void AutostartPanel::buildUi()
    {
        // 根布局：程序选择行 → 方式表 → 说明 → 操作行 → 状态行，自上而下。
        QVBoxLayout* rootLayout = new QVBoxLayout(this);
        rootLayout->setContentsMargins(0, 0, 0, 0);
        rootLayout->setSpacing(8);

        // 一句话说明本页用途。
        QLabel* introLabel = new QLabel(
            ks::i18n::sourceText(QStringLiteral("选一个程序和一种方式，点“启用此方式”后，下次登录 Windows 会自动启动它。")),
            this);
        introLabel->setWordWrap(true);
        rootLayout->addWidget(introLabel);

        // 程序选择：三个互斥分段按钮，右侧是刷新图标按钮。
        QHBoxLayout* targetRow = new QHBoxLayout();
        QLabel* targetLabel = new QLabel(ks::i18n::sourceText(QStringLiteral("程序")), this);
        targetRow->addWidget(targetLabel);
        QHBoxLayout* segmentLayout = new QHBoxLayout();
        segmentLayout->setContentsMargins(0, 0, 0, 0);
        segmentLayout->setSpacing(0);
        m_targetGroup = new QButtonGroup(this);
        m_targetGroup->setExclusive(true);
        QList<QAbstractButton*> segmentButtons;
        for (const Target target : { Target::Taskbar, Target::MainProgram, Target::Hud })
        {
            QPushButton* targetButton = new QPushButton(targetName(target), this);
            targetButton->setCheckable(true);
            targetButton->setChecked(target == m_target);
            targetButton->setToolTip(ks::i18n::sourceText(QStringLiteral("查看并设置该程序的开机自启")));
            m_targetGroup->addButton(targetButton, static_cast<int>(target));
            segmentLayout->addWidget(targetButton);
            segmentButtons.append(targetButton);
        }
        ks::ui::NormalizeToolbarRow(segmentLayout, 0);
        ks::ui::InstallSegmentedButtons(segmentLayout, segmentButtons);
        targetRow->addLayout(segmentLayout);
        targetRow->addStretch(1);
        m_refreshButton = new QToolButton(this);
        m_refreshButton->setIcon(QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
        m_refreshButton->setToolTip(ks::i18n::sourceText(QStringLiteral("重新读取自启状态")));
        KswordTheme::ApplyCompactIconButtonMetrics(m_refreshButton);
        ks::ui::ApplyFlatButtonTheme(m_refreshButton, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
        targetRow->addWidget(m_refreshButton);
        ks::ui::NormalizeToolbarRow(targetRow);
        rootLayout->addLayout(targetRow);

        // 方式对比表：三行固定内容，按内容高度显示，不占用多余空间。
        m_methodTable = new QTableWidget(static_cast<int>(std::size(kAllMethods)), kColumnCount, this);
        m_methodTable->setObjectName(QStringLiteral("ks_autostart_method_table"));
        m_methodTable->setHorizontalHeaderLabels({
            ks::i18n::sourceText(QStringLiteral("方式")),
            ks::i18n::sourceText(QStringLiteral("设置时")),
            ks::i18n::sourceText(QStringLiteral("登录后")),
            ks::i18n::sourceText(QStringLiteral("当前状态"))
        });
        m_methodTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_methodTable->setSelectionMode(QAbstractItemView::SingleSelection);
        m_methodTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_methodTable->verticalHeader()->hide();
        m_methodTable->verticalHeader()->setDefaultSectionSize(30);
        m_methodTable->horizontalHeader()->setSectionResizeMode(kColumnMethod, QHeaderView::ResizeToContents);
        m_methodTable->horizontalHeader()->setSectionResizeMode(kColumnSetup, QHeaderView::ResizeToContents);
        m_methodTable->horizontalHeader()->setSectionResizeMode(kColumnLogin, QHeaderView::Stretch);
        m_methodTable->horizontalHeader()->setSectionResizeMode(kColumnState, QHeaderView::ResizeToContents);
        m_methodTable->setSizeAdjustPolicy(QAbstractScrollArea::AdjustToContents);
        m_methodTable->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        for (const Method method : kAllMethods)
        {
            const int row = methodIndex(method);
            m_methodTable->setItem(row, kColumnMethod, new QTableWidgetItem(methodName(method)));
            m_methodTable->setItem(row, kColumnSetup, new QTableWidgetItem(setupRequirement(method)));
            m_methodTable->setItem(row, kColumnLogin, new QTableWidgetItem(loginEffect(method)));
            m_methodTable->setItem(row, kColumnState, new QTableWidgetItem(ks::i18n::sourceText(QStringLiteral("读取中"))));
        }
        ks::ui::SetTableActionBarMode(m_methodTable, ks::ui::TableActionBarMode::None);
        ks::ui::ApplyTablePresentation(m_methodTable);
        m_methodTable->setCurrentCell(0, kColumnMethod);
        rootLayout->addWidget(m_methodTable);

        // 选中方式的说明：区别、写入位置、实际指向，可选中复制。
        m_detailLabel = new QLabel(this);
        m_detailLabel->setWordWrap(true);
        m_detailLabel->setTextFormat(Qt::PlainText);
        m_detailLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        rootLayout->addWidget(m_detailLabel);

        // 针对当前程序的提醒，没有内容时隐藏。
        m_noticeLabel = new QLabel(this);
        m_noticeLabel->setWordWrap(true);
        m_noticeLabel->hide();
        rootLayout->addWidget(m_noticeLabel);

        // 操作行：写入是主动作，撤销是普通动作；都在确认后才执行。
        QHBoxLayout* actionRow = new QHBoxLayout();
        m_enableButton = new QPushButton(ks::i18n::sourceText(QStringLiteral("启用此方式")), this);
        m_enableButton->setIcon(QIcon(QStringLiteral(":/Icon/process_start.svg")));
        m_enableButton->setToolTip(ks::i18n::sourceText(QStringLiteral("写入选中的自启方式，已有项会改为指向本目录的程序")));
        ks::ui::ApplyFlatButtonTheme(m_enableButton, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        m_disableButton = new QPushButton(ks::i18n::sourceText(QStringLiteral("撤销此方式")), this);
        m_disableButton->setToolTip(ks::i18n::sourceText(QStringLiteral("删除 KSword 写入的这一项，不影响其它程序")));
        actionRow->addWidget(m_enableButton);
        actionRow->addWidget(m_disableButton);
        actionRow->addStretch(1);
        ks::ui::NormalizeToolbarRow(actionRow);
        rootLayout->addLayout(actionRow);

        // 状态行：读取时间、进行中提示或操作结果。
        m_statusLabel = new QLabel(this);
        m_statusLabel->setWordWrap(true);
        rootLayout->addWidget(m_statusLabel);
        rootLayout->addStretch(1);

        // 信号：切换程序重新读取，选中行刷新说明，按钮提交动作。
        connect(m_targetGroup, &QButtonGroup::idClicked, this, [this](int targetId) {
            setTarget(static_cast<Target>(targetId));
        });
        connect(m_refreshButton, &QToolButton::clicked, this, &AutostartPanel::refreshStatus);
        connect(m_methodTable, &QTableWidget::itemSelectionChanged, this, [this]() {
            updateSelectionDetail();
            updateActionButtons();
        });
        connect(m_enableButton, &QPushButton::clicked, this, [this]() { runAction(true); });
        connect(m_disableButton, &QPushButton::clicked, this, [this]() { runAction(false); });

        updateSelectionDetail();
        updateActionButtons();
    }

    void AutostartPanel::showEvent(QShowEvent* event)
    {
        // 首次显示才读取，介绍窗停在第一页时不访问注册表和任务计划程序。
        QWidget::showEvent(event);
        if (!m_loadedOnce)
        {
            m_loadedOnce = true;
            refreshStatus();
        }
    }

    void AutostartPanel::setTarget(const Target target)
    {
        // 同步分段按钮选中态；切换程序后旧结果作废，重新读取。
        if (m_targetGroup != nullptr)
        {
            for (QAbstractButton* button : m_targetGroup->buttons())
            {
                const bool selected = m_targetGroup->id(button) == static_cast<int>(target);
                const QSignalBlocker blocker(button);
                button->setChecked(selected);
                ks::ui::SetSegmentedButtonSelected(button, selected);
            }
        }
        if (m_target == target && m_hasStatus)
        {
            return;
        }
        m_target = target;
        m_hasStatus = false;
        m_loadedOnce = true;
        refreshStatus();
    }

    void AutostartPanel::refreshStatus()
    {
        // 读取请求只携带程序枚举；同一时间只保留最新一次请求。
        setBusy(true, ks::i18n::sourceText(QStringLiteral("正在读取自启状态…")));
        const Target requestTarget = m_target;
        const std::uint64_t ticket = m_queryOperation->submit<Target, TargetStatus>(
            requestTarget,
            [](const Target& target, const ks::ui::AsyncOperationToken&)
            {
                return ks::autostart::queryTargetStatus(target);
            },
            [this](const TargetStatus& status, std::uint64_t)
            {
                // 结果与当前选择的程序不一致时丢弃，等待新的读取。
                if (status.target != m_target)
                {
                    return true;
                }
                setBusy(false, QString());
                applyStatus(status);
                const QString readTime = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
                if (!m_pendingActionMessage.isEmpty())
                {
                    // 刚完成写入/撤销：保留操作结果，并补上重新读取的时间。
                    showResultMessage(m_pendingActionRole,
                        ks::i18n::sourceText(QStringLiteral("%1（%2 已重新读取）")).arg(m_pendingActionMessage, readTime));
                    m_pendingActionMessage.clear();
                    m_pendingActionRole = 0;
                    return true;
                }
                showResultMessage(static_cast<int>(ks::ui::StatusRole::Idle),
                    ks::i18n::sourceText(QStringLiteral("读取于 %1")).arg(readTime));
                return true;
            },
            [this](std::exception_ptr)
            {
                // 读取失败时放弃待显示的操作结果，避免旧结果掩盖读取失败。
                setBusy(false, QString());
                m_pendingActionMessage.clear();
                m_pendingActionRole = 0;
                showResultMessage(static_cast<int>(ks::ui::StatusRole::Error),
                    ks::i18n::sourceText(QStringLiteral("读取自启状态失败，可以点刷新重试。")));
            });
        if (ticket == 0)
        {
            setBusy(false, QString());
        }
    }

    void AutostartPanel::applyStatus(const TargetStatus& status)
    {
        // 保存结果并刷新状态列；行顺序与后端 methods 顺序一致。
        m_status = status;
        m_hasStatus = true;
        for (const MethodStatus& methodStatus : status.methods)
        {
            const int row = methodIndex(methodStatus.method);
            QTableWidgetItem* stateItem = m_methodTable->item(row, kColumnState);
            if (stateItem != nullptr)
            {
                stateItem->setText(stateText(methodStatus));
                stateItem->setToolTip(methodStatus.targetPath);
            }
        }

        // 提醒：程序缺失 > 重复启用 > 主程序自动请求管理员的影响；HUD 另外说明用哪个键显示。
        int enabledCount = 0;
        for (const MethodStatus& methodStatus : status.methods)
        {
            if (methodStatus.state == EntryState::PointsHere)
            {
                ++enabledCount;
            }
        }
        QString notice;
        ks::ui::StatusRole noticeRole = ks::ui::StatusRole::Info;
        if (!status.executableExists)
        {
            notice = ks::i18n::sourceText(QStringLiteral("未找到 %1，无法为它设置自启。")).arg(status.executablePath);
            noticeRole = ks::ui::StatusRole::Warning;
        }
        else if (enabledCount >= 2)
        {
            notice = ks::i18n::sourceText(QStringLiteral("已同时启用 %1 种方式，登录时会重复启动，建议只保留一种。")).arg(enabledCount);
            noticeRole = ks::ui::StatusRole::Warning;
        }
        else if (status.target == Target::MainProgram)
        {
            notice = ks::i18n::sourceText(QStringLiteral(
                "KSword 默认在启动时请求管理员权限：用 Run 键或启动文件夹自启，登录后会弹一次确认；用计划任务不会。"));
        }
        if (status.target == Target::Hud && status.executableExists)
        {
            // HUD 启动后没有可见窗口，有其它提醒时也要保留按键说明，另起一行。
            const QString hudKeyHint = ks::i18n::sourceText(QStringLiteral(
                "HUD 启动后在后台运行，按右 Ctrl 显示或隐藏，在 HUD 上点右键可以退出。"));
            notice = notice.isEmpty() ? hudKeyHint : notice + QLatin1Char('\n') + hudKeyHint;
        }
        m_noticeLabel->setText(notice);
        m_noticeLabel->setVisible(!notice.isEmpty());
        ks::ui::ApplyStatusRole(m_noticeLabel, noticeRole);

        updateSelectionDetail();
        updateActionButtons();
    }

    bool AutostartPanel::selectedMethod(Method* method) const
    {
        // 单选表格：取当前行，超出范围视为没有选中。
        const int row = m_methodTable != nullptr ? m_methodTable->currentRow() : -1;
        if (row < 0 || row >= static_cast<int>(std::size(kAllMethods)) || method == nullptr)
        {
            return false;
        }
        *method = kAllMethods[row];
        return true;
    }

    void AutostartPanel::updateSelectionDetail()
    {
        // 说明 = 区别 + 写入位置 + 实际指向（有结果时）。
        Method method = Method::RunKey;
        if (m_detailLabel == nullptr || !selectedMethod(&method))
        {
            return;
        }
        QStringList lines;
        lines.append(methodExplanation(method));
        if (m_hasStatus)
        {
            const MethodStatus& status = m_status.methods.value(methodIndex(method));
            if (!status.location.isEmpty())
            {
                lines.append(ks::i18n::sourceText(QStringLiteral("位置：%1")).arg(status.location));
            }
            if (!status.targetPath.isEmpty())
            {
                lines.append(ks::i18n::sourceText(QStringLiteral("指向：%1")).arg(status.targetPath));
            }
            // 会以管理员运行的方式（计划任务，以及主程序的 Run 键与启动文件夹）：程序位置普通权限也能改写时，
            // 写入被禁止，已有的项建议撤销。
            if (ks::autostart::methodRequiresProtectedLocation(m_target, method) && m_status.executableExists
                && !ks::autostart::elevatedLaunchAllowed(m_status.elevatedLaunchSafety))
            {
                if (status.state == EntryState::Missing)
                {
                    lines.append(unsafeLocationText(m_status.elevatedLaunchSafety));
                    if (method != Method::ScheduledTask)
                    {
                        lines.append(ks::i18n::sourceText(QStringLiteral(
                            "KSword 默认在启动时请求管理员权限，这种方式同样要求程序目录只有管理员能改。")));
                    }
                }
                else
                {
                    lines.append(method == Method::ScheduledTask
                        ? ks::i18n::sourceText(QStringLiteral("现有计划任务有风险：程序所在目录普通权限也能改写，建议撤销。"))
                        : ks::i18n::sourceText(QStringLiteral("现有自启项有风险：程序所在目录普通权限也能改写，KSword 启动后会请求管理员权限，建议撤销。")));
                }
            }
        }
        m_detailLabel->setText(lines.join(QLatin1Char('\n')));
    }

    void AutostartPanel::updateActionButtons()
    {
        // 忙碌或尚未读取时都不允许改动系统设置。
        Method method = Method::RunKey;
        const bool hasSelection = selectedMethod(&method);
        const bool ready = !m_busy && m_hasStatus && hasSelection;
        EntryState state = EntryState::Missing;
        if (ready)
        {
            state = m_status.methods.value(methodIndex(method)).state;
        }
        // 会以管理员运行的方式（计划任务，以及主程序的 Run 键与启动文件夹）还要求程序位置只有管理员能改，否则不允许写入。
        const bool locationAllowed = !ready || !ks::autostart::methodRequiresProtectedLocation(m_target, method)
            || ks::autostart::elevatedLaunchAllowed(m_status.elevatedLaunchSafety);
        if (m_enableButton != nullptr)
        {
            m_enableButton->setEnabled(ready && m_status.executableExists && state != EntryState::PointsHere && locationAllowed);
        }
        if (m_disableButton != nullptr)
        {
            m_disableButton->setEnabled(ready && state != EntryState::Missing);
        }
        if (m_refreshButton != nullptr)
        {
            m_refreshButton->setEnabled(!m_busy);
        }
    }

    void AutostartPanel::setBusy(const bool busy, const QString& message)
    {
        // 忙碌提示放在状态行，按钮随之禁用。
        m_busy = busy;
        if (busy && !message.isEmpty())
        {
            showResultMessage(static_cast<int>(ks::ui::StatusRole::Info), message);
        }
        updateActionButtons();
    }

    void AutostartPanel::showResultMessage(const int statusRole, const QString& message)
    {
        // 文字与语义色分别设置，颜色由全局状态色规则下发。
        if (m_statusLabel == nullptr)
        {
            return;
        }
        m_statusLabel->setText(message);
        ks::ui::ApplyStatusRole(m_statusLabel, static_cast<ks::ui::StatusRole>(statusRole));
    }

    void AutostartPanel::runAction(const bool enable)
    {
        // 冻结本次操作的目标：程序、方式与写入位置都取自点击时的结果。
        Method method = Method::RunKey;
        if (m_busy || !m_hasStatus || !selectedMethod(&method))
        {
            return;
        }
        const MethodStatus methodStatus = m_status.methods.value(methodIndex(method));
        const QString programName = targetName(m_target);
        const QString methodText = methodName(method);

        // 确认框：写明目标、位置、登录后的效果以及能否撤销。
        QStringList detailLines;
        if (!methodStatus.location.isEmpty())
        {
            detailLines.append(ks::i18n::sourceText(QStringLiteral("位置：%1")).arg(methodStatus.location));
        }
        if (enable)
        {
            if (method == Method::ScheduledTask)
            {
                detailLines.append(ks::i18n::sourceText(QStringLiteral(
                    "KSword 没有以管理员运行时，Windows 会弹出一次管理员确认。下次登录后以最高权限启动 %1。")).arg(programName));
            }
            else
            {
                detailLines.append(ks::i18n::sourceText(QStringLiteral("下次登录后以普通权限启动 %1。")).arg(programName));
            }
            detailLines.append(ks::i18n::sourceText(QStringLiteral("之后可以在此页撤销。")));
        }
        else
        {
            if (method == Method::ScheduledTask)
            {
                detailLines.append(ks::i18n::sourceText(QStringLiteral("Windows 会弹出管理员确认。")));
            }
            detailLines.append(ks::i18n::sourceText(QStringLiteral("只删除 KSword 写入的这一项，不影响其它程序。")));
        }
        QMessageBox confirmBox(this);
        confirmBox.setIcon(QMessageBox::Question);
        confirmBox.setWindowTitle(enable
            ? ks::i18n::sourceText(QStringLiteral("确认写入自启"))
            : ks::i18n::sourceText(QStringLiteral("确认撤销自启")));
        confirmBox.setText(enable
            ? ks::i18n::sourceText(QStringLiteral("为 %1 启用“%2”？")).arg(programName, methodText)
            : ks::i18n::sourceText(QStringLiteral("撤销 %1 的“%2”？")).arg(programName, methodText));
        confirmBox.setInformativeText(detailLines.join(QLatin1Char('\n')));
        QPushButton* confirmButton = confirmBox.addButton(enable
            ? ks::i18n::sourceText(QStringLiteral("启用自启"))
            : ks::i18n::sourceText(QStringLiteral("撤销自启")), QMessageBox::AcceptRole);
        QPushButton* cancelButton = confirmBox.addButton(ks::i18n::sourceText(QStringLiteral("取消")), QMessageBox::RejectRole);
        confirmBox.setDefaultButton(cancelButton);
        confirmBox.setEscapeButton(cancelButton);
        confirmBox.exec();
        if (confirmBox.clickedButton() != confirmButton)
        {
            return;
        }

        // 提交事务：请求只含值；管理员确认框归属到本窗口，避免被主窗口盖住。
        ActionRequest request;
        request.target = m_target;
        request.method = method;
        request.enable = enable;
        request.ownerWindow = static_cast<quintptr>(window()->winId());
        setBusy(true, enable
            ? ks::i18n::sourceText(QStringLiteral("正在写入自启项…"))
            : ks::i18n::sourceText(QStringLiteral("正在撤销自启项…")));
        kLogEvent actionEvent;
        const std::uint64_t ticket = m_actionOperation->submitTransaction<ActionRequest, ActionReceipt>(
            request,
            [](const ActionRequest& value)
            {
                ActionReceipt receipt;
                receipt.request = value;
                receipt.result = value.enable
                    ? ks::autostart::enableMethod(value.target, value.method, value.ownerWindow)
                    : ks::autostart::disableMethod(value.target, value.method, value.ownerWindow);
                return receipt;
            },
            [this, actionEvent](const ActionReceipt& receipt, std::uint64_t)
            {
                setBusy(false, QString());
                const QString program = targetName(receipt.request.target);
                const QString methodLabel = methodName(receipt.request.method);
                // 每次操作写一条日志，便于在日志页追溯写入过哪些系统位置。
                info << actionEvent
                    << ks::i18n::sourceText(QStringLiteral("[Taskbar 介绍] 自启操作：程序 %1，方式 %2，写入 %3，结果 %4，错误码 %5"))
                        .arg(program, methodLabel)
                        .arg(receipt.request.enable ? 1 : 0)
                        .arg(static_cast<int>(receipt.result.outcome))
                        .arg(errorCodeText(receipt.result.errorCode)).toStdString()
                    << eol;
                // resultRole / resultMessage：本次操作的结果分类与提示文字。
                ks::ui::StatusRole resultRole = ks::ui::StatusRole::Error;
                QString resultMessage;
                switch (receipt.result.outcome)
                {
                case ActionOutcome::Succeeded:
                    resultRole = ks::ui::StatusRole::Success;
                    resultMessage = receipt.request.enable
                        ? ks::i18n::sourceText(QStringLiteral("已为 %1 启用“%2”。")).arg(program, methodLabel)
                        : ks::i18n::sourceText(QStringLiteral("已撤销 %1 的“%2”。")).arg(program, methodLabel);
                    break;
                case ActionOutcome::Cancelled:
                    resultRole = ks::ui::StatusRole::Warning;
                    resultMessage = ks::i18n::sourceText(QStringLiteral("管理员确认被取消，没有做任何更改。"));
                    break;
                case ActionOutcome::UnsafeLocation:
                    resultRole = ks::ui::StatusRole::Warning;
                    resultMessage = unsafeLocationText(ks::autostart::LocationSafety::UserWritable);
                    break;
                case ActionOutcome::Failed:
                default:
                    resultRole = ks::ui::StatusRole::Error;
                    resultMessage = ks::i18n::sourceText(QStringLiteral("操作没有完成（错误码 %1）。可以重试，或换一种方式。"))
                        .arg(errorCodeText(receipt.result.errorCode));
                    break;
                }
                showResultMessage(static_cast<int>(resultRole), resultMessage);
                // 结果以重新读取为准：成功、取消或失败后都刷新一次表格，
                // 读取完成时继续显示本次操作的结果，而不是换成“读取于”。
                if (receipt.request.target == m_target)
                {
                    m_pendingActionMessage = resultMessage;
                    m_pendingActionRole = static_cast<int>(resultRole);
                    refreshStatus();
                }
                return true;
            },
            [this](std::exception_ptr)
            {
                setBusy(false, QString());
                showResultMessage(static_cast<int>(ks::ui::StatusRole::Error),
                    ks::i18n::sourceText(QStringLiteral("操作没有完成，可以重试，或换一种方式。")));
                refreshStatus();
            });
        if (ticket == 0)
        {
            setBusy(false, QString());
            showResultMessage(static_cast<int>(ks::ui::StatusRole::Warning),
                ks::i18n::sourceText(QStringLiteral("上一个操作还在进行，请稍后再试。")));
        }
    }
}
