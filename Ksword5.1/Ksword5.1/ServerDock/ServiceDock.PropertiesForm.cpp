// ============================================================
// ServiceDock.PropertiesForm.cpp
// 作用：
// 1) 构建服务详情“常规 / 登录 / 恢复”三个可编辑页签：顶部固定动作行 + 可滚动的详情卡片；
// 2) 卡片内的字段统一由 ParameterForm 排列，每个字段带一行说明；启动类型与失败动作使用
//    EnumValueCombo（带选项说明与风险标记），天数与分钟数使用十进制 NumericValueEdit；
// 3) 与当前选择无关的字段直接隐藏整行（例如非“自动”时的延迟启动、没有“运行程序”时的程序路径）；
// 4) 提供登录帐户选择对话框与恢复程序浏览入口。
// 回填、应用与校验仍由 ServiceDock.Properties.cpp / ServiceDock.Properties.Apply.cpp 负责。
// ============================================================

#include "ServiceDock.Internal.h"
#include "../UI/CodeTextEdit.h"
#include "../UI/DetailPresentation.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/ToolbarMetrics.h"

#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QGroupBox>
#include <QPushButton>

using namespace service_dock_detail;

namespace
{
    // addCardDescription 作用：
    // - 在详情卡片标题下加一行次级说明，写明这张卡片用来做什么；
    // - 调用方式：CreateDetailCard 之后、加入字段表单之前调用；
    // - 入参：card 为 CreateDetailCard 返回的卡片；description 为说明中文源文；
    // - 返回：无。卡片没有纵向布局时直接返回。
    void addCardDescription(QWidget* card, const QString& description)
    {
        // cardLayout：卡片自带的纵向布局（标题已在其中）。
        auto* cardLayout = qobject_cast<QVBoxLayout*>(card->layout());
        if (cardLayout == nullptr)
        {
            return;
        }

        // descriptionLabel：卡片说明，颜色与字号由参数区次级文字入口统一管理。
        auto* descriptionLabel = new QLabel(description, card);
        descriptionLabel->setWordWrap(true);
        descriptionLabel->setMinimumWidth(0);
        ks::ui::StyleParameterSecondaryText(descriptionLabel);
        cardLayout->addWidget(descriptionLabel);
    }

    // createCardForm 作用：
    // - 在详情卡片内放一张字段表单，表单只取自然高度，窄窗自动改为标签在上；
    // - 入参：card 为 CreateDetailCard 返回的卡片；
    // - 返回：新建的字段表单，归卡片所有。
    ks::ui::ParameterForm* createCardForm(QWidget* card)
    {
        // form：卡片内的字段表单。
        auto* form = new ks::ui::ParameterForm(card);
        auto* cardLayout = qobject_cast<QVBoxLayout*>(card->layout());
        if (cardLayout != nullptr)
        {
            cardLayout->addWidget(form);
        }
        return form;
    }

    // buildRecoveryActionCombo 作用：
    // - 构建恢复动作下拉框，三组失败动作共用一套选项；
    // - 选项数值即 SC_ACTION_TYPE，“重新启动计算机”标记为风险选项；
    // - 入参：parentWidget 父控件；
    // - 返回：新建的下拉框，只能选列表中的动作。
    ks::ui::EnumValueCombo* buildRecoveryActionCombo(QWidget* parentWidget)
    {
        // comboBox：失败动作下拉框，选项文字不附数值。
        auto* comboBox = new ks::ui::EnumValueCombo(parentWidget);
        comboBox->setRawInputAllowed(false);
        comboBox->setValueDisplayRadix(0);
        comboBox->addOption(SC_ACTION_NONE, QStringLiteral("无操作"), QStringLiteral("失败时不做任何处理"));
        comboBox->addOption(SC_ACTION_RESTART, QStringLiteral("重新启动服务"), QStringLiteral("等待设定的分钟数后重新启动该服务"));
        comboBox->addOption(SC_ACTION_RUN_COMMAND, QStringLiteral("运行程序"), QStringLiteral("运行“程序”卡片中指定的程序"));
        comboBox->addOption(SC_ACTION_REBOOT, QStringLiteral("重新启动计算机"), QStringLiteral("服务失败会让整台电脑重启"), true);
        ks::ui::StylePrimaryCombo(comboBox);
        return comboBox;
    }

    // recoveryActionOf 作用：
    // - 读取失败动作下拉框当前选中的动作；
    // - 入参：comboBox 失败动作下拉框，可为空；
    // - 返回：当前动作；为空或没有合法选项时返回 SC_ACTION_NONE。
    SC_ACTION_TYPE recoveryActionOf(const ks::ui::EnumValueCombo* comboBox)
    {
        if (comboBox == nullptr)
        {
            return SC_ACTION_NONE;
        }
        bool valid = false; // valid：下拉框当前是否对应合法选项。
        const qint64 actionValue = comboBox->value(&valid);
        return valid ? static_cast<SC_ACTION_TYPE>(actionValue) : SC_ACTION_NONE;
    }
}

// initializeGeneralTab 作用：
// - 构建“常规”页：服务控制动作行、常规字段表单（名称/路径/描述/启动类型/延迟启动）与只读状态卡片；
// - 调用方式：initializeDetailTabs 创建页签时调用一次；无入参、无返回值。
void ServiceDock::initializeGeneralTab()
{
    QVBoxLayout* rootLayout = new QVBoxLayout(m_generalTabPage);
    rootLayout->setContentsMargins(16, 12, 16, 12);
    rootLayout->setSpacing(12);

    // ---- 顶部固定动作行：服务控制在左，重载与保存在右 ----
    QWidget* actionRowWidget = new QWidget(m_generalTabPage);
    QHBoxLayout* actionRowLayout = new QHBoxLayout(actionRowWidget);
    actionRowLayout->setContentsMargins(0, 0, 0, 0);
    actionRowLayout->setSpacing(6);

    m_generalStartButton = buildPropertyActionButton(actionRowWidget, ":/Icon/process_start.svg", QStringLiteral("启动当前服务"));
    m_generalStopButton = buildPropertyActionButton(actionRowWidget, ":/Icon/process_terminate.svg", QStringLiteral("停止当前服务"));
    m_generalPauseButton = buildPropertyActionButton(actionRowWidget, ":/Icon/process_pause.svg", QStringLiteral("暂停当前服务"));
    m_generalContinueButton = buildPropertyActionButton(actionRowWidget, ":/Icon/process_resume.svg", QStringLiteral("继续当前服务"));
    m_generalReloadButton = buildPropertyActionButton(actionRowWidget, ":/Icon/process_refresh.svg", QStringLiteral("重载当前服务属性"));
    m_generalApplyButton = buildPropertyActionButton(actionRowWidget, ":/Icon/codeeditor_save.svg", QStringLiteral("应用常规页修改"));

    actionRowLayout->addWidget(m_generalStartButton);
    actionRowLayout->addWidget(m_generalStopButton);
    actionRowLayout->addWidget(m_generalPauseButton);
    actionRowLayout->addWidget(m_generalContinueButton);
    actionRowLayout->addStretch(1);
    actionRowLayout->addWidget(m_generalReloadButton);
    actionRowLayout->addWidget(m_generalApplyButton);
    ks::ui::NormalizeToolbarRow(actionRowLayout);
    rootLayout->addWidget(actionRowWidget, 0);

    // ---- 常规配置卡片：字段表单，正文仅有这一层滚动 ----
    QVBoxLayout* body = createServiceCardBody(m_generalTabPage, rootLayout);
    QWidget* generalCard = ks::ui::CreateDetailCard(QStringLiteral("常规"), m_generalTabPage);
    addCardDescription(generalCard, QStringLiteral("服务的名称、说明与启动方式"));
    ks::ui::ParameterForm* generalForm = createCardForm(generalCard);
    body->addWidget(generalCard);

    // 名称、路径与描述字段：服务名和路径只读，显示名和描述可修改。
    m_generalServiceNameEdit = new QLineEdit(generalForm);
    m_generalServiceNameEdit->setReadOnly(true);
    m_generalDisplayNameEdit = new QLineEdit(generalForm);
    m_generalBinaryPathEdit = new QLineEdit(generalForm);
    m_generalBinaryPathEdit->setReadOnly(true);
    for (QLineEdit* input : {m_generalServiceNameEdit, m_generalDisplayNameEdit, m_generalBinaryPathEdit})
    {
        ks::ui::StyleStandaloneInput(input);
    }
    auto* descriptionEditor = new CodeTextEdit(generalForm);
    descriptionEditor->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
    descriptionEditor->setLineNumbersVisible(false);
    descriptionEditor->setCompactMode(true);
    m_generalDescriptionEdit = descriptionEditor;
    m_generalDescriptionEdit->setMinimumHeight(72);
    m_generalDescriptionEdit->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);

    // 启动类型：只能选三种可写的启动方式，“禁用”带风险标记；说明行跟随当前选项。
    m_generalStartTypeCombo = new ks::ui::EnumValueCombo(generalForm);
    m_generalStartTypeCombo->setRawInputAllowed(false);
    m_generalStartTypeCombo->setValueDisplayRadix(0);
    m_generalStartTypeCombo->addOption(SERVICE_AUTO_START, QStringLiteral("自动"), QStringLiteral("开机时自动启动"));
    m_generalStartTypeCombo->addOption(SERVICE_DEMAND_START, QStringLiteral("手动"), QStringLiteral("由程序或用户按需启动"));
    m_generalStartTypeCombo->addOption(SERVICE_DISABLED, QStringLiteral("禁用"), QStringLiteral("禁止启动，依赖它的服务也无法启动"), true);
    ks::ui::StylePrimaryCombo(m_generalStartTypeCombo);
    m_generalDelayedAutoCheck = new QCheckBox(QStringLiteral("延迟自动启动"), generalForm);

    generalForm->addField(QStringLiteral("服务名"), m_generalServiceNameEdit,
        QStringLiteral("服务的内部名称，不能修改"));
    generalForm->addField(QStringLiteral("显示名"), m_generalDisplayNameEdit,
        QStringLiteral("服务列表中显示的名称，不能为空"));
    generalForm->addField(QStringLiteral("路径"), m_generalBinaryPathEdit,
        QStringLiteral("服务程序的命令行，此处只读"));
    generalForm->addField(QStringLiteral("描述"), m_generalDescriptionEdit,
        QStringLiteral("服务的说明文字，可留空"));
    generalForm->addField(QStringLiteral("启动类型"), m_generalStartTypeCombo);
    // 延迟自动启动只对“自动”有意义，其它启动类型时整行隐藏。
    m_generalDelayedAutoRow = generalForm->addWideField(m_generalDelayedAutoCheck,
        QStringLiteral("开机后延迟一段时间再启动该服务，可减轻开机瞬间的负载"));

    // ---- 状态卡片：只读值，宽窗分两列，收窄后恢复完整顺序 ----
    m_generalStateValueLabel = new QLabel(QStringLiteral("-"), m_generalTabPage);
    m_generalPidValueLabel = new QLabel(QStringLiteral("-"), m_generalTabPage);
    m_generalAccountValueLabel = new QLabel(QStringLiteral("-"), m_generalTabPage);
    m_generalTypeValueLabel = new QLabel(QStringLiteral("-"), m_generalTabPage);
    m_generalErrorControlValueLabel = new QLabel(QStringLiteral("-"), m_generalTabPage);
    QWidget* stateCard = ks::ui::CreateDetailCard(QStringLiteral("状态"), m_generalTabPage);
    QFormLayout* first = nullptr;
    QFormLayout* second = nullptr;
    ks::ui::AddDetailFieldColumns(stateCard, first, second);
    for (QLabel* value : {m_generalStateValueLabel, m_generalPidValueLabel,
        m_generalAccountValueLabel, m_generalTypeValueLabel, m_generalErrorControlValueLabel})
    {
        configureServiceValue(value);
    }
    first->addRow(QStringLiteral("状态"), m_generalStateValueLabel);
    first->addRow(QStringLiteral("PID"), m_generalPidValueLabel);
    first->addRow(QStringLiteral("账户"), m_generalAccountValueLabel);
    second->addRow(QStringLiteral("类型"), m_generalTypeValueLabel);
    second->addRow(QStringLiteral("错误控制"), m_generalErrorControlValueLabel);
    body->addWidget(stateCard);

    // ---- 信号连接：动作按钮与启动类型切换 ----
    connect(m_generalStartButton, &QToolButton::clicked, this, [this]() { startSelectedService(); });
    connect(m_generalStopButton, &QToolButton::clicked, this, [this]() { stopSelectedService(); });
    connect(m_generalPauseButton, &QToolButton::clicked, this, [this]() { pauseSelectedService(); });
    connect(m_generalContinueButton, &QToolButton::clicked, this, [this]() { continueSelectedService(); });
    connect(m_generalReloadButton, &QToolButton::clicked, this, [this]() { refreshSelectedService(); });
    connect(m_generalApplyButton, &QToolButton::clicked, this, [this]() { applyGeneralTabChanges(); });
    connect(m_generalStartTypeCombo, &ks::ui::EnumValueCombo::valueChanged, this, [this](qint64) { refreshGeneralTabUiState(); });
}

// initializeLogonTab 作用：
// - 构建“登录”页：登录身份卡片（本地系统帐户/此帐户、桌面交互）与仅“此帐户”时显示的帐户卡片；
// - 调用方式：initializeDetailTabs 创建页签时调用一次；无入参、无返回值。
void ServiceDock::initializeLogonTab()
{
    QVBoxLayout* rootLayout = new QVBoxLayout(m_logonTabPage);
    rootLayout->setContentsMargins(16, 12, 16, 12);
    rootLayout->setSpacing(12);

    // ---- 顶部固定动作行：重载与保存 ----
    QWidget* actionRowWidget = new QWidget(m_logonTabPage);
    QHBoxLayout* actionRowLayout = new QHBoxLayout(actionRowWidget);
    actionRowLayout->setContentsMargins(0, 0, 0, 0);
    actionRowLayout->setSpacing(6);
    m_logonReloadButton = buildPropertyActionButton(actionRowWidget, ":/Icon/process_refresh.svg", QStringLiteral("重载登录页属性"));
    m_logonApplyButton = buildPropertyActionButton(actionRowWidget, ":/Icon/codeeditor_save.svg", QStringLiteral("应用登录页修改"));
    // 逐页引导目标：登录页应用按钮
    m_logonApplyButton->setProperty("ks_tour_target", QStringLiteral("ks_service_logon_apply"));
    actionRowLayout->addStretch(1);
    actionRowLayout->addWidget(m_logonReloadButton);
    actionRowLayout->addWidget(m_logonApplyButton);
    ks::ui::NormalizeToolbarRow(actionRowLayout);
    rootLayout->addWidget(actionRowWidget, 0);

    // ---- 登录身份卡片：二选一的身份 + 仅本地系统帐户可用的桌面交互 ----
    QVBoxLayout* body = createServiceCardBody(m_logonTabPage, rootLayout);
    QWidget* identityCard = ks::ui::CreateDetailCard(QStringLiteral("登录"), m_logonTabPage);
    addCardDescription(identityCard, QStringLiteral("服务运行时使用的帐户"));
    ks::ui::ParameterForm* identityForm = createCardForm(identityCard);
    body->addWidget(identityCard);

    m_logonLocalSystemRadio = new QRadioButton(QStringLiteral("本地系统帐户"), identityForm);
    m_logonAccountRadio = new QRadioButton(QStringLiteral("此帐户"), identityForm);
    m_logonLocalSystemRadio->setToolTip(QStringLiteral("以系统内置的高权限帐户运行该服务"));
    m_logonAccountRadio->setToolTip(QStringLiteral("改用下方指定的用户帐户运行该服务"));
    m_logonDesktopInteractCheck = new QCheckBox(QStringLiteral("允许服务与桌面交互"), identityForm);

    // 两个单选框放进同一个容器，彼此自动互斥；不伸展，按文字自然宽度排列。
    identityForm->addField(QStringLiteral("登录身份"),
        ks::ui::ParameterForm::combineFields({ m_logonLocalSystemRadio, m_logonAccountRadio }, -1, identityForm),
        QStringLiteral("选择服务运行时使用的帐户，服务下次启动时生效"));
    m_logonDesktopInteractRow = identityForm->addWideField(m_logonDesktopInteractCheck,
        QStringLiteral("允许该服务在当前登录用户的桌面上显示窗口（较老的机制，现代系统通常无效）"));

    // ---- 帐户卡片：仅选择“此帐户”时显示 ----
    m_logonAccountEdit = new QLineEdit(m_logonTabPage);
    m_logonPasswordEdit = new QLineEdit(m_logonTabPage);
    m_logonPasswordEdit->setEchoMode(QLineEdit::Password);
    m_logonConfirmPasswordEdit = new QLineEdit(m_logonTabPage);
    m_logonConfirmPasswordEdit->setEchoMode(QLineEdit::Password);
    for (QLineEdit* input : {m_logonAccountEdit, m_logonPasswordEdit, m_logonConfirmPasswordEdit})
    {
        ks::ui::StyleStandaloneInput(input);
    }
    m_logonBrowseButton = buildPropertyActionButton(m_logonTabPage, ":/Icon/process_open_folder.svg", QStringLiteral("输入或浏览服务登录帐户"));

    m_logonCredentialsCard = ks::ui::CreateDetailCard(QStringLiteral("帐户"), m_logonTabPage);
    addCardDescription(m_logonCredentialsCard, QStringLiteral("指定帐户的名称与密码"));
    ks::ui::ParameterForm* credentialsForm = createCardForm(m_logonCredentialsCard);
    credentialsForm->addField(QStringLiteral("帐户"),
        ks::ui::ParameterForm::combineFields({ m_logonAccountEdit, m_logonBrowseButton }, 0, credentialsForm),
        QStringLiteral("填写本机帐户或域帐户的名称"));
    credentialsForm->addField(QStringLiteral("密码"), m_logonPasswordEdit,
        QStringLiteral("帐户不变时留空表示不修改密码"));
    credentialsForm->addField(QStringLiteral("确认密码"), m_logonConfirmPasswordEdit,
        QStringLiteral("再输入一次密码，防止输错"));
    body->addWidget(m_logonCredentialsCard);

    // 两张卡片的标签列对齐，切换身份时字段起点不跳动。
    ks::ui::ParameterForm::alignLabelColumns({ identityForm, credentialsForm });

    connect(m_logonLocalSystemRadio, &QRadioButton::toggled, this, [this](bool) { refreshLogonTabUiState(); });
    connect(m_logonAccountRadio, &QRadioButton::toggled, this, [this](bool) { refreshLogonTabUiState(); });
    connect(m_logonBrowseButton, &QToolButton::clicked, this, [this]() { browseLogonAccount(); });
    connect(m_logonReloadButton, &QToolButton::clicked, this, [this]() { refreshSelectedService(); });
    connect(m_logonApplyButton, &QToolButton::clicked, this, [this]() { applyLogonTabChanges(); });
}

// initializeRecoveryTab 作用：
// - 构建“恢复”页：三次失败动作、计数重置与重启等待的恢复卡片，以及按动作显示的程序卡片；
// - 调用方式：initializeDetailTabs 创建页签时调用一次；无入参、无返回值。
void ServiceDock::initializeRecoveryTab()
{
    QVBoxLayout* rootLayout = new QVBoxLayout(m_recoveryTabPage);
    rootLayout->setContentsMargins(16, 12, 16, 12);
    rootLayout->setSpacing(12);

    // ---- 顶部固定动作行与读取状态 ----
    QWidget* actionRowWidget = new QWidget(m_recoveryTabPage);
    QHBoxLayout* actionRowLayout = new QHBoxLayout(actionRowWidget);
    actionRowLayout->setContentsMargins(0, 0, 0, 0);
    actionRowLayout->setSpacing(6);
    m_recoveryReloadButton = buildPropertyActionButton(actionRowWidget, ":/Icon/process_refresh.svg", QStringLiteral("重载恢复页属性"));
    m_recoveryApplyButton = buildPropertyActionButton(actionRowWidget, ":/Icon/codeeditor_save.svg", QStringLiteral("应用恢复页修改"));
    // 逐页引导目标：恢复页应用按钮
    m_recoveryApplyButton->setProperty("ks_tour_target", QStringLiteral("ks_service_recovery_apply"));
    actionRowLayout->addStretch(1);
    actionRowLayout->addWidget(m_recoveryReloadButton);
    actionRowLayout->addWidget(m_recoveryApplyButton);
    ks::ui::NormalizeToolbarRow(actionRowLayout);
    rootLayout->addWidget(actionRowWidget, 0);
    m_recoveryStatusLabel = new QLabel(m_recoveryTabPage);
    m_recoveryStatusLabel->setWordWrap(true);
    rootLayout->addWidget(m_recoveryStatusLabel, 0);

    // ---- 恢复卡片：三次失败动作、计数重置与重启等待 ----
    QVBoxLayout* body = createServiceCardBody(m_recoveryTabPage, rootLayout);
    m_recoveryFields = body->parentWidget();
    QWidget* failureCard = ks::ui::CreateDetailCard(QStringLiteral("恢复"), m_recoveryTabPage);
    addCardDescription(failureCard, QStringLiteral("服务意外停止后按失败次数执行的操作"));
    ks::ui::ParameterForm* failureForm = createCardForm(failureCard);
    body->addWidget(failureCard);

    m_recoveryFirstActionCombo = buildRecoveryActionCombo(failureForm);
    m_recoverySecondActionCombo = buildRecoveryActionCombo(failureForm);
    m_recoverySubsequentActionCombo = buildRecoveryActionCombo(failureForm);

    // 天数与分钟数：十进制整数，范围沿用原输入框（0~3650 天、0~1440 分钟）。
    m_recoveryResetDaysEdit = new ks::ui::NumericValueEdit(failureForm, 10);
    m_recoveryResetDaysEdit->setRange(0, 3650);
    m_recoveryResetDaysEdit->setUnitSuffix(QStringLiteral("天"));
    m_recoveryResetDaysEdit->setValue(0);
    m_recoveryRestartMinutesEdit = new ks::ui::NumericValueEdit(failureForm, 10);
    m_recoveryRestartMinutesEdit->setRange(0, 1440);
    m_recoveryRestartMinutesEdit->setUnitSuffix(QStringLiteral("分钟"));
    m_recoveryRestartMinutesEdit->setValue(1);
    ks::ui::StyleStandaloneInput(m_recoveryResetDaysEdit);
    ks::ui::StyleStandaloneInput(m_recoveryRestartMinutesEdit);
    m_recoveryFailureActionsFlagCheck = new QCheckBox(QStringLiteral("启用发生错误便停止时的操作"), failureForm);

    // 三个动作下拉框不另写说明：说明行显示当前选项的含义，“重新启动计算机”时标签变为风险色。
    failureForm->addField(QStringLiteral("第一次失败"), m_recoveryFirstActionCombo);
    failureForm->addField(QStringLiteral("第二次失败"), m_recoverySecondActionCombo);
    failureForm->addField(QStringLiteral("后续失败"), m_recoverySubsequentActionCombo);
    failureForm->addField(QStringLiteral("重置失败计数"), m_recoveryResetDaysEdit,
        QStringLiteral("经过这些天没有再失败后，把失败计数清零重新计算"));
    m_recoveryRestartMinutesRow = failureForm->addField(QStringLiteral("重启等待"), m_recoveryRestartMinutesEdit,
        QStringLiteral("选择“重新启动服务”时，等待多久再重启"));
    failureForm->addWideField(m_recoveryFailureActionsFlagCheck,
        QStringLiteral("服务以错误码异常结束时也触发上面的恢复操作；不勾选则只在崩溃时触发"));

    // ---- 程序卡片：重启消息与恢复程序，按所选动作逐行显示 ----
    m_recoveryRebootMessageEdit = new QLineEdit(m_recoveryTabPage);
    m_recoveryProgramEdit = new QLineEdit(m_recoveryTabPage);
    m_recoveryArgumentsEdit = new QLineEdit(m_recoveryTabPage);
    for (QLineEdit* input : {m_recoveryRebootMessageEdit, m_recoveryProgramEdit, m_recoveryArgumentsEdit})
    {
        ks::ui::StyleStandaloneInput(input);
    }
    m_recoveryAppendFailCountCheck = new QCheckBox(QStringLiteral("将失败计数附加到命令行结尾 (/fail=%1%)"), m_recoveryTabPage);
    m_recoveryBrowseProgramButton = buildPropertyActionButton(m_recoveryTabPage, ":/Icon/process_open_folder.svg", QStringLiteral("浏览恢复动作程序路径"));

    m_recoveryProgramCard = ks::ui::CreateDetailCard(QStringLiteral("程序"), m_recoveryTabPage);
    addCardDescription(m_recoveryProgramCard, QStringLiteral("“运行程序”与“重新启动计算机”的附加设置"));
    ks::ui::ParameterForm* programForm = createCardForm(m_recoveryProgramCard);
    m_recoveryRebootMessageRow = programForm->addField(QStringLiteral("重启消息"), m_recoveryRebootMessageEdit,
        QStringLiteral("重启计算机前向已登录用户显示的消息，可留空"));
    m_recoveryProgramRow = programForm->addField(QStringLiteral("程序"),
        ks::ui::ParameterForm::combineFields({ m_recoveryProgramEdit, m_recoveryBrowseProgramButton }, 0, programForm),
        QStringLiteral("失败时要运行的程序路径"));
    m_recoveryArgumentsRow = programForm->addField(QStringLiteral("命令行参数"), m_recoveryArgumentsEdit,
        QStringLiteral("传给程序的参数，可留空"));
    m_recoveryAppendFailCountRow = programForm->addWideField(m_recoveryAppendFailCountCheck,
        QStringLiteral("运行恢复程序时，在命令行末尾附加当前是第几次失败"));
    body->addWidget(m_recoveryProgramCard);

    // 两张卡片的标签列对齐。
    ks::ui::ParameterForm::alignLabelColumns({ failureForm, programForm });

    // ---- 信号连接：任一失败动作变化都重新决定哪些行可见 ----
    for (ks::ui::EnumValueCombo* actionCombo : {m_recoveryFirstActionCombo, m_recoverySecondActionCombo, m_recoverySubsequentActionCombo})
    {
        connect(actionCombo, &ks::ui::EnumValueCombo::valueChanged, this, [this](qint64) { refreshRecoveryTabUiState(); });
    }
    connect(m_recoveryBrowseProgramButton, &QToolButton::clicked, this, [this]() { browseRecoveryProgramPath(); });
    connect(m_recoveryReloadButton, &QToolButton::clicked, this, [this]() { refreshSelectedService(); });
    connect(m_recoveryApplyButton, &QToolButton::clicked, this, [this]() { applyRecoveryTabChanges(); });
}

// refreshGeneralTabUiState 作用：
// - 按启动类型决定“延迟自动启动”一行是否显示，非“自动”时同时取消勾选；
// - 调用方式：启动类型变化、回填常规页、切换选中服务后调用；无入参、无返回值。
void ServiceDock::refreshGeneralTabUiState()
{
    if (m_generalStartTypeCombo == nullptr || m_generalDelayedAutoCheck == nullptr)
    {
        return;
    }

    // startTypeValue / autoStartType：当前选中的启动类型，以及它是否为“自动”。
    const DWORD startTypeValue = static_cast<DWORD>(m_generalStartTypeCombo->value());
    const bool autoStartType = startTypeValue == SERVICE_AUTO_START;
    if (!autoStartType)
    {
        // 非“自动”时不提交延迟标志，同时隐藏整行。
        m_generalDelayedAutoCheck->setChecked(false);
    }
    if (m_generalDelayedAutoRow != nullptr)
    {
        m_generalDelayedAutoRow->setVisible(autoStartType);
    }
}

// refreshLogonTabUiState 作用：
// - 按登录身份显示桌面交互一行（仅本地系统帐户）或帐户卡片（仅此帐户）；
// - 调用方式：单选框切换、回填登录页、切换选中服务后调用；无入参、无返回值。
void ServiceDock::refreshLogonTabUiState()
{
    if (m_logonLocalSystemRadio == nullptr || m_logonAccountRadio == nullptr)
    {
        return;
    }

    // useLocalSystem / useCustomAccount：当前选择的登录身份。
    const bool useLocalSystem = m_logonLocalSystemRadio->isChecked();
    const bool useCustomAccount = m_logonAccountRadio->isChecked();
    if (!useLocalSystem)
    {
        // 桌面交互只对本地系统帐户有效，切走时清除勾选。
        m_logonDesktopInteractCheck->setChecked(false);
    }
    if (m_logonDesktopInteractRow != nullptr)
    {
        m_logonDesktopInteractRow->setVisible(useLocalSystem);
    }
    if (m_logonCredentialsCard != nullptr)
    {
        m_logonCredentialsCard->setVisible(useCustomAccount);
    }
}

// refreshRecoveryTabUiState 作用：
// - 按三次失败动作显示重启等待、重启消息、程序相关的行，两类附加设置都用不到时隐藏程序卡片；
// - 调用方式：任一失败动作变化、回填恢复页、切换选中服务后调用；无入参、无返回值。
void ServiceDock::refreshRecoveryTabUiState()
{
    // 三次失败动作的当前选择。
    const SC_ACTION_TYPE firstActionType = recoveryActionOf(m_recoveryFirstActionCombo);
    const SC_ACTION_TYPE secondActionType = recoveryActionOf(m_recoverySecondActionCombo);
    const SC_ACTION_TYPE subsequentActionType = recoveryActionOf(m_recoverySubsequentActionCombo);

    // hasRestartAction / hasRunProgramAction / hasRebootAction：任一次失败是否选了对应动作。
    const bool hasRestartAction =
        firstActionType == SC_ACTION_RESTART
        || secondActionType == SC_ACTION_RESTART
        || subsequentActionType == SC_ACTION_RESTART;
    const bool hasRunProgramAction =
        firstActionType == SC_ACTION_RUN_COMMAND
        || secondActionType == SC_ACTION_RUN_COMMAND
        || subsequentActionType == SC_ACTION_RUN_COMMAND;
    const bool hasRebootAction =
        firstActionType == SC_ACTION_REBOOT
        || secondActionType == SC_ACTION_REBOOT
        || subsequentActionType == SC_ACTION_REBOOT;

    // 只显示当前动作用得到的字段；程序卡片在两类附加设置都用不到时整块隐藏。
    if (m_recoveryRestartMinutesRow != nullptr)
    {
        m_recoveryRestartMinutesRow->setVisible(hasRestartAction);
    }
    if (m_recoveryRebootMessageRow != nullptr)
    {
        m_recoveryRebootMessageRow->setVisible(hasRebootAction);
    }
    for (ks::ui::ParameterFieldRow* programRow : {m_recoveryProgramRow, m_recoveryArgumentsRow, m_recoveryAppendFailCountRow})
    {
        if (programRow != nullptr)
        {
            programRow->setVisible(hasRunProgramAction);
        }
    }
    if (m_recoveryProgramCard != nullptr)
    {
        m_recoveryProgramCard->setVisible(hasRunProgramAction || hasRebootAction);
    }
}

// browseLogonAccount 作用：
// - 弹出帐户选择对话框：可选内置服务帐户，也可输入本机或域帐户；
// - 调用方式：登录页帐户行的浏览按钮点击时调用；确认后写回帐户输入框，取消不改动；无返回值。
void ServiceDock::browseLogonAccount()
{
    // ---- 对话框外壳：二级窗口主题，正文一个分区，底部确定/取消 ----
    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("输入服务登录帐户"));
    ks::ui::StyleSecondaryWindow(&dialog);
    dialog.resize(520, 240);
    auto* rootLayout = new QVBoxLayout(&dialog);
    ks::ui::StyleSecondaryContentLayout(rootLayout);

    // accountSection / accountForm：帐户分区及其字段表单。
    auto* accountSection = new QGroupBox(QStringLiteral("帐户"), &dialog);
    auto* sectionLayout = new QVBoxLayout(accountSection);
    ks::ui::StyleSecondarySection(accountSection);
    ks::ui::SetParameterSectionDescription(accountSection, QStringLiteral("选择内置服务帐户，或输入本机、域帐户"));
    auto* accountForm = new ks::ui::ParameterForm(accountSection);
    sectionLayout->addWidget(accountForm);

    // accountCombo：可编辑的帐户下拉框，列出两个无需密码的内置服务帐户，也可直接输入。
    auto* accountCombo = new QComboBox(accountForm);
    accountCombo->setEditable(true);
    accountCombo->setInsertPolicy(QComboBox::NoInsert);
    accountCombo->addItem(QStringLiteral("NT AUTHORITY\\LocalService"));
    accountCombo->addItem(QStringLiteral("NT AUTHORITY\\NetworkService"));
    accountCombo->setEditText(m_logonAccountEdit->text());
    ks::ui::StylePrimaryCombo(accountCombo);
    accountForm->addField(QStringLiteral("帐户名"), accountCombo,
        QStringLiteral("内置服务帐户无需密码，其它帐户还要填写密码"));
    rootLayout->addWidget(accountSection);
    rootLayout->addStretch(1);

    // buttonBox：固定底栏，确定写回帐户框，取消不做任何修改。
    auto* buttonBox = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    buttonBox->button(QDialogButtonBox::Ok)->setText(QStringLiteral("确定"));
    buttonBox->button(QDialogButtonBox::Cancel)->setText(QStringLiteral("取消"));
    ks::ui::StyleSecondaryButtonBox(buttonBox);
    ks::ui::StyleSecondaryFooter(buttonBox);
    connect(buttonBox, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttonBox, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    rootLayout->addWidget(buttonBox);

    // 与原输入框一致：确认后写回去掉首尾空白的帐户名。
    if (dialog.exec() == QDialog::Accepted)
    {
        m_logonAccountEdit->setText(accountCombo->currentText().trimmed());
    }
}

// browseRecoveryProgramPath 作用：
// - 打开文件选择窗口选择恢复程序，选中后以本机路径格式写回程序输入框；
// - 调用方式：恢复页程序行的浏览按钮点击时调用；无入参、无返回值。
void ServiceDock::browseRecoveryProgramPath()
{
    const QString filePath = QFileDialog::getOpenFileName(
        this,
        QStringLiteral("选择恢复程序"),
        m_recoveryProgramEdit->text(),
        QStringLiteral("可执行文件 (*.exe *.cmd *.bat *.com);;所有文件 (*.*)"));
    if (!filePath.trimmed().isEmpty())
    {
        m_recoveryProgramEdit->setText(QDir::toNativeSeparators(filePath));
    }
}
