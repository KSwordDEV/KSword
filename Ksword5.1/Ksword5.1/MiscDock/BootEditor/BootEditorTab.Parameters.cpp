// ============================================================
// BootEditorTab.Parameters.cpp
// 作用：
// 1) 搭建 BCD 引导编辑页左侧参数区：按用途分为目标条目、菜单显示、启动文件位置、
//    启动管理器、安全与调试、诊断与恢复，以及默认折叠的传统引导与自定义命令；
// 2) 每个原始 BCD 元素都有中文标签（保留原始元素名后缀）、占位示例与一行说明，
//    取值有限的元素（bootmenupolicy / nx / safeboot）改用共享 EnumValueCombo；
// 3) 只负责控件与布局，写回逻辑仍在 BootEditorTab.Actions.cpp，读取逻辑在 BootEditorTab.cpp。
// ============================================================

#include "BootEditorTab.h"
#include "BootEditorSearchText.h"

#include "../../UI/EnumValueCombo.h"
#include "../../UI/ParameterForm.h"
#include "../../UI/ParameterWorkspace.h"
#include "../../UI/PrimaryPageStyle.h"
#include "../../UI/ToolbarMetrics.h"

#include <QCheckBox>
#include <QComboBox>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QToolButton>
#include <QVBoxLayout>

using ks::misc::boot_editor::BootSearchText;
using ks::misc::boot_editor::bootSearchSource;
using ks::misc::boot_editor::bootSearchTarget;

namespace
{
    // createSection：
    // - 作用：创建一个参数分区（标题 + 次级说明 + 字段表单）；
    // - 调用方式：调用方随后决定 StyleParameterSection（常驻分区）或 FoldParameterSection（折叠分区）；
    // - 入参 parent：分区父控件；titleId：分区标题文字编号（同时决定 objectName）；
    //   noteId：分区说明文字编号；formOut：输出该分区内的字段表单；
    // - 返回：新建的分组框。
    QGroupBox* createSection(
        QWidget* parent,
        const BootSearchText titleId,
        const BootSearchText noteId,
        ks::ui::ParameterForm** formOut)
    {
        // 分组框沿用原主题入口，布局先建好，说明行才能插到最上方。
        QGroupBox* group = new QGroupBox(bootSearchSource(titleId), parent);
        group->setObjectName(bootSearchTarget(titleId));
        ks::ui::StylePrimaryGroup(group);
        QVBoxLayout* groupLayout = new QVBoxLayout(group);

        // 说明行写明分区用途，objectName 供冷页搜索定位。
        QLabel* noteLabel = ks::ui::SetParameterSectionDescription(group, bootSearchSource(noteId));
        if (noteLabel != nullptr)
        {
            noteLabel->setObjectName(bootSearchTarget(noteId));
        }

        // 字段表单负责标签列、说明行与按模式显隐。
        ks::ui::ParameterForm* form = new ks::ui::ParameterForm(group);
        groupLayout->addWidget(form);
        if (formOut != nullptr)
        {
            *formOut = form;
        }
        return group;
    }

    // tagRow：
    // - 作用：给字段行的标签与说明行设置稳定 objectName，保持原搜索目标可用；
    // - 入参 row：addField/addWideField 返回的行句柄；captionId：标签文字编号，
    //   传 BootSearchText::Count 表示该行没有独立标签；helpId：说明文字编号，传 Count 表示没有说明；
    // - 返回：无。
    void tagRow(
        ks::ui::ParameterFieldRow* row,
        const BootSearchText captionId,
        const BootSearchText helpId)
    {
        if (row == nullptr)
        {
            return;
        }
        // 标签：沿用原 QFormLayout 标签的 objectName。
        if (captionId != BootSearchText::Count && row->label() != nullptr)
        {
            row->label()->setObjectName(bootSearchTarget(captionId));
        }
        // 说明行：新增的说明同样可被搜索与跳转。
        if (helpId != BootSearchText::Count && row->helpLabel() != nullptr)
        {
            row->helpLabel()->setObjectName(bootSearchTarget(helpId));
        }
    }

    // addBcdOption：
    // - 作用：向 EnumValueCombo 追加一个命名选项，并把 bcdedit 实际取值写入 Qt::UserRole；
    // - 调用方式：写回代码继续用 currentData().toString() / findData() 读取 bcdedit 取值，
    //   与改造前的 QComboBox 行为一致；
    // - 入参 combo：目标下拉框；value：选项序号；labelId：选项文字编号；description：选项说明源文；
    //   bcdValue：写给 bcdedit 的取值（空串表示不修改）；risky：是否标记风险；
    // - 返回：无。
    void addBcdOption(
        ks::ui::EnumValueCombo* combo,
        const qint64 value,
        const BootSearchText labelId,
        const QString& description,
        const QString& bcdValue,
        const bool risky)
    {
        if (combo == nullptr)
        {
            return;
        }
        combo->addOption(value, bootSearchSource(labelId), description, risky);
        combo->setItemData(combo->count() - 1, bcdValue, Qt::UserRole);
    }

    // createBcdEnumCombo：
    // - 作用：创建只允许选择列表项、不显示数值后缀的命名取值下拉框；
    // - 入参 parent：父控件；targetId：objectName 对应的文字编号；
    // - 返回：新建的下拉框。
    ks::ui::EnumValueCombo* createBcdEnumCombo(QWidget* parent, const BootSearchText targetId)
    {
        ks::ui::EnumValueCombo* combo = new ks::ui::EnumValueCombo(parent);
        combo->setObjectName(bootSearchTarget(targetId));
        // BCD 取值是字符串而非数字，不接受原始数字输入，也不在选项后附数值。
        combo->setRawInputAllowed(false);
        combo->setValueDisplayRadix(0);
        ks::ui::StylePrimaryCombo(combo);
        return combo;
    }

    // createRawBcdEdit：
    // - 作用：创建原始 BCD 元素输入框，带占位示例与共享独立输入主题；
    // - 入参 parent：父控件；placeholderId：占位文字编号（同时决定 objectName）；
    // - 返回：新建的输入框。
    QLineEdit* createRawBcdEdit(QWidget* parent, const BootSearchText placeholderId)
    {
        QLineEdit* edit = new QLineEdit(parent);
        edit->setObjectName(bootSearchTarget(placeholderId));
        edit->setPlaceholderText(bootSearchSource(placeholderId));
        ks::ui::StyleStandaloneInput(edit);
        return edit;
    }

    // findFoldButton：
    // - 作用：取折叠分区的标题按钮，用于沿用原 objectName；
    // - 入参 section：FoldParameterSection 返回的容器；
    // - 返回：标题按钮，找不到时为空。
    QToolButton* findFoldButton(QWidget* section)
    {
        if (section == nullptr)
        {
            return nullptr;
        }
        return section->findChild<QToolButton*>(QString(), Qt::FindDirectChildrenOnly);
    }
}

void BootEditorTab::initializeParameterSections(ks::ui::ParameterWorkspace* workspace)
{
    // 参数正文与固定动作栏都归共享工作区所有。
    QWidget* sectionParent = workspace;
    QVBoxLayout* parameterLayout = workspace->parameters();

    // ===================== 目标条目 =====================
    // 只读显示当前选中条目，提醒写入只作用于它。
    ks::ui::ParameterForm* targetForm = nullptr;
    QGroupBox* targetGroup = createSection(
        sectionParent, BootSearchText::TargetSection, BootSearchText::TargetNote, &targetForm);
    m_identifierValueLabel = new QLabel(bootSearchSource(BootSearchText::Identifier), targetForm);
    m_identifierValueLabel->setObjectName(bootSearchTarget(BootSearchText::Identifier));
    m_identifierValueLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_identifierValueLabel->setWordWrap(true);
    m_typeValueLabel = new QLabel(bootSearchSource(BootSearchText::Type), targetForm);
    m_typeValueLabel->setObjectName(bootSearchTarget(BootSearchText::Type));
    m_typeValueLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    m_typeValueLabel->setWordWrap(true);
    tagRow(targetForm->addField(bootSearchSource(BootSearchText::IdentifierCaption), m_identifierValueLabel,
        bootSearchSource(BootSearchText::IdentifierHelp)),
        BootSearchText::IdentifierCaption, BootSearchText::IdentifierHelp);
    tagRow(targetForm->addField(bootSearchSource(BootSearchText::TypeCaption), m_typeValueLabel),
        BootSearchText::TypeCaption, BootSearchText::Count);
    ks::ui::StyleParameterSection(targetGroup);
    parameterLayout->addWidget(targetGroup);

    // ===================== 菜单显示 =====================
    // 名称、语言与菜单样式只影响启动菜单外观，留空的文本字段不会写入。
    ks::ui::ParameterForm* basicForm = nullptr;
    QGroupBox* basicGroup = createSection(
        sectionParent, BootSearchText::Basic, BootSearchText::BasicNote, &basicForm);
    m_descriptionEdit = createRawBcdEdit(basicForm, BootSearchText::DescriptionPlaceholder);
    m_localeEdit = createRawBcdEdit(basicForm, BootSearchText::LocalePlaceholder);
    {
        // bootmenupolicy：UserRole 保持原来的 ""/"Standard"/"Legacy" 取值。
        ks::ui::EnumValueCombo* policyCombo = createBcdEnumCombo(basicForm, BootSearchText::PolicyUnchanged);
        addBcdOption(policyCombo, 0, BootSearchText::PolicyUnchanged,
            QStringLiteral("保持条目当前设置"), QString(), false);
        addBcdOption(policyCombo, 1, BootSearchText::PolicyStandard,
            QStringLiteral("图形启动菜单，开机按 F8 无效"), QStringLiteral("Standard"), false);
        addBcdOption(policyCombo, 2, BootSearchText::PolicyLegacy,
            QStringLiteral("文本启动菜单，开机可按 F8 进入高级选项"), QStringLiteral("Legacy"), false);
        m_bootMenuPolicyCombo = policyCombo;
    }
    tagRow(basicForm->addField(bootSearchSource(BootSearchText::DescriptionCaption), m_descriptionEdit,
        bootSearchSource(BootSearchText::DescriptionHelp)),
        BootSearchText::DescriptionCaption, BootSearchText::DescriptionHelp);
    tagRow(basicForm->addField(bootSearchSource(BootSearchText::LocaleCaption), m_localeEdit,
        bootSearchSource(BootSearchText::LocaleHelp)),
        BootSearchText::LocaleCaption, BootSearchText::LocaleHelp);
    // 启动菜单策略不写说明，说明行跟随当前选项的说明。
    tagRow(basicForm->addField(bootSearchSource(BootSearchText::PolicyCaption), m_bootMenuPolicyCombo),
        BootSearchText::PolicyCaption, BootSearchText::Count);
    ks::ui::StyleParameterSection(basicGroup);
    parameterLayout->addWidget(basicGroup);

    // ===================== 启动文件位置 =====================
    // 四个位置元素填错都会让该条目无法启动，标签统一标为风险。
    ks::ui::ParameterForm* locationForm = nullptr;
    QGroupBox* locationGroup = createSection(
        sectionParent, BootSearchText::LocationSection, BootSearchText::LocationNote, &locationForm);
    m_deviceEdit = createRawBcdEdit(locationForm, BootSearchText::DevicePlaceholder);
    m_pathEdit = createRawBcdEdit(locationForm, BootSearchText::PathPlaceholder);
    m_osDeviceEdit = createRawBcdEdit(locationForm, BootSearchText::OsDevicePlaceholder);
    m_systemRootEdit = createRawBcdEdit(locationForm, BootSearchText::SystemRootPlaceholder);
    struct LocationRowSpec
    {
        BootSearchText caption;  // caption：标签文字编号。
        QLineEdit* edit;         // edit：原始元素输入框。
        BootSearchText help;     // help：说明文字编号。
    };
    const LocationRowSpec locationRows[] = {
        {BootSearchText::DeviceCaption, m_deviceEdit, BootSearchText::DeviceHelp},
        {BootSearchText::PathCaption, m_pathEdit, BootSearchText::PathHelp},
        {BootSearchText::OsDeviceCaption, m_osDeviceEdit, BootSearchText::OsDeviceHelp},
        {BootSearchText::SystemRootCaption, m_systemRootEdit, BootSearchText::SystemRootHelp},
    };
    for (const LocationRowSpec& spec : locationRows)
    {
        ks::ui::ParameterFieldRow* row = locationForm->addField(
            bootSearchSource(spec.caption), spec.edit, bootSearchSource(spec.help));
        row->setRisky(true);
        tagRow(row, spec.caption, spec.help);
    }
    ks::ui::StyleParameterSection(locationGroup);
    parameterLayout->addWidget(locationGroup);

    // ===================== 启动管理器 =====================
    // 超时属于 {bootmgr} 全局参数，与当前条目分开，由动作栏单独应用。
    ks::ui::ParameterForm* bootMgrForm = nullptr;
    QGroupBox* bootMgrGroup = createSection(
        sectionParent, BootSearchText::BootMgrSection, BootSearchText::BootMgrNote, &bootMgrForm);
    m_timeoutSpin = new QSpinBox(bootMgrForm);
    m_timeoutSpin->setObjectName(QStringLiteral("ks_boot_timeout"));
    m_timeoutSpin->setRange(0, 999);
    m_timeoutSpin->setSuffix(QStringLiteral(" 秒"));
    ks::ui::StyleStandaloneInput(m_timeoutSpin);
    bootMgrForm->setMaximumFieldWidth(220);
    tagRow(bootMgrForm->addField(bootSearchSource(BootSearchText::TimeoutCaption), m_timeoutSpin,
        bootSearchSource(BootSearchText::TimeoutHelp)),
        BootSearchText::TimeoutCaption, BootSearchText::TimeoutHelp);
    ks::ui::StyleParameterSection(bootMgrGroup);
    parameterLayout->addWidget(bootMgrGroup);

    // ===================== 安全与调试（默认展开） =====================
    // 这些开关会削弱系统防护，前两项标为风险。
    ks::ui::ParameterForm* flagsForm = nullptr;
    QGroupBox* flagGroup = createSection(
        sectionParent, BootSearchText::FlagsSection, BootSearchText::FlagsNote, &flagsForm);
    m_testSigningCheck = new QCheckBox(bootSearchSource(BootSearchText::TestSigning), flagsForm);
    m_testSigningCheck->setObjectName(bootSearchTarget(BootSearchText::TestSigning));
    m_noIntegrityCheck = new QCheckBox(bootSearchSource(BootSearchText::NoIntegrity), flagsForm);
    m_noIntegrityCheck->setObjectName(bootSearchTarget(BootSearchText::NoIntegrity));
    m_debugCheck = new QCheckBox(bootSearchSource(BootSearchText::Debug), flagsForm);
    m_debugCheck->setObjectName(bootSearchTarget(BootSearchText::Debug));
    ks::ui::ParameterFieldRow* testSigningRow = flagsForm->addWideField(
        m_testSigningCheck, bootSearchSource(BootSearchText::TestSigningHelp));
    testSigningRow->setRisky(true);
    tagRow(testSigningRow, BootSearchText::Count, BootSearchText::TestSigningHelp);
    ks::ui::ParameterFieldRow* noIntegrityRow = flagsForm->addWideField(
        m_noIntegrityCheck, bootSearchSource(BootSearchText::NoIntegrityHelp));
    noIntegrityRow->setRisky(true);
    tagRow(noIntegrityRow, BootSearchText::Count, BootSearchText::NoIntegrityHelp);
    tagRow(flagsForm->addWideField(m_debugCheck, bootSearchSource(BootSearchText::DebugHelp)),
        BootSearchText::Count, BootSearchText::DebugHelp);

    // nx：新增的有限取值元素；未改动选项时写回逻辑不会下发 nx。
    {
        ks::ui::EnumValueCombo* nxCombo = createBcdEnumCombo(flagsForm, BootSearchText::NxUnchanged);
        addBcdOption(nxCombo, 0, BootSearchText::NxUnchanged,
            QStringLiteral("保持条目当前设置"), QString(), false);
        addBcdOption(nxCombo, 1, BootSearchText::NxOptIn,
            QStringLiteral("只保护系统组件，客户端系统默认值"), QStringLiteral("OptIn"), false);
        addBcdOption(nxCombo, 2, BootSearchText::NxOptOut,
            QStringLiteral("保护全部程序，可为个别程序排除"), QStringLiteral("OptOut"), false);
        addBcdOption(nxCombo, 3, BootSearchText::NxAlwaysOn,
            QStringLiteral("始终保护全部程序，不允许排除"), QStringLiteral("AlwaysOn"), false);
        addBcdOption(nxCombo, 4, BootSearchText::NxAlwaysOff,
            QStringLiteral("关闭数据执行保护，降低系统防护"), QStringLiteral("AlwaysOff"), true);
        m_nxPolicyCombo = nxCombo;
    }
    tagRow(flagsForm->addField(bootSearchSource(BootSearchText::NxCaption), m_nxPolicyCombo),
        BootSearchText::NxCaption, BootSearchText::Count);
    QWidget* flagSection = ks::ui::FoldParameterSection(flagGroup, true); // 常用开关默认可见。
    if (QToolButton* flagButton = findFoldButton(flagSection))
    {
        // 搜索目标只留给折叠按钮：分组框清掉 createSection 写入的同名 objectName，
        // 避免 findChild 按名字查找时落到分组框而不是按钮上（与改版前一致）。
        flagGroup->setObjectName(QString());
        flagButton->setObjectName(bootSearchTarget(BootSearchText::FlagsSection));
    }
    parameterLayout->addWidget(flagSection);

    // ===================== 诊断与恢复 =====================
    // 启动日志、基础显示、恢复环境与安全模式用于排查无法启动的问题。
    ks::ui::ParameterForm* recoveryForm = nullptr;
    QGroupBox* recoveryGroup = createSection(
        sectionParent, BootSearchText::RecoverySection, BootSearchText::RecoveryNote, &recoveryForm);
    m_bootLogCheck = new QCheckBox(bootSearchSource(BootSearchText::BootLog), recoveryForm);
    m_bootLogCheck->setObjectName(bootSearchTarget(BootSearchText::BootLog));
    m_baseVideoCheck = new QCheckBox(bootSearchSource(BootSearchText::BaseVideo), recoveryForm);
    m_baseVideoCheck->setObjectName(bootSearchTarget(BootSearchText::BaseVideo));
    m_recoveryEnabledCheck = new QCheckBox(bootSearchSource(BootSearchText::Recovery), recoveryForm);
    m_recoveryEnabledCheck->setObjectName(bootSearchTarget(BootSearchText::Recovery));
    tagRow(recoveryForm->addWideField(m_bootLogCheck, bootSearchSource(BootSearchText::BootLogHelp)),
        BootSearchText::Count, BootSearchText::BootLogHelp);
    tagRow(recoveryForm->addWideField(m_baseVideoCheck, bootSearchSource(BootSearchText::BaseVideoHelp)),
        BootSearchText::Count, BootSearchText::BaseVideoHelp);
    tagRow(recoveryForm->addWideField(m_recoveryEnabledCheck, bootSearchSource(BootSearchText::RecoveryHelp)),
        BootSearchText::Count, BootSearchText::RecoveryHelp);

    // safeboot：UserRole 保持原来的 off/minimal/network/alternateshell 取值。
    {
        ks::ui::EnumValueCombo* safeCombo = createBcdEnumCombo(recoveryForm, BootSearchText::SafeOff);
        safeCombo->setToolTip(QStringLiteral("设置 safeboot 模式。关闭会删除 safeboot 字段。"));
        addBcdOption(safeCombo, 0, BootSearchText::SafeOff,
            QStringLiteral("正常启动，并删除 safeboot 设置"), QStringLiteral("off"), false);
        addBcdOption(safeCombo, 1, BootSearchText::SafeMinimal,
            QStringLiteral("只加载必要驱动，改回关闭前每次都进安全模式"), QStringLiteral("minimal"), false);
        addBcdOption(safeCombo, 2, BootSearchText::SafeNetwork,
            QStringLiteral("外加网络驱动，改回关闭前每次都进安全模式"), QStringLiteral("network"), false);
        addBcdOption(safeCombo, 3, BootSearchText::SafeShell,
            QStringLiteral("用命令提示符代替桌面，改回关闭前每次生效"), QStringLiteral("alternateshell"), false);
        m_safeBootCombo = safeCombo;
    }
    tagRow(recoveryForm->addField(bootSearchSource(BootSearchText::SafeCaption), m_safeBootCombo),
        BootSearchText::SafeCaption, BootSearchText::Count);
    ks::ui::StyleParameterSection(recoveryGroup);
    parameterLayout->addWidget(recoveryGroup);

    // ===================== 传统引导（默认折叠） =====================
    // 传统引导 = bootmenupolicy Legacy（可用 F8 菜单），与 BIOS/UEFI 固件模式无关。
    QGroupBox* legacyGroup = new QGroupBox(bootSearchSource(BootSearchText::LegacySection), sectionParent);
    ks::ui::StylePrimaryGroup(legacyGroup);
    QVBoxLayout* legacyLayout = new QVBoxLayout(legacyGroup);
    legacyLayout->setContentsMargins(8, 8, 8, 8);
    legacyLayout->setSpacing(6);
    m_legacyModeHintLabel = new QLabel(
        QStringLiteral("说明：这里的“传统引导”是 Windows 启动菜单策略（bootmenupolicy=Legacy），"
            "不是 BIOS/UEFI 模式切换。"),
        legacyGroup);
    m_legacyModeHintLabel->setWordWrap(true);
    ks::ui::StyleParameterSecondaryText(m_legacyModeHintLabel);
    legacyLayout->addWidget(m_legacyModeHintLabel);

    // 三个快捷动作只作用于启动菜单策略，保留在本分区内。
    QWidget* legacyActionWidget = new QWidget(legacyGroup);
    QVBoxLayout* legacyActionLayout = new QVBoxLayout(legacyActionWidget);
    legacyActionLayout->setContentsMargins(0, 0, 0, 0);
    legacyActionLayout->setSpacing(6);
    m_setLegacyForSelectedButton = new QPushButton(QStringLiteral("当前项启用 Legacy"), legacyActionWidget);
    m_setLegacyForSelectedButton->setToolTip(
        QStringLiteral("对当前选中引导项执行：bcdedit /set <id> bootmenupolicy Legacy"));
    m_setLegacyForSelectedButton->setIcon(QIcon(QStringLiteral(":/Icon/process_start.svg")));
    legacyActionLayout->addWidget(m_setLegacyForSelectedButton);
    m_setLegacyForDefaultButton = new QPushButton(QStringLiteral("默认项启用 Legacy"), legacyActionWidget);
    m_setLegacyForDefaultButton->setToolTip(
        QStringLiteral("对当前默认引导项执行：bcdedit /set <default> bootmenupolicy Legacy"));
    m_setLegacyForDefaultButton->setIcon(QIcon(QStringLiteral(":/Icon/process_priority.svg")));
    legacyActionLayout->addWidget(m_setLegacyForDefaultButton);
    m_setStandardForSelectedButton = new QPushButton(QStringLiteral("当前项恢复 Standard"), legacyActionWidget);
    m_setStandardForSelectedButton->setToolTip(
        QStringLiteral("对当前选中引导项执行：bcdedit /set <id> bootmenupolicy Standard"));
    m_setStandardForSelectedButton->setIcon(QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
    legacyActionLayout->addWidget(m_setStandardForSelectedButton);
    for (QPushButton* button : { m_setLegacyForSelectedButton, m_setLegacyForDefaultButton, m_setStandardForSelectedButton })
    {
        ks::ui::NormalizeToolbarControl(button);
    }
    legacyLayout->addWidget(legacyActionWidget);
    QWidget* legacySection = ks::ui::FoldParameterSection(legacyGroup); // 低频 Legacy 操作仍可折叠。
    if (QToolButton* legacyButton = findFoldButton(legacySection))
    {
        legacyButton->setObjectName(bootSearchTarget(BootSearchText::LegacySection));
    }
    parameterLayout->addWidget(legacySection);

    // ===================== 自定义命令（默认折叠） =====================
    // 任意 bcdedit 参数保持低频入口；执行前仍由 executeCustomCommand 弹出确认。
    ks::ui::ParameterForm* customForm = nullptr;
    QGroupBox* customGroup = new QGroupBox(bootSearchSource(BootSearchText::CustomSection), sectionParent);
    ks::ui::StylePrimaryGroup(customGroup);
    QVBoxLayout* customLayout = new QVBoxLayout(customGroup);
    ks::ui::SetParameterSectionDescription(customGroup, QStringLiteral("原样交给 bcdedit 执行，写入前会确认"));
    customForm = new ks::ui::ParameterForm(customGroup);
    customLayout->addWidget(customForm);
    m_customCommandEdit = new QLineEdit(customForm);
    m_customCommandEdit->setPlaceholderText(QStringLiteral("示例：/set {current} bootmenupolicy Legacy"));
    m_customCommandEdit->setToolTip(QStringLiteral("只填写 bcdedit 后面的参数；也支持完整输入 bcdedit ..."));
    ks::ui::StyleStandaloneInput(m_customCommandEdit);
    m_runCustomCommandButton = new QPushButton(QStringLiteral("执行"), customForm);
    m_runCustomCommandButton->setToolTip(QStringLiteral("执行自定义 bcdedit 命令并输出原始结果"));
    m_runCustomCommandButton->setIcon(QIcon(QStringLiteral(":/Icon/process_start.svg")));
    customForm->addWideField(ks::ui::ParameterForm::combineFields(
        { m_customCommandEdit, m_runCustomCommandButton }, 0, customForm));
    QWidget* customSection = ks::ui::FoldParameterSection(customGroup); // 任意命令保持低频入口。
    if (QToolButton* customButton = findFoldButton(customSection))
    {
        customButton->setObjectName(bootSearchTarget(BootSearchText::CustomSection));
    }
    parameterLayout->addWidget(customSection);

    // ===================== 固定动作栏 =====================
    // 当前条目写回、bootmgr 全局超时与重读三个动作固定在参数区底部。
    QWidget* actionParent = workspace;
    QHBoxLayout* actionLayout = workspace->actions();
    m_applyEntryButton = new QPushButton(bootSearchSource(BootSearchText::ApplyEntry), actionParent);
    m_applyEntryButton->setObjectName(bootSearchTarget(BootSearchText::ApplyEntry));
    m_applyEntryButton->setToolTip(QStringLiteral("按基础字段与高级开关写回当前选中的 BCD 条目"));
    m_applyEntryButton->setIcon(QIcon(QStringLiteral(":/Icon/process_start.svg")));
    m_applyBootMgrButton = new QPushButton(bootSearchSource(BootSearchText::ApplyTimeout), actionParent);
    m_applyBootMgrButton->setObjectName(bootSearchTarget(BootSearchText::ApplyTimeout));
    m_applyBootMgrButton->setToolTip(QStringLiteral("仅写入 bcdedit /timeout 参数"));
    m_applyBootMgrButton->setIcon(QIcon(QStringLiteral(":/Icon/process_priority.svg")));
    m_reloadOneButton = new QPushButton(bootSearchSource(BootSearchText::Reload), actionParent);
    m_reloadOneButton->setObjectName(bootSearchTarget(BootSearchText::Reload));
    m_reloadOneButton->setToolTip(QStringLiteral("按当前选中行重新加载编辑字段（不写入）"));
    m_reloadOneButton->setIcon(QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
    actionLayout->addWidget(m_applyEntryButton);
    actionLayout->addWidget(m_applyBootMgrButton);
    actionLayout->addWidget(m_reloadOneButton);
    actionLayout->addStretch(1);
    ks::ui::NormalizeToolbarRow(actionLayout);

    // ===================== 分栏与标签对齐 =====================
    // 宽屏：左列放条目与位置类字段，右列放开关与低频分区；窄屏按添加顺序回到单列。
    ks::ui::ParameterForm::alignLabelColumns({ targetForm, basicForm, locationForm, bootMgrForm });
    ks::ui::ParameterForm::alignLabelColumns({ flagsForm, recoveryForm });
    ks::ui::ArrangeParameterColumns(parameterLayout,
        { targetGroup, basicGroup, locationGroup, bootMgrGroup },
        { flagSection, recoveryGroup, legacySection, customSection }, 300);
}

void BootEditorTab::markResultsReady()
{
    // 第一份回执到达后显示条目表与原始输出；之后重复调用不再改变状态。
    if (m_workspace != nullptr && !m_workspace->resultsReady())
    {
        m_workspace->setResultsReady(true);
    }
}
