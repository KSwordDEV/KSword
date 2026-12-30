#include "NetworkFirewallRuleEditor.h"

// ============================================================
// NetworkFirewallRuleEditor.cpp
// 作用：
// 1) 实现新增/编辑 Windows 防火墙规则的参数对话框；
// 2) 参数区复用 ParameterWorkspace + ParameterForm：分区说明、字段说明、按协议显隐；
// 3) 方向/动作/协议使用 EnumValueCombo，网络类型使用 FlagMaskEditor；
// 4) 对话框只负责收集与校验，真正写入系统由 NetworkFirewallPage 完成。
// ============================================================

#include "../UI/EnumValueCombo.h"
#include "../UI/FlagMaskEditor.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/UI_All.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QCheckBox>
#include <QDir>
#include <QEvent>
#include <QFileDialog>
#include <QFileInfo>
#include <QGroupBox>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QList>
#include <QPushButton>
#include <QSize>
#include <QStringList>
#include <QTimer>
#include <QVBoxLayout>

#include <utility>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <netfw.h>

namespace
{
    // kProtocolIcmpV4：Windows 防火墙规则中 ICMPv4 的协议号。
    constexpr long kProtocolIcmpV4 = 1;
    // kProtocolIcmpV6：Windows 防火墙规则中 ICMPv6 的协议号。
    constexpr long kProtocolIcmpV6 = 58;
    // kProfileKnownMask：域、专用、公用三种网络类型位的并集，与原编辑器三个复选框的取值范围一致。
    constexpr quint64 kProfileKnownMask =
        static_cast<quint64>(NET_FW_PROFILE2_DOMAIN)
        | static_cast<quint64>(NET_FW_PROFILE2_PRIVATE)
        | static_cast<quint64>(NET_FW_PROFILE2_PUBLIC);

    // protocolSupportsPorts 作用：
    // - 输入：协议号；
    // - 处理：Windows 防火墙只接受 TCP/UDP 规则上的端口条件；
    // - 返回：该协议可以限定端口时返回 true。
    bool protocolSupportsPorts(const long protocolValue)
    {
        return protocolValue == NET_FW_IP_PROTOCOL_TCP || protocolValue == NET_FW_IP_PROTOCOL_UDP;
    }

    // protocolSupportsIcmpTypes 作用：
    // - 输入：协议号；
    // - 处理：ICMP 类型与代码只对 ICMPv4/ICMPv6 规则有意义；
    // - 返回：该协议可以限定 ICMP 类型时返回 true。
    bool protocolSupportsIcmpTypes(const long protocolValue)
    {
        return protocolValue == kProtocolIcmpV4 || protocolValue == kProtocolIcmpV6;
    }

    // protocolOptionLabel 作用：
    // - 输入：协议号；
    // - 处理：返回协议下拉框与预览共用的名称源文；
    // - 返回：常见协议返回名称，其它协议返回十进制协议号。
    QString protocolOptionLabel(const long protocolValue)
    {
        switch (protocolValue)
        {
        case NET_FW_IP_PROTOCOL_ANY:
            return QStringLiteral("任意");
        case NET_FW_IP_PROTOCOL_TCP:
            return QStringLiteral("TCP");
        case NET_FW_IP_PROTOCOL_UDP:
            return QStringLiteral("UDP");
        case kProtocolIcmpV4:
            return QStringLiteral("ICMPv4");
        case kProtocolIcmpV6:
            return QStringLiteral("ICMPv6");
        default:
            return QString::number(protocolValue);
        }
    }

    // directionOptionLabel 作用：
    // - 输入：规则方向值（NET_FW_RULE_DIRECTION）；
    // - 处理：返回方向下拉框与预览共用的中文名称源文；
    // - 返回：入站/出站，未知值返回数字。
    QString directionOptionLabel(const long directionValue)
    {
        switch (directionValue)
        {
        case NET_FW_RULE_DIR_IN:
            return QStringLiteral("入站");
        case NET_FW_RULE_DIR_OUT:
            return QStringLiteral("出站");
        default:
            return QString::number(directionValue);
        }
    }

    // actionOptionLabel 作用：
    // - 输入：规则动作值（NET_FW_ACTION）；
    // - 处理：返回动作下拉框与预览共用的中文名称源文；
    // - 返回：允许/阻止，未知值返回数字。
    QString actionOptionLabel(const long actionValue)
    {
        switch (actionValue)
        {
        case NET_FW_ACTION_ALLOW:
            return QStringLiteral("允许");
        case NET_FW_ACTION_BLOCK:
            return QStringLiteral("阻止");
        default:
            return QString::number(actionValue);
        }
    }
}

NetworkFirewallRuleEditorDialog::NetworkFirewallRuleEditorDialog(
    const NetworkFirewallPage::FirewallRuleEntry* initialRuleEntry,
    QWidget* parent)
    : QDialog(parent)
{
    // 标题沿用原编辑器规则：没有初始规则为“新增”，带初始规则（编辑或证据预填）为“编辑”。
    setWindowTitle(initialRuleEntry == nullptr
        ? QStringLiteral("新增防火墙规则")
        : QStringLiteral("编辑防火墙规则"));
    // 二级工具窗口主题：窗口实底与菜单配色，避免继承主窗口透明背景。
    ks::ui::StyleSecondaryWindow(this);
    // 初始/最低尺寸按父窗口所在屏幕钳制；参数两列加预览需要较宽的初始宽度。
    ks::ui::applyResponsiveWindowGeometry(this, parent, QSize(1180, 720), QSize(680, 480));

    // 先建控件，再载入初始值，最后接信号，避免载入过程触发多次刷新。
    buildUi();
    if (initialRuleEntry != nullptr)
    {
        loadRuleEntry(*initialRuleEntry);
    }
    else
    {
        // 新增空白规则：默认启用、对三种网络类型生效，与原编辑器默认值一致。
        m_enabledCheck->setChecked(true);
        m_profilesEditor->setValue(kProfileKnownMask);
    }
    connectFieldSignals();

    // 按载入后的协议整理字段显隐，并生成首份预览。
    refreshProtocolDependentRows();
    refreshPreview();
}

NetworkFirewallPage::FirewallRuleEntry NetworkFirewallRuleEditorDialog::ruleEntry() const
{
    return m_ruleEntry;
}

void NetworkFirewallRuleEditorDialog::changeEvent(QEvent* event)
{
    QDialog::changeEvent(event);
    // 预览里网络类型等拼接文字在生成时翻译，语言切换后需要重新生成。
    if (event != nullptr && event->type() == QEvent::LanguageChange)
    {
        schedulePreviewRefresh();
    }
}

QGroupBox* NetworkFirewallRuleEditorDialog::createSection(
    const QString& title,
    const QString& description,
    ks::ui::ParameterForm** formOut)
{
    // section：参数分区组框，标题下方一行用途说明，正文为字段表单。
    auto* section = new QGroupBox(title, this);
    auto* sectionLayout = new QVBoxLayout(section);
    ks::ui::StyleParameterSection(section);
    ks::ui::SetParameterSectionDescription(section, description);

    // form：分区内的字段行容器，标签列宽在同一列分区之间对齐。
    auto* form = new ks::ui::ParameterForm(section);
    sectionLayout->addWidget(form);
    if (formOut != nullptr)
    {
        *formOut = form;
    }
    return section;
}

void NetworkFirewallRuleEditorDialog::buildUi()
{
    // ===================== 骨架 =====================
    // 根布局：窗口这一层负责四边等宽留白，参数与预览两块卡片的间隔由工作区分栏负责。
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(12, 12, 12, 12);
    rootLayout->setSpacing(0);

    // 参数工作区：宽屏参数约占 64%，右侧为写入预览；窄窗自动改为上下排列。
    m_workspace = new ks::ui::ParameterWorkspace(this, 520);
    m_workspace->useWideParameterLayout(64);
    rootLayout->addWidget(m_workspace, 1);

    // 页头提醒：保存后直接作用于系统防火墙，固定在参数滚动区上方。
    auto* writeNoticeLabel = new QLabel(
        QStringLiteral("规则修改将直接写入 Windows Firewall。程序路径、端口和地址支持留空。"),
        this);
    writeNoticeLabel->setWordWrap(true);
    ks::ui::StyleParameterSecondaryText(writeNoticeLabel, ks::ui::ParameterTextTone::Warning);
    m_workspace->parameterHeader()->addWidget(writeNoticeLabel);

    // ===================== 规则 =====================
    ks::ui::ParameterForm* ruleForm = nullptr; // ruleForm：名称、状态、方向、动作、网络类型。
    QGroupBox* ruleSection = createSection(
        QStringLiteral("规则"),
        QStringLiteral("规则名称、动作和生效的网络类型"),
        &ruleForm);

    m_nameEdit = new QLineEdit(ruleForm);
    m_nameRow = ruleForm->addField(
        QStringLiteral("名称"),
        m_nameEdit,
        QStringLiteral("显示在规则列表中，不能为空"));

    m_enabledCheck = new QCheckBox(QStringLiteral("启用规则"), ruleForm);
    ruleForm->addWideField(m_enabledCheck, QStringLiteral("不勾选则保存为已禁用的规则"));

    // 方向：只允许列表项，说明行跟随当前选项。
    m_directionCombo = new ks::ui::EnumValueCombo(ruleForm);
    m_directionCombo->setRawInputAllowed(false);
    m_directionCombo->setValueDisplayRadix(0);
    m_directionCombo->addOption(
        NET_FW_RULE_DIR_IN,
        directionOptionLabel(NET_FW_RULE_DIR_IN),
        QStringLiteral("外部发往本机的流量"));
    m_directionCombo->addOption(
        NET_FW_RULE_DIR_OUT,
        directionOptionLabel(NET_FW_RULE_DIR_OUT),
        QStringLiteral("本机发往外部的流量"));
    ruleForm->addField(QStringLiteral("方向"), m_directionCombo);

    // 动作：选项顺序与原编辑器一致（允许在前），说明行跟随当前选项。
    m_actionCombo = new ks::ui::EnumValueCombo(ruleForm);
    m_actionCombo->setRawInputAllowed(false);
    m_actionCombo->setValueDisplayRadix(0);
    m_actionCombo->addOption(
        NET_FW_ACTION_ALLOW,
        actionOptionLabel(NET_FW_ACTION_ALLOW),
        QStringLiteral("放行匹配的流量"));
    m_actionCombo->addOption(
        NET_FW_ACTION_BLOCK,
        actionOptionLabel(NET_FW_ACTION_BLOCK),
        QStringLiteral("拦截匹配的流量"));
    ruleForm->addField(QStringLiteral("动作"), m_actionCombo);

    // 网络类型：三个位标志与原始值双向同步，原始值上限为三位并集。
    m_profilesEditor = new ks::ui::FlagMaskEditor(ruleForm);
    m_profilesEditor->setFlags({
        { static_cast<quint64>(NET_FW_PROFILE2_DOMAIN), QStringLiteral("域"),
          QStringLiteral("NET_FW_PROFILE2_DOMAIN：已加入域的网络") },
        { static_cast<quint64>(NET_FW_PROFILE2_PRIVATE), QStringLiteral("专用"),
          QStringLiteral("NET_FW_PROFILE2_PRIVATE：家庭或办公网络") },
        { static_cast<quint64>(NET_FW_PROFILE2_PUBLIC), QStringLiteral("公用"),
          QStringLiteral("NET_FW_PROFILE2_PUBLIC：机场、咖啡馆等公共网络") } });
    m_profilesEditor->setMaximum(kProfileKnownMask, 1);
    m_profilesRow = ruleForm->addField(
        QStringLiteral("网络类型"),
        m_profilesEditor,
        QStringLiteral("规则在哪些网络下生效，至少选一项"));

    // ===================== 匹配程序 =====================
    ks::ui::ParameterForm* programForm = nullptr; // programForm：程序路径与服务短名。
    QGroupBox* programSection = createSection(
        QStringLiteral("匹配程序"),
        QStringLiteral("限定发起流量的程序或服务，留空匹配全部"),
        &programForm);

    // 程序路径输入 + 纯图标浏览按钮；路径仍可手填或留空。
    m_applicationEdit = new QLineEdit(programForm);
    auto* browseApplicationButton = new QPushButton(programForm);
    KswordTheme::ApplyStandardIconButtonMetrics(browseApplicationButton);
    ks::ui::ApplyFlatButtonTheme(browseApplicationButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    browseApplicationButton->setIcon(QIcon(QStringLiteral(":/Icon/settings_background_browse.svg")));
    browseApplicationButton->setToolTip(ks::i18n::sourceText(QStringLiteral("选择程序文件")));
    browseApplicationButton->setAccessibleName(ks::i18n::sourceText(QStringLiteral("选择程序文件")));
    connect(browseApplicationButton, &QPushButton::clicked, this, [this]()
    {
        browseApplicationPath();
    });
    QWidget* applicationField = ks::ui::ParameterForm::combineFields(
        { m_applicationEdit, browseApplicationButton }, 0, programForm);
    programForm->addField(
        QStringLiteral("程序"),
        applicationField,
        QStringLiteral("程序完整路径，留空表示所有程序"));

    m_serviceEdit = new QLineEdit(programForm);
    programForm->addField(
        QStringLiteral("服务"),
        m_serviceEdit,
        QStringLiteral("服务短名，如 Dnscache；留空表示所有服务"));

    // ===================== 描述与分组（折叠） =====================
    ks::ui::ParameterForm* extraForm = nullptr; // extraForm：描述与分组，低频字段默认折叠。
    m_extraSection = createSection(
        QStringLiteral("描述与分组"),
        QStringLiteral("便于识别和归类，不影响匹配"),
        &extraForm);
    m_descriptionEdit = new QLineEdit(extraForm);
    extraForm->addField(QStringLiteral("描述"), m_descriptionEdit);
    m_groupingEdit = new QLineEdit(extraForm);
    extraForm->addField(
        QStringLiteral("分组"),
        m_groupingEdit,
        QStringLiteral("同类规则共用的分组名，可留空"));
    QWidget* extraFoldSection = ks::ui::FoldParameterSection(m_extraSection, false);

    // ===================== 协议与端口 =====================
    ks::ui::ParameterForm* protocolForm = nullptr; // protocolForm：协议、端口、ICMP 类型。
    QGroupBox* protocolSection = createSection(
        QStringLiteral("协议与端口"),
        QStringLiteral("端口只对 TCP/UDP 生效，ICMP 可按类型限定"),
        &protocolForm);

    // 协议：命名选项按原编辑器顺序排列；也接受 0-256 的协议号（256 表示任意）。
    m_protocolCombo = new ks::ui::EnumValueCombo(protocolForm);
    m_protocolCombo->setValueDisplayRadix(10);
    m_protocolCombo->setRawRange(0, NET_FW_IP_PROTOCOL_ANY);
    m_protocolCombo->addOption(
        NET_FW_IP_PROTOCOL_ANY,
        protocolOptionLabel(NET_FW_IP_PROTOCOL_ANY),
        QStringLiteral("匹配全部 IP 协议，不能限定端口"));
    m_protocolCombo->addOption(
        NET_FW_IP_PROTOCOL_TCP,
        protocolOptionLabel(NET_FW_IP_PROTOCOL_TCP),
        QStringLiteral("可按端口限定，如网页、远程桌面"));
    m_protocolCombo->addOption(
        NET_FW_IP_PROTOCOL_UDP,
        protocolOptionLabel(NET_FW_IP_PROTOCOL_UDP),
        QStringLiteral("可按端口限定，如 DNS、DHCP"));
    m_protocolCombo->addOption(
        kProtocolIcmpV4,
        protocolOptionLabel(kProtocolIcmpV4),
        QStringLiteral("IPv4 控制消息，可按类型限定"));
    m_protocolCombo->addOption(
        kProtocolIcmpV6,
        protocolOptionLabel(kProtocolIcmpV6),
        QStringLiteral("IPv6 控制消息，可按类型限定"));
    ks::ui::ParameterFieldRow* protocolRow = protocolForm->addField(QStringLiteral("协议"), m_protocolCombo);
    protocolRow->setToolTip(QStringLiteral("也可直接输入协议号 0-255，如 47 表示 GRE"));

    // 端口：只在 TCP/UDP 显示；切到其它协议时保留已填文字，切回后仍可见。
    m_localPortsEdit = new QLineEdit(protocolForm);
    m_localPortsRow = protocolForm->addField(
        QStringLiteral("本地端口"),
        m_localPortsEdit,
        QStringLiteral("如 80,443,1000-2000；留空表示所有端口"));
    m_remotePortsEdit = new QLineEdit(protocolForm);
    m_remotePortsRow = protocolForm->addField(
        QStringLiteral("远端端口"),
        m_remotePortsEdit,
        QStringLiteral("如 80,443,1000-2000；留空表示所有端口"));

    // ICMP 类型：只在 ICMPv4/ICMPv6 显示。
    m_icmpTypesEdit = new QLineEdit(protocolForm);
    m_icmpTypesRow = protocolForm->addField(
        QStringLiteral("ICMP 类型"),
        m_icmpTypesEdit,
        QStringLiteral("类型:代码，如 8:0 或 8:*；留空表示全部类型"));

    // 提醒行：协议不支持端口、但端口框里仍有文字时显示，说明这些端口不会写入。
    m_portNoteRow = protocolForm->addNote(QStringLiteral("已填的端口只对 TCP/UDP 生效，保存时不会写入"));
    if (auto* portNoteLabel = qobject_cast<QLabel*>(m_portNoteRow->field()))
    {
        ks::ui::SetParameterSecondaryTextTone(portNoteLabel, ks::ui::ParameterTextTone::Warning);
    }

    // ===================== 地址范围 =====================
    ks::ui::ParameterForm* addressForm = nullptr; // addressForm：本地与远端地址。
    QGroupBox* addressSection = createSection(
        QStringLiteral("地址范围"),
        QStringLiteral("限定本机和对端的 IP 地址，留空匹配全部"),
        &addressForm);
    m_localAddressesEdit = new QLineEdit(addressForm);
    addressForm->addField(
        QStringLiteral("本地地址"),
        m_localAddressesEdit,
        QStringLiteral("如 192.168.1.5、10.0.0.0/8；留空表示所有地址"));
    m_remoteAddressesEdit = new QLineEdit(addressForm);
    addressForm->addField(
        QStringLiteral("远端地址"),
        m_remoteAddressesEdit,
        QStringLiteral("也可填地址范围或 LocalSubnet，逗号分隔"));

    // ===================== 分区排列 =====================
    // 单列时按阅读顺序排列；宽屏左列放规则与程序，右列放协议与地址。
    QVBoxLayout* parameterLayout = m_workspace->parameters();
    parameterLayout->addWidget(ruleSection);
    parameterLayout->addWidget(programSection);
    parameterLayout->addWidget(extraFoldSection);
    parameterLayout->addWidget(protocolSection);
    parameterLayout->addWidget(addressSection);
    ks::ui::ArrangeParameterColumns(
        parameterLayout,
        { ruleSection, programSection, extraFoldSection },
        { protocolSection, addressSection },
        300);
    ks::ui::ParameterForm::alignLabelColumns({ ruleForm, programForm, extraForm });
    ks::ui::ParameterForm::alignLabelColumns({ protocolForm, addressForm });

    // ===================== 写入预览 =====================
    auto* previewSection = new QGroupBox(QStringLiteral("写入预览"), this);
    auto* previewLayout = new QVBoxLayout(previewSection);
    ks::ui::StyleParameterSection(previewSection);
    ks::ui::SetParameterSectionDescription(previewSection, QStringLiteral("保存后写入 Windows 防火墙的有效值"));
    m_previewView = new ks::ui::StructuredFieldView(previewSection);
    m_previewView->setMinimumHeight(220);
    m_previewView->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    previewLayout->addWidget(m_previewView, 1);
    m_workspace->results()->addWidget(previewSection, 1);

    // ===================== 固定动作栏 =====================
    m_saveButton = new QPushButton(
        QIcon(QStringLiteral(":/Icon/codeeditor_save.svg")),
        QStringLiteral("保存规则"),
        this);
    ks::ui::ApplyFlatButtonTheme(m_saveButton, ks::ui::FlatButtonTone::Accent,
        ks::ui::FlatButtonAppearance::Solid);
    m_saveButton->setToolTip(QStringLiteral("写入 Windows 防火墙，保存后立即生效"));
    m_saveButton->setDefault(true);

    m_cancelButton = new QPushButton(
        QIcon(QStringLiteral(":/Icon/titlebar_close.svg")),
        QStringLiteral("取消"),
        this);
    ks::ui::ApplyFlatButtonTheme(m_cancelButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_cancelButton->setToolTip(QStringLiteral("关闭窗口，不写入任何更改"));

    m_workspace->actions()->addWidget(m_saveButton);
    m_workspace->actions()->addWidget(m_cancelButton);
    m_workspace->actions()->addStretch(1);

    // 保存：校验通过才关闭窗口；校验失败时原因显示在对应字段下方。
    connect(m_saveButton, &QPushButton::clicked, this, [this]()
    {
        if (!buildRuleEntryFromUi(&m_ruleEntry))
        {
            return;
        }
        accept();
    });
    connect(m_cancelButton, &QPushButton::clicked, this, &QDialog::reject);

    // 字段全部加入后再统一补齐参数区输入控件的表面与行高。
    m_workspace->finish();
}

void NetworkFirewallRuleEditorDialog::connectFieldSignals()
{
    // 协议取值或合法性变化：刷新端口/ICMP 行显隐，并更新预览。
    connect(m_protocolCombo, &ks::ui::EnumValueCombo::valueChanged, this, [this](qint64)
    {
        refreshProtocolDependentRows();
        schedulePreviewRefresh();
    });
    connect(m_protocolCombo, &ks::ui::EnumValueCombo::validityChanged, this, [this](bool)
    {
        refreshProtocolDependentRows();
        schedulePreviewRefresh();
    });

    // 方向、动作、启用状态：只影响预览。
    connect(m_directionCombo, &ks::ui::EnumValueCombo::valueChanged, this, [this](qint64)
    {
        schedulePreviewRefresh();
    });
    connect(m_actionCombo, &ks::ui::EnumValueCombo::valueChanged, this, [this](qint64)
    {
        schedulePreviewRefresh();
    });
    connect(m_enabledCheck, &QCheckBox::toggled, this, [this](bool)
    {
        schedulePreviewRefresh();
    });

    // 网络类型：重新选择后清除“至少选一项”的提示。
    connect(m_profilesEditor, &ks::ui::FlagMaskEditor::valueChanged, this, [this](quint64)
    {
        m_profilesRow->setValidationMessage(QString());
        schedulePreviewRefresh();
    });

    // 名称：重新输入后清除“不能为空”的提示。
    connect(m_nameEdit, &QLineEdit::textChanged, this, [this](const QString&)
    {
        m_nameRow->setValidationMessage(QString());
        schedulePreviewRefresh();
    });

    // 端口文字：除预览外还决定“端口不会写入”提醒是否显示。
    for (QLineEdit* portEdit : { m_localPortsEdit, m_remotePortsEdit })
    {
        connect(portEdit, &QLineEdit::textChanged, this, [this](const QString&)
        {
            refreshProtocolDependentRows();
            schedulePreviewRefresh();
        });
    }

    // 其余文本字段：只影响预览。
    const QList<QLineEdit*> previewOnlyEdits = {
        m_descriptionEdit, m_applicationEdit, m_serviceEdit, m_icmpTypesEdit,
        m_localAddressesEdit, m_remoteAddressesEdit, m_groupingEdit };
    for (QLineEdit* textEdit : previewOnlyEdits)
    {
        connect(textEdit, &QLineEdit::textChanged, this, [this](const QString&)
        {
            schedulePreviewRefresh();
        });
    }
}

void NetworkFirewallRuleEditorDialog::loadRuleEntry(const NetworkFirewallPage::FirewallRuleEntry& ruleEntry)
{
    // 保留初始规则副本：提交时以它为底，未在表单出现的字段原样带回页面。
    m_ruleEntry = ruleEntry;

    // 文本字段直接回填。
    m_nameEdit->setText(ruleEntry.nameText);
    m_descriptionEdit->setText(ruleEntry.descriptionText);
    m_applicationEdit->setText(ruleEntry.applicationText);
    m_serviceEdit->setText(ruleEntry.serviceText);
    m_localPortsEdit->setText(ruleEntry.localPortsText);
    m_remotePortsEdit->setText(ruleEntry.remotePortsText);
    m_icmpTypesEdit->setText(ruleEntry.icmpTypesText);
    m_localAddressesEdit->setText(ruleEntry.localAddressesText);
    m_remoteAddressesEdit->setText(ruleEntry.remoteAddressesText);
    m_groupingEdit->setText(ruleEntry.groupingText);
    m_enabledCheck->setChecked(ruleEntry.enabled);

    // 协议：列表外的协议号（如 GRE=47）按原始数字保留，不再被改写成“任意”。
    if (!m_protocolCombo->setValue(ruleEntry.protocolValue))
    {
        (void)m_protocolCombo->setValue(NET_FW_IP_PROTOCOL_ANY);
    }

    // 方向与动作：未知值保持第一个选项，与原编辑器 findData 失败时的行为一致。
    (void)m_directionCombo->setValue(ruleEntry.directionValue);
    (void)m_actionCombo->setValue(ruleEntry.actionValue);

    // 网络类型：只取域/专用/公用三位（NET_FW_PROFILE2_ALL 显示为三项全选），与原编辑器一致。
    const quint64 profileBits = static_cast<quint64>(static_cast<unsigned long>(ruleEntry.profilesValue));
    m_profilesEditor->setValue(profileBits & kProfileKnownMask);

    // 已有描述或分组时展开折叠分区，避免已有内容被藏起来。
    const bool hasExtraText = !ruleEntry.descriptionText.trimmed().isEmpty()
        || !ruleEntry.groupingText.trimmed().isEmpty();
    ks::ui::SetFoldParameterSectionExpanded(m_extraSection, hasExtraText);
}

long NetworkFirewallRuleEditorDialog::currentProtocolValue(bool* okOut) const
{
    // value(&ok) 同时给出当前文字是否为合法选项或合法协议号。
    bool valueOk = false;
    const qint64 protocolValue = m_protocolCombo->value(&valueOk);
    if (okOut != nullptr)
    {
        *okOut = valueOk;
    }
    return valueOk ? static_cast<long>(protocolValue) : 0;
}

void NetworkFirewallRuleEditorDialog::refreshProtocolDependentRows()
{
    // 当前协议的适用性：协议号不合法时端口与 ICMP 行都隐藏。
    bool protocolOk = false;
    const long protocolValue = currentProtocolValue(&protocolOk);
    const bool portsApply = protocolOk && protocolSupportsPorts(protocolValue);
    const bool icmpApplies = protocolOk && protocolSupportsIcmpTypes(protocolValue);

    // 不适用的行直接隐藏（不留空位），而不是灰掉留在原处。
    m_localPortsRow->setVisible(portsApply);
    m_remotePortsRow->setVisible(portsApply);
    m_icmpTypesRow->setVisible(icmpApplies);

    // 端口行被隐藏但仍有文字（例如审计证据预填后协议为任意）时，提醒这些端口不会写入。
    const bool hasPortText = !m_localPortsEdit->text().trimmed().isEmpty()
        || !m_remotePortsEdit->text().trimmed().isEmpty();
    m_portNoteRow->setVisible(!portsApply && hasPortText);
}

void NetworkFirewallRuleEditorDialog::schedulePreviewRefresh()
{
    // 同一轮事件内的多次字段变化只排一次预览重建。
    if (m_previewScheduled)
    {
        return;
    }
    m_previewScheduled = true;
    QTimer::singleShot(0, this, [this]()
    {
        refreshPreview();
    });
}

void NetworkFirewallRuleEditorDialog::refreshPreview()
{
    m_previewScheduled = false;
    if (m_previewView == nullptr)
    {
        return;
    }

    // 当前协议的适用性决定端口与 ICMP 两行显示实际值还是“不适用”。
    bool protocolOk = false;
    const long protocolValue = currentProtocolValue(&protocolOk);
    const bool portsApply = protocolOk && protocolSupportsPorts(protocolValue);
    const bool icmpApplies = protocolOk && protocolSupportsIcmpTypes(protocolValue);

    // document：预览文档；用户输入原样显示，留空的可选字段显示其含义（任意/全部）。
    ks::ui::FieldDocument document;
    const auto addTextField = [&document](const QString& name, const QString& text, const QString& emptySource)
    {
        const QString trimmedText = text.trimmed();
        if (trimmedText.isEmpty())
        {
            document.field(name, emptySource, true);
        }
        else
        {
            document.field(name, trimmedText, false);
        }
    };

    // 规则本身：名称、状态、方向、动作、网络类型。
    addTextField(QStringLiteral("名称"), m_nameEdit->text(), QStringLiteral("未填写"));
    document.field(QStringLiteral("状态"),
        m_enabledCheck->isChecked() ? QStringLiteral("启用") : QStringLiteral("禁用"), true);
    document.field(QStringLiteral("方向"),
        directionOptionLabel(static_cast<long>(m_directionCombo->value())), true);
    document.field(QStringLiteral("动作"),
        actionOptionLabel(static_cast<long>(m_actionCombo->value())), true);

    // 网络类型：逐项翻译后拼接；语言切换时由 changeEvent 重新生成。
    const quint64 profileBits = m_profilesEditor->value() & kProfileKnownMask;
    QStringList profileNames;
    if ((profileBits & static_cast<quint64>(NET_FW_PROFILE2_DOMAIN)) != 0)
    {
        profileNames.push_back(ks::i18n::sourceText(QStringLiteral("域")));
    }
    if ((profileBits & static_cast<quint64>(NET_FW_PROFILE2_PRIVATE)) != 0)
    {
        profileNames.push_back(ks::i18n::sourceText(QStringLiteral("专用")));
    }
    if ((profileBits & static_cast<quint64>(NET_FW_PROFILE2_PUBLIC)) != 0)
    {
        profileNames.push_back(ks::i18n::sourceText(QStringLiteral("公用")));
    }
    if (profileNames.isEmpty())
    {
        document.field(QStringLiteral("网络类型"), QStringLiteral("未选择"), true);
    }
    else
    {
        document.field(QStringLiteral("网络类型"), profileNames.join(QStringLiteral(" | ")), false);
    }

    // 匹配程序。
    addTextField(QStringLiteral("程序"), m_applicationEdit->text(), QStringLiteral("任意"));
    addTextField(QStringLiteral("服务"), m_serviceEdit->text(), QStringLiteral("任意"));

    // 协议与端口：不适用的字段明确写“不适用”，对应保存时不写入的内容。
    document.field(QStringLiteral("协议"),
        protocolOk ? protocolOptionLabel(protocolValue) : QStringLiteral("协议号无效"), true);
    if (portsApply)
    {
        addTextField(QStringLiteral("本地端口"), m_localPortsEdit->text(), QStringLiteral("任意"));
        addTextField(QStringLiteral("远端端口"), m_remotePortsEdit->text(), QStringLiteral("任意"));
    }
    else
    {
        document.field(QStringLiteral("本地端口"), QStringLiteral("不适用"), true);
        document.field(QStringLiteral("远端端口"), QStringLiteral("不适用"), true);
    }
    if (icmpApplies)
    {
        addTextField(QStringLiteral("ICMP 类型"), m_icmpTypesEdit->text(), QStringLiteral("全部"));
    }
    else
    {
        document.field(QStringLiteral("ICMP 类型"), QStringLiteral("不适用"), true);
    }

    // 地址范围与附加信息。
    addTextField(QStringLiteral("本地地址"), m_localAddressesEdit->text(), QStringLiteral("任意"));
    addTextField(QStringLiteral("远端地址"), m_remoteAddressesEdit->text(), QStringLiteral("任意"));
    addTextField(QStringLiteral("描述"), m_descriptionEdit->text(), QStringLiteral("无"));
    addTextField(QStringLiteral("分组"), m_groupingEdit->text(), QStringLiteral("无"));

    m_previewView->setDocument(document);
}

bool NetworkFirewallRuleEditorDialog::buildRuleEntryFromUi(NetworkFirewallPage::FirewallRuleEntry* ruleEntryOut)
{
    if (ruleEntryOut == nullptr)
    {
        return false;
    }

    // 名称必填：原因显示在名称行下方，并滚动/聚焦到该字段。
    const QString nameText = m_nameEdit->text().trimmed();
    if (nameText.isEmpty())
    {
        m_nameRow->setValidationMessage(QStringLiteral("规则名称不能为空。"));
        m_workspace->revealParameter(m_nameEdit);
        m_nameEdit->setFocus();
        return false;
    }

    // 协议号必须合法；下拉框自身已在字段下方给出校验说明。
    bool protocolOk = false;
    const long protocolValue = currentProtocolValue(&protocolOk);
    if (!protocolOk)
    {
        m_workspace->revealParameter(m_protocolCombo);
        m_protocolCombo->setFocus();
        return false;
    }

    // 网络类型：原始值框合法且至少选中一项；原始值不合法时聚焦原始值框。
    if (!m_profilesEditor->isValid())
    {
        m_workspace->revealParameter(m_profilesEditor);
        if (m_profilesEditor->rawEdit() != nullptr)
        {
            m_profilesEditor->rawEdit()->setFocus();
        }
        return false;
    }
    const quint64 profileBits = m_profilesEditor->value() & kProfileKnownMask;
    if (profileBits == 0)
    {
        m_profilesRow->setValidationMessage(QStringLiteral("至少选择一种网络类型"));
        m_workspace->revealParameter(m_profilesEditor);
        return false;
    }

    // 以初始规则为底写入用户输入；文本统一去掉首尾空白，与原编辑器一致。
    NetworkFirewallPage::FirewallRuleEntry ruleEntry = m_ruleEntry;
    ruleEntry.nameText = nameText;
    ruleEntry.descriptionText = m_descriptionEdit->text().trimmed();
    ruleEntry.applicationText = m_applicationEdit->text().trimmed();
    ruleEntry.serviceText = m_serviceEdit->text().trimmed();
    ruleEntry.localAddressesText = m_localAddressesEdit->text().trimmed();
    ruleEntry.remoteAddressesText = m_remoteAddressesEdit->text().trimmed();
    ruleEntry.groupingText = m_groupingEdit->text().trimmed();

    // 只读取当前协议适用的字段：端口仅 TCP/UDP，ICMP 类型仅 ICMPv4/ICMPv6，其余写空。
    const bool portsApply = protocolSupportsPorts(protocolValue);
    const bool icmpApplies = protocolSupportsIcmpTypes(protocolValue);
    ruleEntry.localPortsText = portsApply ? m_localPortsEdit->text().trimmed() : QString();
    ruleEntry.remotePortsText = portsApply ? m_remotePortsEdit->text().trimmed() : QString();

    // ICMP 类型：留空表示全部类型。原规则有值而用户清空时提交“*”，让写入方明确改回全部类型；
    // 原本就为空时保持为空，写入方不触碰该字段。
    QString icmpTypesText = icmpApplies ? m_icmpTypesEdit->text().trimmed() : QString();
    if (icmpApplies && icmpTypesText.isEmpty() && !ruleEntry.icmpTypesText.trimmed().isEmpty())
    {
        icmpTypesText = QStringLiteral("*");
    }
    ruleEntry.icmpTypesText = icmpTypesText;

    // 取值字段：协议/方向/动作/网络类型；展示文本与指纹由页面按这些取值补齐。
    ruleEntry.enabled = m_enabledCheck->isChecked();
    ruleEntry.protocolValue = protocolValue;
    ruleEntry.directionValue = static_cast<long>(m_directionCombo->value());
    ruleEntry.actionValue = static_cast<long>(m_actionCombo->value());
    ruleEntry.profilesValue = static_cast<long>(profileBits);
    *ruleEntryOut = std::move(ruleEntry);
    return true;
}

void NetworkFirewallRuleEditorDialog::browseApplicationPath()
{
    // startDirectory：当前输入指向的文件所在目录，不存在时交给系统默认位置。
    QString startDirectory;
    const QString currentText = m_applicationEdit->text().trimmed();
    if (!currentText.isEmpty())
    {
        const QFileInfo currentInfo(currentText);
        const QString parentDirectory = currentInfo.isDir()
            ? currentInfo.absoluteFilePath()
            : currentInfo.absolutePath();
        if (QFileInfo::exists(parentDirectory))
        {
            startDirectory = parentDirectory;
        }
    }

    // selectedPath：用户选中的程序完整路径；取消时为空。
    const QString selectedPath = QFileDialog::getOpenFileName(
        this,
        ks::i18n::sourceText(QStringLiteral("选择程序")),
        startDirectory,
        ks::i18n::sourceText(QStringLiteral("可执行文件 (*.exe);;所有文件 (*.*)")));
    if (selectedPath.isEmpty())
    {
        return;
    }
    m_applicationEdit->setText(QDir::toNativeSeparators(selectedPath));
}
