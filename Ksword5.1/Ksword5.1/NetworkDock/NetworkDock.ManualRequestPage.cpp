// ============================================================
// NetworkDock.ManualRequestPage.cpp
// 作用：
// 1) 构建网络 Dock 的“请求构造”页（原位于 NetworkDock.UiBuild.cpp，重排后拆到本文件）；
// 2) 参数按用途分为五个分区：请求目标、请求载荷、响应读取、连接选项、套接字参数（后两个可折叠，默认展开）；
// 3) 字段行统一使用 ParameterForm：普通文字标签 + 一行说明；Winsock 常量名只出现在悬停提示里；
// 4) 地址族/套接字类型/协议使用命名取值下拉（仍接受原始数字），创建/发送/接收标志使用位标志编辑器；
// 5) 实现 NetworkManualRequestForm 的模式显隐：只显示当前模式下真正生效的字段。
// ============================================================

#include "NetworkDock.NavigationData.h"
#include "NetworkDock.InternalCommon.h"
#include "NetworkDock.ManualRequestForm.h"

#include "../UI/CodeTextEdit.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/FlagMaskEditor.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ToolbarMetrics.h"

#include <initializer_list>

using namespace network_dock_detail;

namespace
{
    // ManualSection：一个参数分区及其字段表单。
    struct ManualSection
    {
        QGroupBox* group = nullptr;          // group：参数分区（QGroupBox），由调用方加入参数栏或折叠。
        ks::ui::ParameterForm* form = nullptr; // form：分区内的字段行表单。
    };

    // createManualSection：创建“标题 + 一行用途说明 + 字段表单”的参数分区。
    // 调用方式：const ManualSection s = createManualSection(标题源文, 说明源文, 父控件);
    // 输入：title 分区标题中文源文；description 分区用途说明中文源文；parent 父控件。
    // 输出：分区与表单指针；分区尚未加入任何布局。
    ManualSection createManualSection(const QString& title, const QString& description, QWidget* parent)
    {
        ManualSection section;
        // 1) 分区外框与纵向布局：留白由共享分区样式拥有，表单自身四边为 0。
        section.group = new QGroupBox(title, parent);
        auto* sectionLayout = new QVBoxLayout(section.group);
        section.form = new ks::ui::ParameterForm(section.group);
        sectionLayout->addWidget(section.form);

        // 2) 共享分区样式与用途说明（说明插在布局最上方）。
        ks::ui::StyleParameterSection(section.group);
        ks::ui::SetParameterSectionDescription(section.group, description);
        return section;
    }

    // prepareWinsockValueCombo：统一命名取值下拉的显示与原始数字范围。
    // 输入：combo 目标下拉。原始数字按十进制显示（Winsock 常量习惯写十进制），
    //       允许 0 到 0xFFFFFFFF，与旧版文本框的 32 位无符号解析范围一致。
    void prepareWinsockValueCombo(ks::ui::EnumValueCombo* combo)
    {
        combo->setValueDisplayRadix(10);
        combo->setRawRange(0, static_cast<qint64>(0xFFFFFFFFLL));
    }

    // fillAddressFamilyOptions：地址族选项；执行器目前只支持 IPv4。
    void fillAddressFamilyOptions(ks::ui::EnumValueCombo* combo)
    {
        prepareWinsockValueCombo(combo);
        combo->addOption(AF_INET, QStringLiteral("IPv4"), QStringLiteral("AF_INET，当前唯一支持的地址族"));
        combo->addOption(AF_INET6, QStringLiteral("IPv6"), QStringLiteral("AF_INET6，此工具暂不支持，执行会报错"));
    }

    // fillSocketTypeOptions：套接字类型选项。
    void fillSocketTypeOptions(ks::ui::EnumValueCombo* combo)
    {
        prepareWinsockValueCombo(combo);
        combo->addOption(SOCK_STREAM, QStringLiteral("流式"), QStringLiteral("SOCK_STREAM，面向连接，用于 TCP"));
        combo->addOption(SOCK_DGRAM, QStringLiteral("数据报"), QStringLiteral("SOCK_DGRAM，无连接，用于 UDP"));
        combo->addOption(SOCK_RAW, QStringLiteral("原始"), QStringLiteral("SOCK_RAW，需要管理员权限"));
    }

    // fillProtocolOptions：协议选项。
    void fillProtocolOptions(ks::ui::EnumValueCombo* combo)
    {
        prepareWinsockValueCombo(combo);
        combo->addOption(0, QStringLiteral("自动"), QStringLiteral("由系统按套接字类型选择协议"));
        combo->addOption(IPPROTO_TCP, QStringLiteral("TCP"), QStringLiteral("IPPROTO_TCP"));
        combo->addOption(IPPROTO_UDP, QStringLiteral("UDP"), QStringLiteral("IPPROTO_UDP"));
        combo->addOption(IPPROTO_ICMP, QStringLiteral("ICMP"), QStringLiteral("IPPROTO_ICMP，需配合原始套接字"));
    }

    // fillSocketCreateFlags：WSASocket 常用创建标志；列表外的位仍保留在原始值里。
    void fillSocketCreateFlags(ks::ui::FlagMaskEditor* editor)
    {
        editor->addFlag(WSA_FLAG_OVERLAPPED, QStringLiteral("重叠 I/O"), QStringLiteral("WSA_FLAG_OVERLAPPED"));
        editor->addFlag(WSA_FLAG_NO_HANDLE_INHERIT, QStringLiteral("子进程不继承"),
            QStringLiteral("WSA_FLAG_NO_HANDLE_INHERIT"));
        editor->addFlag(WSA_FLAG_REGISTERED_IO, QStringLiteral("注册 I/O"), QStringLiteral("WSA_FLAG_REGISTERED_IO"));
        editor->addFlag(WSA_FLAG_ACCESS_SYSTEM_SECURITY, QStringLiteral("访问系统安全"),
            QStringLiteral("WSA_FLAG_ACCESS_SYSTEM_SECURITY"));
    }

    // fillSendFlags：send/sendto 标志。
    void fillSendFlags(ks::ui::FlagMaskEditor* editor)
    {
        editor->addFlag(MSG_OOB, QStringLiteral("带外数据"), QStringLiteral("MSG_OOB"));
        editor->addFlag(MSG_DONTROUTE, QStringLiteral("不查路由表"), QStringLiteral("MSG_DONTROUTE"));
    }

    // fillReceiveFlags：recv/recvfrom 标志。
    void fillReceiveFlags(ks::ui::FlagMaskEditor* editor)
    {
        editor->addFlag(MSG_OOB, QStringLiteral("带外数据"), QStringLiteral("MSG_OOB"));
        editor->addFlag(MSG_PEEK, QStringLiteral("只查看不取走"), QStringLiteral("MSG_PEEK"));
        editor->addFlag(MSG_WAITALL, QStringLiteral("收满再返回"), QStringLiteral("MSG_WAITALL"));
    }

    // createTimeoutSpin：创建毫秒超时输入（0 到 1 小时，默认 3000）。
    // 输入：parent 父控件。输出：已设置范围、默认值与单位后缀的 QSpinBox。
    QSpinBox* createTimeoutSpin(QWidget* parent)
    {
        auto* spin = new QSpinBox(parent);
        spin->setRange(0, 60 * 60 * 1000);
        spin->setValue(3000);
        spin->setSuffix(QStringLiteral(" ms"));
        return spin;
    }

    // createPortSpin：创建端口输入（0 到 65535）。
    // 输入：parent 父控件；value 初始端口。输出：QSpinBox。
    QSpinBox* createPortSpin(QWidget* parent, const int value)
    {
        auto* spin = new QSpinBox(parent);
        spin->setRange(0, 65535);
        spin->setValue(value);
        return spin;
    }
}

// ============================================================
// NetworkManualRequestForm：模式显隐
// ============================================================

NetworkManualRequestForm::NetworkManualRequestForm(QObject* parent)
    : QObject(parent)
{
}

bool NetworkManualRequestForm::overrideEnabled() const
{
    return overrideCheck != nullptr && overrideCheck->isChecked();
}

bool NetworkManualRequestForm::receiveEnabled() const
{
    return receiveCheck != nullptr && receiveCheck->isChecked();
}

bool NetworkManualRequestForm::bindEnabled() const
{
    return bindCheck != nullptr && bindCheck->isChecked();
}

bool NetworkManualRequestForm::effectiveProtocolIsTcp() const
{
    // 未手动指定：执行器按请求模式套用 TCP/UDP 默认值。
    if (!overrideEnabled())
    {
        return apiCombo != nullptr
            && static_cast<ks::network::ManualNetworkApiKind>(apiCombo->currentData().toInt())
                == ks::network::ManualNetworkApiKind::WinSockTcp;
    }
    // 手动指定：执行器只认协议字段等于 IPPROTO_TCP；非法取值无法执行，按否处理。
    bool valueOk = false;
    const qint64 protocolValue = protocolCombo != nullptr ? protocolCombo->value(&valueOk) : 0;
    return valueOk && protocolValue == IPPROTO_TCP;
}

bool NetworkManualRequestForm::effectiveSocketIsStream() const
{
    // 未手动指定：TCP 模式创建流式套接字，UDP 模式创建数据报套接字。
    if (!overrideEnabled())
    {
        return apiCombo != nullptr
            && static_cast<ks::network::ManualNetworkApiKind>(apiCombo->currentData().toInt())
                == ks::network::ManualNetworkApiKind::WinSockTcp;
    }
    // 手动指定：按套接字类型字段判断。
    bool valueOk = false;
    const qint64 typeValue = socketTypeCombo != nullptr ? socketTypeCombo->value(&valueOk) : 0;
    return valueOk && typeValue == SOCK_STREAM;
}

void NetworkManualRequestForm::normalizeSocketCombos()
{
    // 合法取值重新写回一次：等于选项的数字显示为“名称 (数值)”，其它数字整理成规范十进制。
    for (ks::ui::EnumValueCombo* combo : {addressFamilyCombo, socketTypeCombo, protocolCombo})
    {
        if (combo == nullptr)
        {
            continue;
        }
        bool valueOk = false;
        const qint64 currentValue = combo->value(&valueOk);
        if (valueOk)
        {
            combo->setValue(currentValue);
        }
    }
}

void NetworkManualRequestForm::connectApplicability()
{
    // sync：所有模式输入共用的刷新入口。
    const auto sync = [this]()
    {
        syncApplicability();
    };

    // 1) 请求模式、载荷格式切换：影响 TCP 专用选项、连接说明与载荷说明。
    if (apiCombo != nullptr)
    {
        connect(apiCombo, &QComboBox::currentIndexChanged, this, sync);
    }
    if (payloadFormatCombo != nullptr)
    {
        connect(payloadFormatCombo, &QComboBox::currentIndexChanged, this, sync);
    }

    // 2) 手动指定开关：展开前先把下拉里的原始数字整理成选项名称。
    if (overrideCheck != nullptr)
    {
        connect(overrideCheck, &QCheckBox::toggled, this, [this](const bool checked)
        {
            if (checked)
            {
                normalizeSocketCombos();
            }
            syncApplicability();
        });
    }

    // 3) 本地绑定、读取响应开关：显隐各自的附属字段。
    if (bindCheck != nullptr)
    {
        connect(bindCheck, &QCheckBox::toggled, this, sync);
    }
    if (receiveCheck != nullptr)
    {
        connect(receiveCheck, &QCheckBox::toggled, this, sync);
    }

    // 4) 手动协议/套接字类型变化：决定 TCP 专用选项与连接说明。
    for (ks::ui::EnumValueCombo* combo : {protocolCombo, socketTypeCombo})
    {
        if (combo == nullptr)
        {
            continue;
        }
        connect(combo, &ks::ui::EnumValueCombo::valueChanged, this, sync);
        connect(combo, &ks::ui::EnumValueCombo::validityChanged, this, sync);
    }
}

void NetworkManualRequestForm::syncApplicability()
{
    // 1) 手动套接字参数：只有勾选后四个底层字段才参与请求。
    const bool manualSocket = overrideEnabled();
    for (ks::ui::ParameterFieldRow* row : {addressFamilyRow, socketTypeRow, protocolRow, socketFlagsRow})
    {
        if (row != nullptr)
        {
            row->setVisible(manualSocket);
        }
    }

    // 2) 本地绑定：只有勾选后本地地址与端口才会被 bind。
    const bool bindOn = bindEnabled();
    for (ks::ui::ParameterFieldRow* row : {localAddressRow, localPortRow})
    {
        if (row != nullptr)
        {
            row->setVisible(bindOn);
        }
    }

    // 3) 读取响应：上限、接收超时与接收标志只在读取时起作用。
    const bool receiveOn = receiveEnabled();
    for (ks::ui::ParameterFieldRow* row : {receiveMaxBytesRow, receiveTimeoutRow, receiveFlagsRow})
    {
        if (row != nullptr)
        {
            row->setVisible(receiveOn);
        }
    }

    // 4) TCP 专用：禁用小包合并与发送后半关闭只在实际协议为 TCP 时生效。
    const bool tcp = effectiveProtocolIsTcp();
    for (ks::ui::ParameterFieldRow* row : {noDelayRow, shutdownRow})
    {
        if (row != nullptr)
        {
            row->setVisible(tcp);
        }
    }

    // 5) 发送前先连接：流式套接字必须连接，数据报可改用 sendto/recvfrom。
    if (connectRow != nullptr)
    {
        connectRow->setHelpText(effectiveSocketIsStream()
            ? QStringLiteral("TCP 需要先连接，取消后发送会失败")
            : QStringLiteral("取消后改用 sendto/recvfrom 直接收发"));
    }

    // 6) 载荷说明：随载荷格式给出写法示例。
    if (payloadRow != nullptr && payloadFormatCombo != nullptr)
    {
        const bool hexPayload = payloadFormatCombo->currentData().toInt()
            == static_cast<int>(ks::network::ManualPayloadFormat::HexBytes);
        payloadRow->setHelpText(hexPayload
            ? QStringLiteral("空格分隔的字节，例如 48 65 6C 6C 6F")
            : QStringLiteral("按 UTF-8 文本原样发送"));
    }

    // 7) 折叠摘要：收起时也能看到关键开关的状态。
    if (socketGroup != nullptr)
    {
        ks::ui::SetFoldParameterSectionSummary(socketGroup,
            manualSocket ? QStringLiteral("手动指定") : QStringLiteral("按请求模式自动"));
    }
    if (advancedGroup != nullptr)
    {
        ks::ui::SetFoldParameterSectionSummary(advancedGroup,
            bindOn ? QStringLiteral("已启用本地绑定") : QString());
    }
}

// ============================================================
// NetworkDock::initializeManualRequestTab：构建请求构造页
// ============================================================

void NetworkDock::initializeManualRequestTab()
{
    // 0) 页面容器：冷加载壳已创建时直接复用，保持页签索引与导航登记不变。
    if (m_manualRequestPage == nullptr) m_manualRequestPage = new QWidget(this);
    m_manualRequestLayout = new QVBoxLayout(m_manualRequestPage);
    m_manualRequestLayout->setContentsMargins(6, 6, 6, 6);
    m_manualRequestLayout->setSpacing(6);

    // 1) 参数独立滚动、执行动作固定、结果单独展示；宽屏参数栏占 60%。
    auto* workspace = new ks::ui::ParameterWorkspace(m_manualRequestPage, 480);
    workspace->useWideParameterLayout(60);
    m_manualRequestLayout->addWidget(workspace);
    QVBoxLayout* contentLayout = workspace->parameters();
    QWidget* contentWidget = contentLayout->parentWidget();

    // form：登记类型化控件与模式显隐逻辑，随页面销毁。
    auto* form = new NetworkManualRequestForm(m_manualRequestPage);
    m_manualRequestForm = form;
    form->workspace = workspace;

    // 2) 请求目标：协议模式与远端端点。
    const ManualSection target = createManualSection(
        QStringLiteral("请求目标"), QStringLiteral("选择协议并填写要连接的远端"), contentWidget);
    m_manualApiCombo = new QComboBox(target.form);
    // 逐页引导目标：请求模式下拉框
    m_manualApiCombo->setProperty("ks_tour_target", QStringLiteral("ks_network_manual_mode"));
    ks::ui::StylePrimaryCombo(m_manualApiCombo);
    m_manualApiCombo->addItem(QStringLiteral("WinSock TCP 请求"), static_cast<int>(ks::network::ManualNetworkApiKind::WinSockTcp));
    m_manualApiCombo->addItem(QStringLiteral("WinSock UDP 请求"), static_cast<int>(ks::network::ManualNetworkApiKind::WinSockUdp));
    m_manualApiCombo->setToolTip(QStringLiteral("切换请求模式：TCP（connect/send/recv）或 UDP。"));
    target.form->addField(QStringLiteral("请求模式"), m_manualApiCombo,
        QStringLiteral("TCP 先建立连接再收发，UDP 直接发数据报"));

    m_manualRemoteAddressEdit = new QLineEdit(QStringLiteral("127.0.0.1"), target.form);
    // 逐页引导目标：远端地址输入框
    m_manualRemoteAddressEdit->setProperty("ks_tour_target", QStringLiteral("ks_network_manual_remote"));
    target.form->addField(QStringLiteral("远端地址"), m_manualRemoteAddressEdit,
        QStringLiteral("只支持 IPv4 地址，例如 192.168.1.10"));
    m_manualRemotePortSpin = createPortSpin(target.form, 80);
    target.form->addField(QStringLiteral("远端端口"), m_manualRemotePortSpin);

    m_manualConnectBeforeSendCheck = new QCheckBox(QStringLiteral("发送前先连接"), target.form);
    m_manualConnectBeforeSendCheck->setChecked(true);
    m_manualConnectBeforeSendCheck->setToolTip(QStringLiteral("先调用 connect，再用 send/recv 收发"));
    form->connectRow = target.form->addWideField(m_manualConnectBeforeSendCheck);
    contentLayout->addWidget(target.group);

    // 3) 请求载荷：格式选择 + 载荷编辑区（说明随格式变化）。
    const ManualSection payload = createManualSection(
        QStringLiteral("请求载荷"), QStringLiteral("要发送的数据，可写文本或十六进制字节"), contentWidget);
    m_manualPayloadFormatCombo = new QComboBox(payload.form);
    m_manualPayloadFormatCombo->addItem(QStringLiteral("ASCII 文本"), static_cast<int>(ks::network::ManualPayloadFormat::AsciiText));
    m_manualPayloadFormatCombo->addItem(QStringLiteral("十六进制字节"), static_cast<int>(ks::network::ManualPayloadFormat::HexBytes));
    m_manualPayloadFormatCombo->setToolTip(QStringLiteral("十六进制模式示例：48 65 6C 6C 6F"));
    payload.form->addField(QStringLiteral("载荷格式"), m_manualPayloadFormatCombo);

    auto* payloadEditor = new CodeTextEdit(payload.form);
    payloadEditor->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
    payloadEditor->setLineNumbersVisible(false);
    payloadEditor->setCompactMode(true);
    m_manualPayloadEditor = payloadEditor;
    m_manualPayloadEditor->setPlaceholderText(QStringLiteral("在此输入请求载荷。"));
    m_manualPayloadEditor->setMinimumHeight(150);
    m_manualPayloadEditor->setMaximumHeight(240);
    m_manualPayloadEditor->setLineWrapMode(QPlainTextEdit::WidgetWidth);
    m_manualPayloadEditor->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    form->payloadRow = payload.form->addWideField(m_manualPayloadEditor);
    contentLayout->addWidget(payload.group);

    // 4) 响应读取：读取开关与只在读取时生效的上限，以及 TCP 半关闭。
    const ManualSection response = createManualSection(
        QStringLiteral("响应读取"), QStringLiteral("发送后是否等待并读取对方的回应"), contentWidget);
    m_manualReceiveAfterSendCheck = new QCheckBox(QStringLiteral("发送后读取响应"), response.form);
    m_manualReceiveAfterSendCheck->setChecked(true);
    response.form->addWideField(m_manualReceiveAfterSendCheck);

    m_manualReceiveMaxBytesSpin = new QSpinBox(response.form);
    m_manualReceiveMaxBytesSpin->setRange(1, 1024 * 1024);
    m_manualReceiveMaxBytesSpin->setValue(4096);
    m_manualReceiveMaxBytesSpin->setSuffix(QStringLiteral(" 字节"));
    form->receiveMaxBytesRow = response.form->addField(QStringLiteral("读取上限"), m_manualReceiveMaxBytesSpin,
        QStringLiteral("超过上限的回应数据不会读取"));

    m_manualShutdownSendCheck = new QCheckBox(QStringLiteral("发送后半关闭"), response.form);
    m_manualShutdownSendCheck->setChecked(false);
    m_manualShutdownSendCheck->setToolTip(QStringLiteral("发送完成后调用 shutdown(SD_SEND)"));
    form->shutdownRow = response.form->addWideField(m_manualShutdownSendCheck,
        QStringLiteral("部分服务收到半关闭后才开始回应"));
    contentLayout->addWidget(response.group);

    // 5) 连接选项（默认展开）：本地绑定、收发超时、收发标志与套接字选项，顺序与原“高级”分区一致。
    const ManualSection advanced = createManualSection(
        QStringLiteral("连接选项"), QStringLiteral("本地绑定、收发超时与套接字选项，通常保持默认"), contentWidget);
    m_manualEnableBindCheck = new QCheckBox(QStringLiteral("绑定本地地址"), advanced.form);
    m_manualEnableBindCheck->setToolTip(QStringLiteral("执行前先 bind 到下方的本地地址和端口"));
    advanced.form->addWideField(m_manualEnableBindCheck);

    m_manualLocalAddressEdit = new QLineEdit(QStringLiteral("0.0.0.0"), advanced.form);
    form->localAddressRow = advanced.form->addField(QStringLiteral("本地地址"), m_manualLocalAddressEdit,
        QStringLiteral("本机网卡的 IPv4 地址，0.0.0.0 表示任意"));
    m_manualLocalPortSpin = createPortSpin(advanced.form, 0);
    form->localPortRow = advanced.form->addField(QStringLiteral("本地端口"), m_manualLocalPortSpin,
        QStringLiteral("0 表示由系统分配"));

    m_manualSendTimeoutSpin = createTimeoutSpin(advanced.form);
    advanced.form->addField(QStringLiteral("发送超时"), m_manualSendTimeoutSpin,
        QStringLiteral("发送阻塞超过该时长即失败，0 表示不限"));

    // 接收超时：只在“发送后读取响应”勾选时显示，显隐由 syncApplicability 统一处理。
    m_manualRecvTimeoutSpin = createTimeoutSpin(advanced.form);
    form->receiveTimeoutRow = advanced.form->addField(QStringLiteral("接收超时"), m_manualRecvTimeoutSpin,
        QStringLiteral("0 表示一直等待；超时只记录，不算失败"));

    auto* sendFlags = new ks::ui::FlagMaskEditor(advanced.form);
    fillSendFlags(sendFlags);
    form->sendFlagsEditor = sendFlags;
    m_manualSendFlagsEdit = sendFlags->rawEdit();
    advanced.form->addField(QStringLiteral("发送标志"), sendFlags,
        QStringLiteral("传给 send 的标志，通常保持为 0"));

    // 接收标志：位标志编辑器，原始十六进制仍可直接输入；只在读取响应时显示。
    auto* receiveFlags = new ks::ui::FlagMaskEditor(advanced.form);
    fillReceiveFlags(receiveFlags);
    form->receiveFlagsEditor = receiveFlags;
    m_manualReceiveFlagsEdit = receiveFlags->rawEdit();
    form->receiveFlagsRow = advanced.form->addField(QStringLiteral("接收标志"), receiveFlags,
        QStringLiteral("传给 recv 的标志，通常保持为 0"));

    m_manualReuseAddressCheck = new QCheckBox(QStringLiteral("允许地址复用"), advanced.form);
    m_manualReuseAddressCheck->setToolTip(QStringLiteral("设置 SO_REUSEADDR 套接字选项"));
    advanced.form->addWideField(m_manualReuseAddressCheck, QStringLiteral("本地端口已被占用时仍尝试绑定"));
    m_manualNoDelayCheck = new QCheckBox(QStringLiteral("小数据立即发送"), advanced.form);
    m_manualNoDelayCheck->setToolTip(QStringLiteral("设置 TCP_NODELAY 套接字选项"));
    form->noDelayRow = advanced.form->addWideField(m_manualNoDelayCheck, QStringLiteral("关闭小包合并，降低发送时延"));
    form->advancedGroup = advanced.group;
    // 分区默认展开，底层参数直接可见，用户仍可点标题收起。
    QWidget* advancedFold = ks::ui::FoldParameterSection(advanced.group, true);
    contentLayout->addWidget(advancedFold);

    // 6) 套接字参数（默认展开）：默认按请求模式自动选择，勾选后才读取下方四个底层字段。
    const ManualSection socketSection = createManualSection(
        QStringLiteral("套接字参数"), QStringLiteral("创建套接字时使用的底层参数"), contentWidget);
    m_manualOverrideSocketParameterCheck = new QCheckBox(QStringLiteral("手动指定套接字参数"), socketSection.form);
    m_manualOverrideSocketParameterCheck->setToolTip(QStringLiteral("用下方参数调用 WSASocket 创建套接字"));
    socketSection.form->addWideField(m_manualOverrideSocketParameterCheck, QStringLiteral("关闭时按请求模式自动选择"));

    // 6.1) 三个命名取值下拉：其它模块按文本框写入推荐值，因此登记其内部输入框为兼容指针。
    auto* addressFamily = new ks::ui::EnumValueCombo(socketSection.form);
    fillAddressFamilyOptions(addressFamily);
    form->addressFamilyCombo = addressFamily;
    m_manualAddressFamilyEdit = addressFamily->lineEdit();
    form->addressFamilyRow = socketSection.form->addField(QStringLiteral("地址族"), addressFamily);

    auto* socketType = new ks::ui::EnumValueCombo(socketSection.form);
    fillSocketTypeOptions(socketType);
    form->socketTypeCombo = socketType;
    m_manualSocketTypeEdit = socketType->lineEdit();
    form->socketTypeRow = socketSection.form->addField(QStringLiteral("套接字类型"), socketType);

    auto* protocolSelect = new ks::ui::EnumValueCombo(socketSection.form);
    fillProtocolOptions(protocolSelect);
    form->protocolCombo = protocolSelect;
    m_manualProtocolEdit = protocolSelect->lineEdit();
    form->protocolRow = socketSection.form->addField(QStringLiteral("协议"), protocolSelect);

    // 6.1.1) 三个下拉的说明行跟随当前选项，原始数字的进制规则写在悬停提示里。
    for (ks::ui::ParameterFieldRow* rawRow : {form->addressFamilyRow, form->socketTypeRow, form->protocolRow})
    {
        if (rawRow != nullptr)
        {
            rawRow->setToolTip(QStringLiteral("也可输入数字：十进制，0x 开头按十六进制"));
        }
    }

    // 6.2) 创建标志：位标志编辑器，原始十六进制仍可直接输入。
    auto* socketFlags = new ks::ui::FlagMaskEditor(socketSection.form);
    fillSocketCreateFlags(socketFlags);
    form->socketFlagsEditor = socketFlags;
    m_manualSocketFlagsEdit = socketFlags->rawEdit();
    form->socketFlagsRow = socketSection.form->addField(QStringLiteral("创建标志"), socketFlags,
        QStringLiteral("传给 WSASocket 的标志"));
    form->socketGroup = socketSection.group;
    QWidget* socketFold = ks::ui::FoldParameterSection(socketSection.group, true);
    contentLayout->addWidget(socketFold);

    // 7) 宽屏两列：左侧目标与载荷，右侧响应与两个折叠分区；不足两列时回到上面的阅读顺序。
    ks::ui::ArrangeParameterColumns(contentLayout, {target.group, payload.group},
        {response.group, advancedFold, socketFold}, 300);

    // 8) 固定执行栏：执行请求（主动作）与恢复默认参数。
    QHBoxLayout* actionButtonLayout = workspace->actions();
    m_manualExecuteButton = new QPushButton(QStringLiteral("执行请求"), m_manualRequestPage);
    // 逐页引导目标：执行请求按钮
    m_manualExecuteButton->setProperty("ks_tour_target", QStringLiteral("ks_network_manual_execute"));
    // 此动作使用纯色主题，保留页面原有图标、状态和业务连接。
    ks::ui::ApplyFlatButtonTheme(m_manualExecuteButton, ks::ui::FlatButtonTone::Accent,
        ks::ui::FlatButtonAppearance::Solid);
    m_manualExecuteButton->setIcon(QIcon(":/Icon/process_start.svg"));
    m_manualExecuteButton->setToolTip(QStringLiteral("按上方参数立即执行一次网络请求。"));

    m_manualResetButton = new QPushButton(QStringLiteral("恢复默认参数"), m_manualRequestPage);
    // 此动作使用纯色主题，保留页面原有图标、状态和业务连接。
    ks::ui::ApplyFlatButtonTheme(m_manualResetButton, ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);
    m_manualResetButton->setIcon(QIcon(":/Icon/log_clear.svg"));
    m_manualResetButton->setToolTip(QStringLiteral("重置请求构造页全部参数。"));

    actionButtonLayout->addWidget(m_manualExecuteButton);
    actionButtonLayout->addWidget(m_manualResetButton);
    actionButtonLayout->addStretch(1);
    ks::ui::NormalizeToolbarRow(actionButtonLayout);

    // 9) 结果区：执行中的细进度行（复用于每次执行）+ 执行记录。
    form->progressStrip = new ks::ui::InlineProgressStrip(m_manualRequestPage);
    workspace->results()->addWidget(form->progressStrip);

    QGroupBox* resultGroup = new QGroupBox(QStringLiteral("执行记录"), m_manualRequestPage);
    ks::ui::StyleParameterSection(resultGroup);
    QVBoxLayout* resultLayout = new QVBoxLayout(resultGroup);
    m_manualResultOutput = new CodeTextEdit(resultGroup);
    static_cast<CodeTextEdit*>(m_manualResultOutput)->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
    m_manualResultOutput->setReadOnly(true);
    m_manualResultOutput->setMaximumBlockCount(800);
    m_manualResultOutput->setLineWrapMode(QPlainTextEdit::WidgetWidth);
    m_manualResultOutput->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
    m_manualResultOutput->setPlaceholderText(QStringLiteral("执行结果、响应摘要和错误码会显示在这里。"));
    resultLayout->addWidget(m_manualResultOutput, 1);
    workspace->results()->addWidget(resultGroup, 1);

    // 10) 首次执行前结果区显示空态说明；执行或载入回放草稿后切换为执行记录。
    workspace->setResultsPlaceholder(QStringLiteral("设置参数后点击“执行请求”查看结果"));
    workspace->finish();

    // 11) 模式显隐接线，再按默认模式回填一组可直接执行的参数。
    form->apiCombo = m_manualApiCombo;
    form->payloadFormatCombo = m_manualPayloadFormatCombo;
    form->overrideCheck = m_manualOverrideSocketParameterCheck;
    form->bindCheck = m_manualEnableBindCheck;
    form->receiveCheck = m_manualReceiveAfterSendCheck;
    form->connectApplicability();
    resetManualRequestForm();
    // 构造期的默认回填不是用户操作，不留在执行记录里（框架日志仍会记录）。
    m_manualResultOutput->clear();
    form->syncApplicability();

    network_navigation_detail::AddTab(m_sideTabWidget, m_manualRequestPage, QStringLiteral("manual-request"), QIcon(":/Icon/process_main.svg"));

    kLogEvent initManualTabEvent;
    info << initManualTabEvent << "[NetworkDock] 请求构造页初始化完成。" << eol;
}
