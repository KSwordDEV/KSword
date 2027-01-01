#include "NetworkQosPage.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/ParameterForm.h"
#include "../UI/MetricAreaWindow.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ResultTableHost.h"
#include "../UI/SegmentedControl.h"
#include "../UI/TablePresentation.h"
#include "../UI/ToolbarMetrics.h"
#include <QAbstractTableModel>
#include <QCheckBox>
#include <QComboBox>
#include <QDoubleSpinBox>
#include <QDir>
#include <QEvent>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSaveFile>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QTableView>
#include <QVBoxLayout>
#include <algorithm>
#include <cmath>
namespace
{
using namespace ks::r3::network;
QString L(const char *s)
{
    return ks::i18n::sourceText(QString::fromUtf8(s));
}
QString policyMessage(const std::wstring &value)
{
    const auto language = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
    return language.packedSourceText(language.displayText(QString::fromStdWString(value)));
}
void bind(QObject *object, const char *key, const char *source)
{
    ks::i18n::LanguageManager::instance().bindText(object, QString::fromLatin1(key), QString::fromUtf8(source));
}
QString rate(const QosPolicy &p)
{
    if (!p.outboundBytesPerSecond)
        return L("未配置带宽上限");
    if (p.outboundBytesPerSecond < 1024)
        return QStringLiteral("%1 B/s").arg(p.outboundBytesPerSecond);
    return QStringLiteral("%1 KiB/s").arg(static_cast<double>(p.outboundBytesPerSecond) / 1024.0, 0, 'f', 2);
}
// KiB is binary: ten fractional decimal digits retain every integer byte.
// Trim presentation zeros without reducing the editor's stored precision.
class ByteRateSpinBox final : public QDoubleSpinBox
{
  public:
    using QDoubleSpinBox::QDoubleSpinBox;

  protected:
    QString textFromValue(double value) const override
    {
        auto numericLocale = locale();
        if (!isGroupSeparatorShown())
            numericLocale.setNumberOptions(numericLocale.numberOptions() | QLocale::OmitGroupSeparator);
        QString text = numericLocale.toString(value, 'f', 10);
        while (text.endsWith(QLatin1Char('0')))
            text.chop(1);
        if (text.endsWith(locale().decimalPoint()))
            text.chop(locale().decimalPoint().size());
        return text;
    }
};
bool parseQosDraft(const QJsonObject &row, QosPolicy &policy)
{
    const auto string = [&](const char *name, std::wstring &output, bool required = false) {
        const auto value = row.value(QString::fromLatin1(name));
        if (value.isUndefined() && !required)
        {
            output.clear();
            return true;
        }
        if (!value.isString())
            return false;
        output = value.toString().toStdWString();
        return true;
    };
    const auto integer = [&](const char *name, int fallback, int minimum, int maximum, int &output) {
        const auto value = row.value(QString::fromLatin1(name));
        if (value.isUndefined())
        {
            output = fallback;
            return true;
        }
        if (!value.isDouble() || !std::isfinite(value.toDouble()) || std::floor(value.toDouble()) != value.toDouble() ||
            value.toDouble() < minimum || value.toDouble() > maximum)
            return false;
        output = value.toInt();
        return true;
    };
    QosPolicy candidate;
    const auto rateValue = row.value(QStringLiteral("outboundBytesPerSecond"));
    if (!rateValue.isString())
        return false;
    const auto rateText = rateValue.toString();
    if (rateText.isEmpty() || !std::all_of(rateText.cbegin(), rateText.cend(),
                                           [](QChar ch) { return ch >= QLatin1Char('0') && ch <= QLatin1Char('9'); }))
        return false;
    bool parsed = false;
    candidate.outboundBytesPerSecond = rateText.toULongLong(&parsed);
    int sourceStart = 0, sourceEnd = 0, destStart = 0, destEnd = 0, protocol = 0, precedence = 127;
    if (!parsed || candidate.outboundBytesPerSecond > 1024000000000ULL ||
        !string("application", candidate.applicationPath, true) || !string("sourcePrefix", candidate.sourcePrefix) ||
        !string("destinationPrefix", candidate.destinationPrefix) || !integer("dscp", -1, -1, 63, candidate.dscp) ||
        !integer("priority8021", -1, -1, 7, candidate.priority8021) ||
        !integer("sourcePortStart", 0, 0, 65535, sourceStart) || !integer("sourcePortEnd", 0, 0, 65535, sourceEnd) ||
        !integer("destinationPortStart", 0, 0, 65535, destStart) ||
        !integer("destinationPortEnd", 0, 0, 65535, destEnd) || !integer("protocol", 0, 0, 3, protocol) ||
        !integer("precedence", 127, 0, 255, precedence))
        return false;
    const auto validPorts = [](int first, int last) {
        return (first == 0 && last == 0) || (first > 0 && last >= first);
    };
    const auto enabled = row.value(QStringLiteral("enabled"));
    if ((!enabled.isUndefined() && !enabled.isBool()) || !validPorts(sourceStart, sourceEnd) ||
        !validPorts(destStart, destEnd))
        return false;
    candidate.enabled = enabled.isUndefined() || enabled.toBool();
    candidate.sourcePortStart = static_cast<std::uint16_t>(sourceStart);
    candidate.sourcePortEnd = static_cast<std::uint16_t>(sourceEnd);
    candidate.destinationPortStart = static_cast<std::uint16_t>(destStart);
    candidate.destinationPortEnd = static_cast<std::uint16_t>(destEnd);
    candidate.protocol = static_cast<QosProtocol>(protocol);
    candidate.precedence = static_cast<std::uint32_t>(precedence);
    candidate.scope = candidate.applicationPath.empty() ? PolicyScope::AllApplications : PolicyScope::ApplicationImage;
    candidate.managed = true; // A draft never inherits the provider's writable identity.
    policy = std::move(candidate);
    return true;
}

// QosSection：一个参数分区及其字段表单。
struct QosSection
{
    QGroupBox *group = nullptr;            // group：参数分区，由调用方加入参数栏或折叠。
    ks::ui::ParameterForm *form = nullptr; // form：分区内的字段行表单。
};

// createQosSection：创建“标题 + 一行用途说明 + 字段表单”的参数分区。
// 调用方式：const QosSection s = createQosSection(group, 说明源文);
// 输入：group 已创建的分组（标题可由 bindText 或构造参数提供）；description 分区用途说明中文源文。
// 输出：分组与表单指针；分组尚未加入任何布局。
QosSection createQosSection(QGroupBox *group, const QString &description)
{
    QosSection section;
    section.group = group;
    // 1) 分组纵向布局 + 字段表单：表单四边留白为 0，留白由共享分区样式拥有。
    auto *sectionLayout = new QVBoxLayout(group);
    section.form = new ks::ui::ParameterForm(group);
    sectionLayout->addWidget(section.form);
    // 2) 共享分区样式与用途说明（说明插在布局最上方）。
    ks::ui::StyleParameterSection(group);
    ks::ui::SetParameterSectionDescription(group, description);
    return section;
}

// fillDscpOptions：DSCP 标记的命名等级（RFC 4594 常用取值），其它 0~63 的数字可直接输入。
// 输入：combo 目标下拉。-1 表示不修改程序自身的标记。
void fillDscpOptions(ks::ui::EnumValueCombo *combo)
{
    // 1) 显示与范围：DSCP 习惯写十进制；原始数字只接受 0~63，-1 作为“不修改”选项保留。
    combo->setValueDisplayRadix(10);
    combo->setRawRange(0, 63);
    combo->addOption(-1, QStringLiteral("不修改"), QStringLiteral("保留程序自己设置的标记"));
    combo->addOption(0, QStringLiteral("CS0 尽力而为"), QStringLiteral("默认等级，不做优先处理"));
    combo->addOption(8, QStringLiteral("CS1 低优先级"), QStringLiteral("后台下载等可以让路的流量"));
    // 2) AF 保证转发：类别数字越大越优先，末位越大拥塞时越先丢弃。
    combo->addOption(10, QStringLiteral("AF11"), QStringLiteral("保证转发第 1 类，低丢弃"));
    combo->addOption(12, QStringLiteral("AF12"), QStringLiteral("保证转发第 1 类，中丢弃"));
    combo->addOption(14, QStringLiteral("AF13"), QStringLiteral("保证转发第 1 类，高丢弃"));
    combo->addOption(16, QStringLiteral("CS2"), QStringLiteral("运维管理类流量"));
    combo->addOption(18, QStringLiteral("AF21"), QStringLiteral("保证转发第 2 类，低丢弃"));
    combo->addOption(20, QStringLiteral("AF22"), QStringLiteral("保证转发第 2 类，中丢弃"));
    combo->addOption(22, QStringLiteral("AF23"), QStringLiteral("保证转发第 2 类，高丢弃"));
    combo->addOption(24, QStringLiteral("CS3"), QStringLiteral("信令或广播视频"));
    combo->addOption(26, QStringLiteral("AF31"), QStringLiteral("保证转发第 3 类，低丢弃"));
    combo->addOption(28, QStringLiteral("AF32"), QStringLiteral("保证转发第 3 类，中丢弃"));
    combo->addOption(30, QStringLiteral("AF33"), QStringLiteral("保证转发第 3 类，高丢弃"));
    combo->addOption(32, QStringLiteral("CS4"), QStringLiteral("实时交互类流量"));
    combo->addOption(34, QStringLiteral("AF41"), QStringLiteral("保证转发第 4 类，低丢弃"));
    combo->addOption(36, QStringLiteral("AF42"), QStringLiteral("保证转发第 4 类，中丢弃"));
    combo->addOption(38, QStringLiteral("AF43"), QStringLiteral("保证转发第 4 类，高丢弃"));
    // 3) 高优先级：EF 用于语音，CS6/CS7 留给网络设备自身。
    combo->addOption(40, QStringLiteral("CS5"), QStringLiteral("语音信令等重要流量"));
    combo->addOption(46, QStringLiteral("EF 加速转发"), QStringLiteral("语音等对时延敏感的流量"));
    combo->addOption(48, QStringLiteral("CS6 网络控制"), QStringLiteral("路由协议使用，普通程序勿用"));
    combo->addOption(56, QStringLiteral("CS7 网络保留"), QStringLiteral("网络保留等级，普通程序勿用"));
}

// fillPriority8021Options：802.1p 优先级（IEEE 802.1Q 流量类型），0~7 全部有名称。
// 输入：combo 目标下拉。注意 1（后台）低于 0（尽力而为）。
void fillPriority8021Options(ks::ui::EnumValueCombo *combo)
{
    combo->setValueDisplayRadix(10);
    combo->setRawRange(0, 7);
    combo->addOption(-1, QStringLiteral("不修改"), QStringLiteral("保留原有的优先级"));
    combo->addOption(1, QStringLiteral("后台"), QStringLiteral("最低等级，可以让路（BK）"));
    combo->addOption(0, QStringLiteral("尽力而为"), QStringLiteral("默认等级（BE）"));
    combo->addOption(2, QStringLiteral("优先尽力"), QStringLiteral("略高于默认等级（EE）"));
    combo->addOption(3, QStringLiteral("关键应用"), QStringLiteral("业务关键数据（CA）"));
    combo->addOption(4, QStringLiteral("视频"), QStringLiteral("时延低于 100 毫秒（VI）"));
    combo->addOption(5, QStringLiteral("语音"), QStringLiteral("时延低于 10 毫秒（VO）"));
    combo->addOption(6, QStringLiteral("网际控制"), QStringLiteral("路由等网络控制流量（IC）"));
    combo->addOption(7, QStringLiteral("网络控制"), QStringLiteral("最高等级，普通程序勿用（NC）"));
}

// fillPrecedenceOptions：策略优先顺序的常用取值，0~255 的其它数字可直接输入。
// 输入：combo 目标下拉。新建策略默认 127，与系统 New-NetQosPolicy 的默认值一致。
void fillPrecedenceOptions(ks::ui::EnumValueCombo *combo)
{
    combo->setValueDisplayRadix(10);
    combo->setRawRange(0, 255);
    combo->addOption(0, QStringLiteral("最小值"));
    combo->addOption(127, QStringLiteral("默认值"));
    combo->addOption(255, QStringLiteral("最大值"));
}

// createPortRange：把起止两个端口输入排成一行“起始 – 结束”。
// 输入：start/end 端口输入；parent 容器父控件。输出：可直接交给 ParameterForm::addField 的组合字段。
QWidget *createPortRange(QSpinBox *start, QSpinBox *end, QWidget *parent)
{
    auto *dash = new QLabel(QStringLiteral("–"), parent);
    return ks::ui::ParameterForm::combineFields({start, dash, end}, -1, parent);
}
} // namespace
class NetworkQosPage::Model final : public QAbstractTableModel
{
  public:
    explicit Model(QObject *parent) : QAbstractTableModel(parent)
    {
    }
    std::vector<QosPolicy> values;
    int rowCount(const QModelIndex &p = {}) const override
    {
        return p.isValid() ? 0 : static_cast<int>(values.size());
    }
    int columnCount(const QModelIndex &p = {}) const override
    {
        return p.isValid() ? 0 : 8;
    }
    QVariant headerData(int c, Qt::Orientation o, int role) const override
    {
        if (o != Qt::Horizontal || role != Qt::DisplayRole || c < 0 || c >= 8)
            return {};
        const char *labels[] = {"策略", "应用路径", "上行上限", "DSCP", "802.1 优先级", "状态", "协议", "策略来源"};
        return L(labels[c]);
    }
    QVariant data(const QModelIndex &i, int role = Qt::DisplayRole) const override
    {
        if (!i.isValid() || i.row() < 0 || i.row() >= rowCount())
            return {};
        const auto &p = values[static_cast<std::size_t>(i.row())];
        if (role == Qt::UserRole)
            return QString::fromStdWString(p.policyId);
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole)
            return {};
        switch (i.column())
        {
        case 0:
            return QString::fromStdWString(p.policyId);
        case 1:
            return p.applicationPath.empty() ? L("全部应用") : QString::fromStdWString(p.applicationPath);
        case 2:
            return rate(p);
        case 3:
            return p.dscp < 0 ? QStringLiteral("-") : QString::number(p.dscp);
        case 4:
            return p.priority8021 < 0 ? QStringLiteral("-") : QString::number(p.priority8021);
        case 5:
            return p.enabled ? L("启用") : L("禁用");
        case 6:
            return p.protocol == QosProtocol::Any   ? L("提供者默认协议")
                   : p.protocol == QosProtocol::Tcp ? QStringLiteral("TCP")
                   : p.protocol == QosProtocol::Udp ? QStringLiteral("UDP")
                                                    : QStringLiteral("TCP + UDP");
        case 7:
            return p.managed ? L("KSword 管理") : QString::fromStdWString(p.providerOwner);
        default:
            return {};
        }
    }
    void set(std::vector<QosPolicy> input)
    {
        const QPointer<Model> owner(this);
        beginResetModel();
        if (!owner)
            return;
        values = std::move(input);
        endResetModel();
    }
    void retranslate()
    {
        emit headerDataChanged(Qt::Horizontal, 0, 7);
        if (rowCount())
            emit dataChanged(index(0, 0), index(rowCount() - 1, 7));
    }
};
NetworkQosPage::NetworkQosPage(QWidget *parent) : QWidget(parent)
{
    // 0) 后台控制器与页根：页根四边留白由共享工作区外框拥有。
    m_operation = new ks::ui::AsyncOperation(this);
    auto *root = new QVBoxLayout(this);
    root->setContentsMargins(0, 0, 0, 0);
    ks::ui::StyleWorkspacePage(this, 0);
    ks::ui::StyleWorkspaceContentFrame(this, 6);
    auto *work = new ks::ui::ParameterWorkspace(this, 440);
    m_workspace = work;
    // 宽屏参数分两列（策略对象/限速与标记 + 匹配条件），参数栏占 55%，结果表保留其余宽度。
    work->useWideParameterLayout(55);
    root->addWidget(work);

    // 1) 策略对象：应用范围、应用路径（仅指定映像时显示）与启用开关。
    const QosSection target = createQosSection(new QGroupBox(QStringLiteral("策略对象"), this),
                                               QStringLiteral("选择这条策略作用于哪些程序"));
    m_scope = new QComboBox(target.form);
    // 逐页引导目标：策略应用范围下拉框
    m_scope->setProperty("ks_tour_target", QStringLiteral("ks_network_qos_scope"));
    m_scope->addItems({L("指定应用映像（所有实例）"), L("全部应用")});
    target.form->addField(QStringLiteral("应用范围"), m_scope, QStringLiteral("指定映像时匹配该程序的全部实例"));
    m_path = new QLineEdit(target.form);
    m_browse = new QPushButton(target.form); bind(m_browse, "network.qos.browse_program", "选择程序…");
    m_pathRow = target.form->addField(QStringLiteral("应用路径"),
                                      ks::ui::ParameterForm::combineFields({m_path, m_browse}, 0, target.form),
                                      QStringLiteral("填写 exe 完整路径，或点右侧按钮选择"));
    connect(m_browse, &QPushButton::clicked, this, [this] {
        const QPointer<NetworkQosPage> owner(this);
        const QString path = QFileDialog::getOpenFileName(this, L("选择 QoS 应用程序"), m_path->text(), L("程序文件 (*.exe);;所有文件 (*)"));
        if (owner && !path.isEmpty()) m_path->setText(QDir::toNativeSeparators(path));
    });
    m_enabled = new QCheckBox(target.form);
    m_enabled->setChecked(true);
    bind(m_enabled, "network.qos.enabled", "启用策略");
    target.form->addWideField(m_enabled, QStringLiteral("取消勾选会保存为停用策略，不生效"));
    work->parameters()->addWidget(target.group);

    // 2) 限速与标记：上行带宽上限、DSCP、802.1p 与策略优先顺序（三者为命名取值，仍接受原始数字）。
    const QosSection action = createQosSection(new QGroupBox(QStringLiteral("限速与标记"), this),
                                               QStringLiteral("限制上行带宽，或给流量加优先级标记"));
    m_rate = new ByteRateSpinBox(action.form);
    m_rate->setRange(0, 1000000000);
    m_rate->setDecimals(10);
    m_rate->setSuffix(QStringLiteral(" KiB/s"));
    action.form->addField(QStringLiteral("上行带宽上限"), m_rate, QStringLiteral("填 0 表示不限速，只限制发送方向"));
    m_dscp = new ks::ui::EnumValueCombo(action.form);
    fillDscpOptions(m_dscp);
    // DSCP / 802.1p 不写固定说明：说明行跟随当前选项，悬停提示解释字段本身的用途。
    action.form->addField(QStringLiteral("DSCP 标记"), m_dscp)
        ->setToolTip(QStringLiteral("写入 IP 报头的优先级，路由器据此排队"));
    m_priority = new ks::ui::EnumValueCombo(action.form);
    fillPriority8021Options(m_priority);
    action.form->addField(QStringLiteral("802.1p 优先级"), m_priority)
        ->setToolTip(QStringLiteral("写入 VLAN 标签的优先级，交换机据此排队"));
    m_precedence = new ks::ui::EnumValueCombo(action.form);
    fillPrecedenceOptions(m_precedence);
    action.form->addField(QStringLiteral("策略优先顺序"), m_precedence,
                          QStringLiteral("多条策略匹配同一流量时用于排序"));
    work->parameters()->addWidget(action.group);

    // 3) 匹配条件（折叠）：协议、源/目标地址与端口范围，留空表示不额外限制。
    auto *conditionsGroup = new QGroupBox(this);
    bind(conditionsGroup, "network.qos.conditions", "匹配条件");
    const QosSection conditions = createQosSection(conditionsGroup,
                                                   QStringLiteral("进一步缩小匹配的流量，留空表示不限"));
    m_protocol = new QComboBox(conditions.form);
    m_protocol->addItems(
        {L("提供者默认协议"), QStringLiteral("TCP"), QStringLiteral("UDP"), QStringLiteral("TCP + UDP")});
    conditions.form->addField(QStringLiteral("协议"), m_protocol);
    m_source = new QLineEdit(conditions.form);
    conditions.form->addField(QStringLiteral("源地址"), m_source, QStringLiteral("IP 或 CIDR，例如 10.0.0.0/8"));
    m_destination = new QLineEdit(conditions.form);
    conditions.form->addField(QStringLiteral("目标地址"), m_destination, QStringLiteral("IP 或 CIDR，留空表示不限"));
    // port：创建一个 0~65535 的端口输入，0 显示为“不限”。
    const auto port = [&]() {
        auto *p = new QSpinBox(conditions.form);
        p->setRange(0, 65535);
        p->setSpecialValueText(L("不限"));
        return p;
    };
    m_sourceStart = port();
    m_sourceEnd = port();
    m_destStart = port();
    m_destEnd = port();
    conditions.form->addField(QStringLiteral("源端口"),
                              createPortRange(m_sourceStart, m_sourceEnd, conditions.form),
                              QStringLiteral("起止都为 0 表示不限端口"));
    conditions.form->addField(QStringLiteral("目标端口"),
                              createPortRange(m_destStart, m_destEnd, conditions.form),
                              QStringLiteral("起止都为 0 表示不限端口"));
    QWidget *conditionsFold = ks::ui::FoldParameterSection(conditions.group);
    work->parameters()->addWidget(conditionsFold);

    // 4) 页面级说明与当前草稿身份：放在分区之后，宽屏时位于两列下方。
    auto *note = new QLabel(this);
    bind(note, "network.qos.note",
         "Windows QoS 按应用映像匹配所有实例，带宽整形作用于上行。空 IP 和端口表示不额外限制；DSCP "
         "与优先级是标记，不是实测网速。系统或组策略来源在此只读。");
    note->setWordWrap(true);
    ks::ui::StyleParameterSecondaryText(note);
    work->parameters()->addWidget(note);
    m_identity = new QLabel(this);
    m_identity->setWordWrap(true);
    m_identity->setTextFormat(Qt::PlainText);
    work->parameters()->addWidget(m_identity);
    work->parameters()->addStretch();
    ks::ui::ArrangeParameterColumns(work->parameters(), {target.group, action.group}, {conditionsFold}, 300);
    m_save = new QPushButton(this);
    // 逐页引导目标：保存策略按钮
    m_save->setProperty("ks_tour_target", QStringLiteral("ks_network_qos_save"));
    bind(m_save, "network.qos.save", "保存策略");
    ks::ui::ApplyFlatButtonTheme(m_save, ks::ui::FlatButtonTone::Accent);
    auto *fresh = new QPushButton(this);
    m_new = fresh;
    bind(fresh, "network.qos.new", "新建");
    work->actions()->addWidget(m_save);
    work->actions()->addWidget(fresh);
    ks::ui::NormalizeToolbarRow(work->actions());
    auto *tools = new ks::ui::FlowLayout(nullptr, 0, 8, 6);
    m_refresh = new QPushButton(this);
    m_remove = new QPushButton(this);
    m_toggle = new QPushButton(this);
    m_edit = new QPushButton(this); bind(m_edit, "network.qos.load_selected", "载入所选策略");
    m_edit->setToolTip(L("将所选策略载入编辑区并替换当前草稿；载入不会应用策略。"));
    fresh->setToolTip(L("清空编辑区并新建草稿；保存后才会应用。"));
    bind(m_refresh, "network.qos.refresh", "刷新策略");
    bind(m_remove, "network.qos.remove", "删除所选");
    bind(m_toggle, "network.qos.toggle", "启用 / 禁用");
    auto *area = new QPushButton(this);
    bind(area, "network.qos.area", "矩形面积视图");
    auto *exportButton = new QPushButton(this);
    bind(exportButton, "network.qos.export", "导出策略");
    auto *importButton = new QPushButton(this);
    bind(importButton, "network.qos.import", "导入为草稿");
    for (auto *b : {m_refresh, m_edit, m_toggle, m_remove, area, exportButton, importButton})
    {
        tools->addWidget(b);
        ks::ui::NormalizeToolbarControl(b);
    }
    work->results()->addLayout(tools);
    // 读取/应用策略要启动 PowerShell 查询，耗时数秒：工具行下方显示忙碌进度行，操作结束即隐藏。
    m_progress = new ks::ui::InlineProgressStrip(this);
    work->results()->addWidget(m_progress);
    m_table = new QTableView(this);
    // 逐页引导目标：现有策略列表
    m_table->setProperty("ks_tour_target", QStringLiteral("ks_network_qos_table"));
    m_model = new Model(m_table);
    m_table->setModel(m_model);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::SingleSelection);
    m_table->horizontalHeader()->setStretchLastSection(true);
    ks::ui::ApplyTablePresentation(m_table);
    ks::ui::ResultTableCapabilities capabilities;
    capabilities.headerClickSorting = false;
    capabilities.actionBar = ks::ui::TableActionBarMode::Compact;
    QList<ks::ui::ResultTableColumn> columns;
    for (int c = 0; c < 8; ++c)
        columns.append({c, QString::number(c)});
    ks::ui::ResultTableHost::ensure(m_table)->bindModel(m_model, columns, capabilities);
    work->results()->addWidget(m_table, 1);
    m_status = new QLabel(this);
    m_status->setWordWrap(true);
    m_status->setTextFormat(Qt::PlainText);
    work->results()->addWidget(m_status);
    // 首次读取完成前结果区显示空态说明，读取结束（成功或失败）后显示策略表与状态。
    work->setResultsPlaceholder(QStringLiteral("正在读取 QoS 策略…"));
    work->finish();
    connect(m_refresh, &QPushButton::clicked, this, [this] { refresh(); });
    connect(m_save, &QPushButton::clicked, this, [this] { save(); });
    connect(fresh, &QPushButton::clicked, this, [this] { reset(); });
    connect(m_remove, &QPushButton::clicked, this, [this] { remove(); });
    connect(m_toggle, &QPushButton::clicked, this, [this] { toggle(); });
    connect(exportButton, &QPushButton::clicked, this, [this] { exportPolicies(); });
    connect(importButton, &QPushButton::clicked, this, [this] {
        if (!m_operation->isBusy())
            importPolicy();
    });
    connect(m_table->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this] { selected(); });
    connect(m_edit, &QPushButton::clicked, this, [this] { if (const auto* policy = selectedPolicy()) setForm(*policy); });
    connect(m_scope, &QComboBox::currentIndexChanged, this, [this] { updateButtons(); });
    connect(area, &QPushButton::clicked, this, [this] {
        if (!m_area)
        {
            m_area = new ks::ui::MetricAreaWindow(this);
            m_area->appearanceChanged = [this] { refreshArea(); };
        }
        refreshArea();
        m_area->show();
        m_area->raise();
    });
    // 状态回调：刷新按钮；操作结束（成功、失败、取消或延期提交完成）时收起进度行并显示结果区。
    m_operation->setStateChangedCallback([this] {
        updateButtons();
        if (!m_operation->isBusy())
        {
            m_progress->finish();
            m_workspace->setResultsReady(true);
        }
    });
    reset();
    refresh();
}
NetworkQosPage::~NetworkQosPage()
{
    m_operation->close();
}
void NetworkQosPage::updateButtons()
{
    const bool idle = !m_operation->isBusy();
    m_save->setEnabled(idle && m_managed);
    const auto* selected = selectedPolicy();
    m_edit->setEnabled(idle && selected);
    m_remove->setEnabled(idle && selected && selected->managed);
    m_toggle->setEnabled(m_remove->isEnabled());
    m_refresh->setEnabled(idle);
    m_new->setEnabled(idle);
    m_table->setEnabled(idle);
    for (auto *w :
         std::initializer_list<QWidget *>{m_scope, m_protocol, m_source, m_destination, m_rate, m_dscp, m_priority,
                                          m_precedence, m_sourceStart, m_sourceEnd, m_destStart, m_destEnd, m_enabled})
        w->setEnabled(idle && m_managed);
    // 应用路径只对“指定应用映像”范围生效：其它范围直接隐藏整行（保存时 form() 也会清空路径）。
    if (m_pathRow != nullptr)
        m_pathRow->setVisible(m_scope->currentIndex() == 0);
    m_path->setEnabled(idle && m_managed);
    m_browse->setEnabled(m_path->isEnabled());
}
void NetworkQosPage::reset()
{
    {
        const QSignalBlocker selection(m_table->selectionModel());
        m_table->clearSelection();
        m_table->setCurrentIndex({});
    }
    m_editingId.clear();
    m_managed = true;
    m_path->clear();
    m_scope->setCurrentIndex(0);
    m_rate->setMaximum(1000000000.0);
    m_rate->setValue(0);
    m_originalRateBytes = 0;
    m_originalRateDisplay = 0;
    m_dscp->setValue(-1);
    m_priority->setValue(-1);
    m_precedence->setValue(127);
    m_source->clear();
    m_destination->clear();
    for (auto *p : {m_sourceStart, m_sourceEnd, m_destStart, m_destEnd})
        p->setValue(0);
    m_protocol->setCurrentIndex(0);
    m_enabled->setChecked(true);
    m_identity->setText(L("新建 QoS 策略草稿；保存后才会应用。"));
    // 记录新建草稿的快照：之后的修改才算“未保存”。
    m_draftBaseline = form();
    updateButtons();
}
QosPolicy NetworkQosPage::form() const
{
    QosPolicy p;
    p.policyId = m_editingId.toStdWString();
    p.scope = m_scope->currentIndex() == 0 ? PolicyScope::ApplicationImage : PolicyScope::AllApplications;
    p.applicationPath = m_path->text().trimmed().toStdWString();
    if (p.scope == PolicyScope::AllApplications)
        p.applicationPath.clear();
    p.outboundBytesPerSecond = m_rate->value() == m_originalRateDisplay
                                   ? m_originalRateBytes
                                   : static_cast<std::uint64_t>(std::llround(m_rate->value() * 1024.0));
    // 三个命名取值的范围由下拉限定（DSCP -1~63、802.1p -1~7、顺序 0~255），save() 已先确认合法。
    p.dscp = static_cast<int>(m_dscp->value());
    p.priority8021 = static_cast<int>(m_priority->value());
    p.precedence = static_cast<std::uint32_t>(m_precedence->value());
    p.protocol = static_cast<QosProtocol>(m_protocol->currentIndex());
    p.sourcePrefix = m_source->text().trimmed().toStdWString();
    p.destinationPrefix = m_destination->text().trimmed().toStdWString();
    p.sourcePortStart = static_cast<std::uint16_t>(m_sourceStart->value());
    p.sourcePortEnd = static_cast<std::uint16_t>(m_sourceEnd->value());
    p.destinationPortStart = static_cast<std::uint16_t>(m_destStart->value());
    p.destinationPortEnd = static_cast<std::uint16_t>(m_destEnd->value());
    p.enabled = m_enabled->isChecked();
    return p;
}
void NetworkQosPage::selected()
{
    // Selection targets row actions. Loading an editable draft is explicit.
    updateButtons();
}
const QosPolicy* NetworkQosPage::selectedPolicy() const
{
    const auto selection = m_table->selectionModel()->selectedRows(0);
    if (selection.size() != 1) return nullptr;
    const auto identity = selection.first().data(Qt::UserRole).toString();
    const auto found = std::find_if(m_policies.cbegin(), m_policies.cend(), [&](const auto &policy) {
        return QString::fromStdWString(policy.policyId) == identity;
    });
    return !identity.isEmpty() && found != m_policies.cend() ? &*found : nullptr;
}
void NetworkQosPage::setForm(const QosPolicy &p)
{
    if (p.policyId.empty())
    {
        const QSignalBlocker selection(m_table->selectionModel());
        m_table->clearSelection();
        m_table->setCurrentIndex({});
    }
    m_editingId = QString::fromStdWString(p.policyId);
    m_managed = p.managed;
    m_scope->setCurrentIndex(p.applicationPath.empty() ? 1 : 0);
    m_path->setText(QString::fromStdWString(p.applicationPath));
    m_rate->setMaximum((std::max)(1000000000.0, static_cast<double>(p.outboundBytesPerSecond) / 1024.0));
    m_rate->setValue(static_cast<double>(p.outboundBytesPerSecond) / 1024.0);
    m_originalRateBytes = p.outboundBytesPerSecond;
    m_originalRateDisplay = m_rate->value();
    m_dscp->setValue(p.dscp);
    m_priority->setValue(p.priority8021);
    m_precedence->setValue(static_cast<int>(p.precedence));
    m_protocol->setCurrentIndex(static_cast<int>(p.protocol));
    m_source->setText(QString::fromStdWString(p.sourcePrefix));
    m_destination->setText(QString::fromStdWString(p.destinationPrefix));
    m_sourceStart->setValue(p.sourcePortStart);
    m_sourceEnd->setValue(p.sourcePortEnd);
    m_destStart->setValue(p.destinationPortStart);
    m_destEnd->setValue(p.destinationPortEnd);
    m_enabled->setChecked(p.enabled);
    m_identity->setText(m_managed ? L("编辑策略草稿：%1；保存后才会应用。").arg(m_editingId)
                                : L("系统 / 提供者策略（只读）") + QStringLiteral("\n") + m_editingId);
    // 记录载入后的快照：之后的修改才算“未保存”。
    m_draftBaseline = form();
    updateButtons();
}
void NetworkQosPage::importPolicy()
{
    const QPointer<NetworkQosPage> owner(this);
    const QString path =
        QFileDialog::getOpenFileName(this, L("导入 QoS 草稿"), QString(), QStringLiteral("JSON (*.json)"));
    if (!owner || path.isEmpty())
        return;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly) || file.size() > 2 * 1024 * 1024)
    {
        m_status->setText(L("无法读取策略文件，或文件超过 2 MiB。"));
        return;
    }
    QJsonParseError parse{};
    const auto document = QJsonDocument::fromJson(file.readAll(), &parse);
    const auto object = document.object();
    const auto policies = object.value(QStringLiteral("policies")).toArray();
    if (parse.error != QJsonParseError::NoError ||
        object.value(QStringLiteral("schema")).toString() != QStringLiteral("ksword-qos-policies") ||
        policies.isEmpty() || policies.size() > 1000)
    {
        m_status->setText(L("QoS 策略文件格式无效。"));
        return;
    }
    QStringList labels;
    for (qsizetype i = 0; i < policies.size(); ++i)
        labels.append(QString::number(i + 1) + QStringLiteral(" · ") +
                      policies[i].toObject().value(QStringLiteral("application")).toString());
    bool ok = false;
    const auto selected = QInputDialog::getItem(this, L("选择要导入的策略"), L("策略："), labels, 0, false, &ok);
    if (!owner || !ok || labels.indexOf(selected) < 0)
        return;
    const auto row = policies[labels.indexOf(selected)].toObject();
    QosPolicy p;
    if (!parseQosDraft(row, p))
    {
        m_status->setText(L("QoS 策略文件格式无效。"));
        return;
    }
    setForm(p);
    m_identity->setText(L("已导入草稿；点击“保存策略”后才会应用。"));
    m_status->setText(L("草稿已载入，尚未应用。"));
}
void NetworkQosPage::refresh()
{
    if (m_operation->isBusy())
        return;
    m_status->setText(L("正在读取 QoS 策略…"));
    const auto* selection = selectedPolicy();
    const QString selectedId = selection ? QString::fromStdWString(selection->policyId) : QString();
    // 进度行：读取是一次外部查询，没有可报告的总量，显示忙碌滑块与用时；结束由状态回调收起。
    // 查询不支持中途停止，因此不提供取消按钮。
    m_progress->start(QStringLiteral("正在读取 QoS 策略…"));
    const std::uint64_t accepted = m_operation->submit<int, QosPolicyList>(
        0, [](int, const ks::ui::AsyncOperationToken &) { return ListQosPolicies(); },
        [this, selectedId](const QosPolicyList &r, std::uint64_t generation) {
            if (!r.success)
            {
                m_status->setText(policyMessage(r.diagnostic));
                return true;
            }
            const auto snapshot = std::make_shared<const QosPolicyList>(r);
            const auto submission = ks::ui::ResultTableHost::submitGroup(
                this, QStringLiteral("network-qos"), {ks::ui::ResultTableHost::ensure(m_table)},
                [this, snapshot, generation, selectedId] {
                    if (!m_operation->isCurrent(generation))
                        return;
                    publishPolicies(snapshot->entries, selectedId);
                    m_status->setText(L("QoS 策略：%1 项").arg(m_policies.size()));
                    m_operation->completeDeferred(generation);
                });
            return submission != ks::ui::UiCommitSubmission::Deferred;
        },
        [this](std::exception_ptr) { m_status->setText(L("QoS 策略读取失败")); });
    // 控制器已关闭时不会接受请求，也就不会再有状态回调，进度行在此直接收起。
    if (accepted == 0)
        m_progress->finish();
}
void NetworkQosPage::mutate(std::function<NetworkPolicyResult()> operation, bool updateEditor)
{
    if (m_operation->isBusy())
        return;
    m_status->setText(L("正在应用 QoS 策略…"));
    struct Result
    {
        NetworkPolicyResult action;
        QosPolicyList list;
    };
    // 进度行：应用后紧接着重新读取列表，两步都在一次事务里完成，显示忙碌滑块与用时。
    // 已接受的写入事务不可取消，因此不提供取消按钮。
    m_progress->start(QStringLiteral("正在应用 QoS 策略…"));
    // draftGeneration：提交时编辑区的代次；保存期间编辑区被“为此程序限速”换成新草稿后，
    // 回写不再改动编辑区，避免新草稿被旧策略覆盖或误认成旧策略的编辑。
    const std::uint64_t draftGeneration = m_draftGeneration;
    const std::uint64_t accepted = m_operation->submitTransaction<int, Result>(
        0,
        [operation = std::move(operation)](int) {
            Result r;
            r.action = operation();
            if (r.action.success)
                r.list = ListQosPolicies();
            return r;
        },
        [this, updateEditor, draftGeneration](const Result &r, std::uint64_t generation) {
            if (updateEditor && m_draftGeneration == draftGeneration && r.action.success && !r.action.policyId.empty()) {
                m_editingId = QString::fromStdWString(r.action.policyId);
                m_identity->setText(m_editingId);
            }
            m_status->setText(policyMessage(r.action.diagnostic));
            if (r.action.success)
            {
                if (r.list.success)
                {
                    const auto snapshot = std::make_shared<const Result>(r);
                    const auto submission = ks::ui::ResultTableHost::submitGroup(
                        this, QStringLiteral("network-qos"), {ks::ui::ResultTableHost::ensure(m_table)},
                        [this, snapshot, generation, updateEditor, draftGeneration] {
                            if (!m_operation->isCurrent(generation))
                                return;
                            publishPolicies(snapshot->list.entries, QString::fromStdWString(snapshot->action.policyId));
                            if (updateEditor && m_draftGeneration == draftGeneration) {
                                const auto found = std::find_if(m_policies.cbegin(), m_policies.cend(), [&](const auto& policy) { return policy.policyId == snapshot->action.policyId; });
                                if (found != m_policies.cend()) setForm(*found);
                            }
                            m_operation->completeDeferred(generation);
                        });
                    return submission != ks::ui::UiCommitSubmission::Deferred;
                }
                else
                {
                    if (updateEditor && m_draftGeneration == draftGeneration && !r.action.policyId.empty())
                    {
                        m_editingId = QString::fromStdWString(r.action.policyId);
                        // 已保存成功：编辑区内容就是刚写入的策略，作为新快照，不再算“未保存”。
                        m_draftBaseline = form();
                    }
                    m_status->setText(L("操作已执行，但策略列表刷新失败：%1")
                                          .arg(ks::i18n::LanguageManager::instance().displayText(
                                              QString::fromStdWString(r.list.diagnostic))));
                }
            }
            return true;
        },
        [this](std::exception_ptr) { m_status->setText(L("QoS 操作失败")); });
    // 忙碌或已关闭时事务返回 0，不会有状态回调，进度行在此直接收起。
    if (accepted == 0)
        m_progress->finish();
}
void NetworkQosPage::publishPolicies(std::vector<QosPolicy> policies, const QString &selectedId)
{
    const QString identity = selectedId;
    const QPointer<NetworkQosPage> owner(this);
    {
        const QPointer<QItemSelectionModel> selectionModel(m_table->selectionModel());
        QSignalBlocker selection(selectionModel);
        m_policies = std::move(policies);
        m_model->set(m_policies);
        if (!selectionModel)
            selection.dismiss();
        if (!owner)
            return;
    }
    if (!owner)
        return;
    if (!identity.isEmpty())
    {
        const auto found = std::find_if(m_policies.cbegin(), m_policies.cend(), [&](const auto &policy) {
            return QString::fromStdWString(policy.policyId) == identity;
        });
        if (found != m_policies.cend())
        {
            const int row = static_cast<int>(found - m_policies.cbegin());
            {
                const QPointer<QItemSelectionModel> selectionModel(m_table->selectionModel());
                QSignalBlocker selection(selectionModel);
                m_table->selectRow(row);
                if (!selectionModel)
                    selection.dismiss();
                if (!owner)
                    return;
            }
        }
    }
    if (owner)
    {
        if (m_managed && !m_editingId.isEmpty() && std::none_of(m_policies.cbegin(), m_policies.cend(),
                [this](const auto& policy) { return QString::fromStdWString(policy.policyId) == m_editingId; })) {
            m_editingId.clear();
            m_identity->setText(L("原策略已不在列表；编辑内容保留为新建草稿，保存后创建新策略。"));
        }
        updateButtons();
        if (owner)
            refreshArea();
    }
}
void NetworkQosPage::save()
{
    if (!m_managed)
        return;
    // 命名取值字段可以手动输入数字；任一不合法时不保存（字段下方已显示具体原因），避免把非法输入当成 0 提交。
    if (!m_dscp->isValid() || !m_priority->isValid() || !m_precedence->isValid())
    {
        m_status->setText(L("参数有误，请按字段下方的提示修正。"));
        return;
    }
    const auto p = form();
    mutate([p] { return SaveQosPolicy(p); }, true);
}
void NetworkQosPage::remove()
{
    const auto* selected = selectedPolicy();
    if (!selected || !selected->managed) return;
    const auto id = selected->policyId;
    // 删除后带宽上限/DSCP 标记立即失效且无法撤销，执行前确认。
    const QString policyName = QString::fromStdWString(id);
    const QString applicationText = selected->applicationPath.empty()
        ? L("未指定程序")
        : QDir::toNativeSeparators(QString::fromStdWString(selected->applicationPath));
    if (!ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("network-qos-policy-delete"),
            L("删除 QoS 策略"),
            L("策略：%1\n程序：%2").arg(policyName, applicationText),
            L("删除后，这条策略的带宽上限和优先级标记会立即失效，操作无法撤销；需要时只能重新创建。")))
    {
        return;
    }
    mutate([id] { return RemoveQosPolicy(id); });
}
void NetworkQosPage::toggle()
{
    const auto* selected = selectedPolicy();
    if (!selected || !selected->managed) return;
    mutate([id = selected->policyId, enabled = selected->enabled] { return SetQosPolicyEnabled(id, !enabled); });
}
void NetworkQosPage::refreshArea()
{
    if (!m_area)
        return;
    std::vector<ks::ui::MetricAreaNode> nodes;
    for (const auto &p : m_policies)
    {
        ks::ui::MetricAreaNode n;
        n.key = QString::fromStdWString(p.policyId);
        n.name = p.applicationPath.empty() ? L("全部应用") : QString::fromStdWString(p.applicationPath);
        n.known = p.enabled && p.outboundBytesPerSecond > 0;
        n.weight = static_cast<double>(p.outboundBytesPerSecond);
        n.value = p.enabled ? rate(p) : L("禁用");
        n.tooltip = n.key + QStringLiteral("\n") + n.name + QStringLiteral("\n") + n.value;
        nodes.push_back(std::move(n));
    }
    m_area->setSubject(L("全部策略"), L("应用 / 策略"), QString(),
                       L("面积比较已启用策略的上行配置上限，不代表实际吞吐；多个策略的匹配范围可能重叠。"));
    m_area->setPresentation(L("QoS 配置上限"), L("无带宽上限或已禁用的策略不参与面积比较。"), std::move(nodes));
}
void NetworkQosPage::exportPolicies()
{
    if (m_operation->isBusy())
        return;
    const QPointer<NetworkQosPage> owner(this);
    const auto snapshot = m_policies;
    const QString path =
        QFileDialog::getSaveFileName(this, L("导出 QoS 策略"), QString(), QStringLiteral("JSON (*.json)"));
    if (!owner || path.isEmpty())
        return;
    struct Request
    {
        QString path;
        std::vector<QosPolicy> policies;
    };
    struct Result
    {
        bool success = false;
        QString message;
    };
    m_operation->submitTransaction<Request, Result>(
        {path, snapshot},
        [](const Request &request) {
            QJsonArray rows;
            for (const auto &p : request.policies)
                rows.append(
                    QJsonObject{{QStringLiteral("id"), QString::fromStdWString(p.policyId)},
                                {QStringLiteral("application"), QString::fromStdWString(p.applicationPath)},
                                {QStringLiteral("outboundBytesPerSecond"), QString::number(p.outboundBytesPerSecond)},
                                {QStringLiteral("dscp"), p.dscp},
                                {QStringLiteral("priority8021"), p.priority8021},
                                {QStringLiteral("enabled"), p.enabled},
                                {QStringLiteral("managed"), p.managed},
                                {QStringLiteral("sourcePrefix"), QString::fromStdWString(p.sourcePrefix)},
                                {QStringLiteral("destinationPrefix"), QString::fromStdWString(p.destinationPrefix)},
                                {QStringLiteral("sourcePortStart"), p.sourcePortStart},
                                {QStringLiteral("sourcePortEnd"), p.sourcePortEnd},
                                {QStringLiteral("destinationPortStart"), p.destinationPortStart},
                                {QStringLiteral("destinationPortEnd"), p.destinationPortEnd},
                                {QStringLiteral("protocol"), static_cast<int>(p.protocol)},
                                {QStringLiteral("precedence"), static_cast<int>(p.precedence)}});
            QSaveFile file(request.path);
            const auto bytes =
                QJsonDocument(QJsonObject{{QStringLiteral("schema"), QStringLiteral("ksword-qos-policies")},
                                          {QStringLiteral("policies"), rows}})
                    .toJson();
            if (!file.open(QIODevice::WriteOnly) || file.write(bytes) != bytes.size() || !file.commit())
                return Result{false, file.errorString()};
            return Result{true, QStringLiteral("策略已导出")};
        },
        [this](const Result &result, std::uint64_t) {
            m_status->setText(ks::i18n::LanguageManager::instance().displayText(result.message));
            return true;
        },
        [this](std::exception_ptr) { m_status->setText(L("QoS 操作失败")); });
}
void NetworkQosPage::changeEvent(QEvent *e)
{
    QWidget::changeEvent(e);
    if (e->type() == QEvent::LanguageChange && m_model)
    {
        m_model->retranslate();
        m_scope->setItemText(0, L("指定应用映像（所有实例）"));
        m_scope->setItemText(1, L("全部应用"));
        m_protocol->setItemText(0, L("提供者默认协议"));
        // DSCP / 802.1p / 策略优先顺序的选项文字由命名取值下拉在语言切换时自行重绘。
        for (auto *p : {m_sourceStart, m_sourceEnd, m_destStart, m_destEnd})
            p->setSpecialValueText(L("不限"));
        refreshArea();
    }
}
