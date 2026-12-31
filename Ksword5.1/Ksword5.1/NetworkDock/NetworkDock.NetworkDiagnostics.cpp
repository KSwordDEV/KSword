#include "NetworkDock.NavigationData.h"
#include "NetworkDock.InternalCommon.h"
#include "NetworkArpEntryDialog.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ParameterForm.h"
#include "../UI/SecondaryPageLayout.h"
#include "../Framework/PrivilegeElevationPrompt.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../UI/VisibleTableWidget.h"
#include "../theme.h"
#include "../Internationalization/LanguageManager.h"

#include "../UI/CodeEditorWidget.h"
#include <QDir>
#include "../UI/AsyncOperation.h"
#include "../UI/AsyncUiDispatcher.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/InlineProgressStripHost.h"
#include "../UI/InlineProgressRun.h"

using namespace network_dock_detail;

namespace
{
    constexpr quint32 kInfiniteRouteLifetime = std::numeric_limits<quint32>::max();

    // kRouteProgressKey / kArpProgressKey / kDnsProgressKey：路由、ARP、DNS 页进度行的登记名。
    const QString kRouteProgressKey = QStringLiteral("network_route_progress");
    const QString kArpProgressKey = QStringLiteral("network_arp_progress");
    const QString kDnsProgressKey = QStringLiteral("network_dns_progress");
    // kRouteReadOwner / kRouteWriteOwner / kArpReadOwner / kDnsReadOwner：进度行轮次的所有者标签，
    // 读取与写入共用同一条进度行时，各自只结束自己那一轮。
    const QString kRouteReadOwner = QStringLiteral("route_read");
    const QString kRouteWriteOwner = QStringLiteral("route_write");
    const QString kArpReadOwner = QStringLiteral("arp_read");
    const QString kDnsReadOwner = QStringLiteral("dns_read");

    // beginPageProgress 作用：在页面登记的进度行上开始一轮显示（总量未知，忙碌滑块）。
    // 调用方式：提交后台读取或写入前调用；页面未创建进度行时直接返回。
    // 传入：page 为页面根控件；key 为登记名；owner 为本轮所有者标签；stageText 为中文阶段源文。
    void beginPageProgress(const QWidget* page, const QString& key, const QString& owner, const QString& stageText)
    {
        ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(page, key);
        if (strip != nullptr)
        {
            (void)ks::ui::BeginInlineProgressRun(strip, owner, stageText, 0);
        }
    }

    // finishPageProgress 作用：当前轮次属于 owner 时结束页面进度行；其它操作正在显示时不受影响。
    // 调用方式：结果应用、失败、取消或控制器空闲时调用；可以重复调用。
    // 传入：page 为页面根控件；key 为登记名；owner 为要结束的所有者标签。
    void finishPageProgress(const QWidget* page, const QString& key, const QString& owner)
    {
        ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(page, key);
        if (strip != nullptr)
        {
            (void)ks::ui::FinishInlineProgressOwner(strip, owner);
        }
    }

    QString routeAddressText(const SOCKADDR_INET& address)
    {
        wchar_t textBuffer[INET6_ADDRSTRLEN]{};
        if (address.si_family == AF_INET &&
            InetNtopW(AF_INET, &address.Ipv4.sin_addr, textBuffer, ARRAYSIZE(textBuffer)) != nullptr)
        {
            return QString::fromWCharArray(textBuffer);
        }
        if (address.si_family == AF_INET6 &&
            InetNtopW(AF_INET6, &address.Ipv6.sin6_addr, textBuffer, ARRAYSIZE(textBuffer)) != nullptr)
        {
            return QString::fromWCharArray(textBuffer);
        }
        return QString();
    }

    bool routeAddressFromText(const int addressFamily, const QString& text, SOCKADDR_INET* addressOut)
    {
        if (addressOut == nullptr || (addressFamily != AF_INET && addressFamily != AF_INET6))
        {
            return false;
        }
        *addressOut = SOCKADDR_INET{};
        addressOut->si_family = static_cast<ADDRESS_FAMILY>(addressFamily);
        const QString normalizedText = text.trimmed();
        if (normalizedText.isEmpty())
        {
            return true;
        }
        const std::wstring wideText = normalizedText.toStdWString();
        if (addressFamily == AF_INET)
        {
            return InetPtonW(AF_INET, wideText.c_str(), &addressOut->Ipv4.sin_addr) == 1;
        }
        return InetPtonW(AF_INET6, wideText.c_str(), &addressOut->Ipv6.sin6_addr) == 1;
    }

    QString routeInterfaceName(const quint32 interfaceIndex)
    {
        MIB_IF_ROW2 interfaceRow{};
        interfaceRow.InterfaceIndex = interfaceIndex;
        if (GetIfEntry2(&interfaceRow) == NO_ERROR)
        {
            const QString alias = QString::fromWCharArray(interfaceRow.Alias).trimmed();
            if (!alias.isEmpty())
            {
                return alias;
            }
            const QString description = QString::fromWCharArray(interfaceRow.Description).trimmed();
            if (!description.isEmpty())
            {
                return description;
            }
        }
        return QStringLiteral("ifIndex %1").arg(interfaceIndex);
    }

    QString routeProtocolText(const quint32 protocol)
    {
        switch (protocol)
        {
        case MIB_IPPROTO_LOCAL: return QStringLiteral("本地");
        case MIB_IPPROTO_NETMGMT: return QStringLiteral("手动");
        case MIB_IPPROTO_NT_STATIC: return QStringLiteral("NT 静态");
        case MIB_IPPROTO_NT_AUTOSTATIC: return QStringLiteral("NT 自动静态");
        default: return QStringLiteral("协议 %1").arg(protocol);
        }
    }

    QString routeOriginText(const quint32 origin)
    {
        switch (static_cast<NL_ROUTE_ORIGIN>(origin))
        {
        case NlroManual: return QStringLiteral("手动");
        case NlroWellKnown: return QStringLiteral("系统");
        case NlroDHCP: return QStringLiteral("DHCP");
        case NlroRouterAdvertisement: return QStringLiteral("路由通告");
        case Nlro6to4: return QStringLiteral("6to4");
        default: return QStringLiteral("来源 %1").arg(origin);
        }
    }

    QString routeLifetimeText(const quint32 lifetime)
    {
        return lifetime == kInfiniteRouteLifetime ? QStringLiteral("无限") : QString::number(lifetime);
    }

    bool parseRouteLifetime(const QString& text, quint32* lifetimeOut)
    {
        if (lifetimeOut == nullptr)
        {
            return false;
        }
        const QString normalizedText = text.trimmed();
        if (normalizedText.compare(QStringLiteral("infinite"), Qt::CaseInsensitive) == 0 ||
            normalizedText == QStringLiteral("无限"))
        {
            *lifetimeOut = kInfiniteRouteLifetime;
            return true;
        }
        bool parseOk = false;
        const quint32 lifetime = normalizedText.toUInt(&parseOk, 10);
        if (!parseOk)
        {
            return false;
        }
        *lifetimeOut = lifetime;
        return true;
    }

    bool routeRecordToNativeRow(
        const NetworkDock::RouteRecord& record,
        MIB_IPFORWARD_ROW2* rowOut,
        QString* errorTextOut)
    {
        if (rowOut == nullptr || (record.addressFamily != AF_INET && record.addressFamily != AF_INET6) ||
            record.interfaceIndex == 0U || record.prefixLength < 0 ||
            record.prefixLength > (record.addressFamily == AF_INET ? 32 : 128))
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("地址族、前缀长度或接口索引无效。");
            }
            return false;
        }

        if (record.destinationAddress.trimmed().isEmpty())
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("目的网络或下一跳地址格式不正确。");
            }
            return false;
        }

        SOCKADDR_INET destination{};
        SOCKADDR_INET nextHop{};
        if (!routeAddressFromText(record.addressFamily, record.destinationAddress, &destination) ||
            !routeAddressFromText(record.addressFamily, record.nextHopAddress, &nextHop))
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("目的网络或下一跳地址格式不正确。");
            }
            return false;
        }

        InitializeIpForwardEntry(rowOut);
        rowOut->InterfaceIndex = record.interfaceIndex;
        const DWORD luidStatus = ConvertInterfaceIndexToLuid(record.interfaceIndex, &rowOut->InterfaceLuid);
        if (luidStatus != NO_ERROR)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("接口索引 %1 无法转换为 LUID，错误码=%2。")
                    .arg(record.interfaceIndex).arg(luidStatus);
            }
            return false;
        }
        rowOut->DestinationPrefix.Prefix = destination;
        rowOut->DestinationPrefix.PrefixLength = static_cast<UINT8>(record.prefixLength);
        rowOut->NextHop = nextHop;
        rowOut->SitePrefixLength = record.sitePrefixLength;
        rowOut->Metric = record.metric;
        rowOut->Protocol = static_cast<NL_ROUTE_PROTOCOL>(record.protocol == 0U ? MIB_IPPROTO_NETMGMT : record.protocol);
        rowOut->Origin = static_cast<NL_ROUTE_ORIGIN>(record.origin == 0U ? NlroManual : record.origin);
        rowOut->Publish = record.publish;
        rowOut->Immortal = record.immortal;
        rowOut->ValidLifetime = record.validLifetime;
        rowOut->PreferredLifetime = record.preferredLifetime;
        return true;
    }

    NetworkDock::RouteRecord routeRecordFromNativeRow(const MIB_IPFORWARD_ROW2& row)
    {
        NetworkDock::RouteRecord record;
        record.addressFamily = row.DestinationPrefix.Prefix.si_family;
        record.destinationAddress = routeAddressText(row.DestinationPrefix.Prefix);
        record.prefixLength = row.DestinationPrefix.PrefixLength;
        record.nextHopAddress = routeAddressText(row.NextHop);
        record.interfaceIndex = row.InterfaceIndex;
        record.interfaceName = routeInterfaceName(row.InterfaceIndex);
        record.metric = row.Metric;
        record.protocol = static_cast<quint32>(row.Protocol);
        record.origin = static_cast<quint32>(row.Origin);
        record.publish = row.Publish != FALSE;
        record.immortal = row.Immortal != FALSE;
        record.age = row.Age;
        record.validLifetime = row.ValidLifetime;
        record.preferredLifetime = row.PreferredLifetime;
        record.sitePrefixLength = row.SitePrefixLength;
        return record;
    }

    bool sameRouteIdentity(const NetworkDock::RouteRecord& left, const NetworkDock::RouteRecord& right)
    {
        return left.addressFamily == right.addressFamily &&
            left.destinationAddress.compare(right.destinationAddress, Qt::CaseInsensitive) == 0 &&
            left.prefixLength == right.prefixLength &&
            left.nextHopAddress.compare(right.nextHopAddress, Qt::CaseInsensitive) == 0 &&
            left.interfaceIndex == right.interfaceIndex;
    }

    bool isHighRiskRoute(const NetworkDock::RouteRecord& record)
    {
        return record.prefixLength == 0 ||
            record.origin != static_cast<quint32>(NlroManual) ||
            record.protocol == static_cast<quint32>(MIB_IPPROTO_LOCAL);
    }

    QString routeSummaryText(const NetworkDock::RouteRecord& record)
    {
        return QStringLiteral("%1/%2\n下一跳：%3\n接口：%4 (%5)\nMetric：%6\n协议：%7\n来源：%8")
            .arg(record.destinationAddress)
            .arg(record.prefixLength)
            .arg(record.nextHopAddress.isEmpty() ? QStringLiteral("On-link") : record.nextHopAddress)
            .arg(record.interfaceName)
            .arg(record.interfaceIndex)
            .arg(record.metric)
            .arg(routeProtocolText(record.protocol))
            .arg(routeOriginText(record.origin));
    }

    bool runNetshRouteCommand(
        const QString& verb,
        const NetworkDock::RouteRecord& record,
        QString* errorTextOut)
    {
        const QString familyToken = record.addressFamily == AF_INET ? QStringLiteral("ipv4") : QStringLiteral("ipv6");
        QProcess process;
        process.setProgram(QStringLiteral("netsh.exe"));
        process.setProcessChannelMode(QProcess::MergedChannels);
        QStringList arguments{
            QStringLiteral("interface"), familyToken, verb,
            QStringLiteral("prefix=%1/%2").arg(record.destinationAddress).arg(record.prefixLength),
            QStringLiteral("interface=%1").arg(record.interfaceIndex)
        };
        if (!record.nextHopAddress.trimmed().isEmpty())
        {
            arguments.push_back(QStringLiteral("nexthop=%1").arg(record.nextHopAddress));
        }
        if (verb != QStringLiteral("delete"))
        {
            arguments.push_back(QStringLiteral("metric=%1").arg(record.metric));
            arguments.push_back(QStringLiteral("publish=%1").arg(record.publish ? QStringLiteral("yes") : QStringLiteral("no")));
            arguments.push_back(QStringLiteral("validlifetime=%1").arg(routeLifetimeText(record.validLifetime).replace(QStringLiteral("无限"), QStringLiteral("infinite"))));
            arguments.push_back(QStringLiteral("preferredlifetime=%1").arg(routeLifetimeText(record.preferredLifetime).replace(QStringLiteral("无限"), QStringLiteral("infinite"))));
        }
        arguments.push_back(QStringLiteral("store=persistent"));
        process.setArguments(arguments);
        process.start();
        if (!process.waitForStarted(2000) || !process.waitForFinished(8000) ||
            process.exitStatus() != QProcess::NormalExit || process.exitCode() != 0)
        {
            if (errorTextOut != nullptr)
            {
                const QString output = QString::fromLocal8Bit(process.readAllStandardOutput()).trimmed();
                *errorTextOut = QStringLiteral("netsh %1 失败：%2")
                    .arg(verb, output.isEmpty()
                        ? (process.error() == QProcess::UnknownError
                            ? QStringLiteral("退出码=%1").arg(process.exitCode())
                            : process.errorString())
                        : output);
            }
            return false;
        }
        return true;
    }

    // createRouteEditorSection：
    // - 作用：创建路由编辑窗口的一个分区（标题 + 一行用途说明 + ParameterForm 字段表单）；
    // - 调用方式：editRouteRecordDialog 按“目标网络 → 转发 → 有效期与发布 → 保存方式”依次调用；
    // - 传入：title 分区标题中文源文；description 分区说明中文源文；parent 正文容器；
    //         sectionOut 输出分区控件指针，由调用方加入正文布局；
    // - 传出：分区内的字段表单，调用方按阅读顺序 addField。
    ks::ui::ParameterForm* createRouteEditorSection(
        const QString& title,
        const QString& description,
        QWidget* parent,
        QGroupBox** sectionOut)
    {
        // section：二级窗口的细线标题分区，说明行写明该分区要决定什么。
        auto* section = new QGroupBox(title, parent);
        auto* sectionLayout = new QVBoxLayout(section);
        ks::ui::StyleSecondarySection(section);
        ks::ui::SetParameterSectionDescription(section, description);

        // form：字段表单只取自然高度，窄窗口自动改为“标签在上”。
        auto* form = new ks::ui::ParameterForm(section);
        sectionLayout->addWidget(form);
        if (sectionOut != nullptr)
        {
            *sectionOut = section;
        }
        return form;
    }

    // editRouteRecordDialog：
    // - 作用：弹出新增/编辑路由窗口，确认后把字段写回 recordInOut；
    // - 调用方式：addRouteEntry / editSelectedRouteEntry 传入待编辑的记录；
    // - 传入：parent 父窗口；recordInOut 初始值与输出值；persistentOut 输出“是否同步写入持久路由”；
    //         editing 为 true 时标题为“编辑路由”，否则为“新增路由”；
    // - 传出：用户确认且有效期格式正确时返回 true，取消或格式错误返回 false。
    bool editRouteRecordDialog(
        QWidget* parent,
        NetworkDock::RouteRecord* recordInOut,
        bool* persistentOut,
        const bool editing)
    {
        if (recordInOut == nullptr || persistentOut == nullptr)
        {
            return false;
        }
        // 1) 对话框外壳：二级窗口主题与内容留白保持原样，正文改为可滚动的分区容器。
        QDialog dialog(parent);
        dialog.setWindowTitle(editing ? QStringLiteral("编辑路由") : QStringLiteral("新增路由"));
        QVBoxLayout* rootLayout = new QVBoxLayout(&dialog);
        ks::ui::StyleSecondaryWindow(&dialog);
        ks::ui::StyleSecondaryContentLayout(rootLayout);
        // content：正文容器，分区之间留 24px，区内行距由 ParameterForm 负责。
        QWidget* content = new QWidget(&dialog);
        QVBoxLayout* contentLayout = new QVBoxLayout(content);
        contentLayout->setContentsMargins(0, 0, 0, 0);
        contentLayout->setSpacing(24);

        // 2) “目标网络”分区：地址族、目的网络与前缀长度共同决定这条路由匹配的地址范围。
        QGroupBox* targetSection = nullptr; // targetSection：目标网络分区，加入正文布局用。
        ks::ui::ParameterForm* targetForm = createRouteEditorSection(
            QStringLiteral("目标网络"),
            QStringLiteral("这条路由匹配哪些目的地址"),
            content,
            &targetSection);
        QComboBox* familyCombo = new QComboBox(targetForm);
        familyCombo->addItem(QStringLiteral("IPv4"), AF_INET);
        familyCombo->addItem(QStringLiteral("IPv6"), AF_INET6);
        familyCombo->setCurrentIndex(recordInOut->addressFamily == AF_INET6 ? 1 : 0);
        targetForm->addField(
            QStringLiteral("地址族"),
            familyCombo,
            QStringLiteral("目的网络和下一跳都按此格式填写"));
        QLineEdit* destinationEdit = new QLineEdit(recordInOut->destinationAddress, targetForm);
        targetForm->addField(
            QStringLiteral("目的网络"),
            destinationEdit,
            QStringLiteral("网络地址，如 10.0.0.0，不能为空；默认路由填 0.0.0.0 或 ::"));
        QSpinBox* prefixSpin = new QSpinBox(targetForm);
        prefixSpin->setRange(0, recordInOut->addressFamily == AF_INET6 ? 128 : 32);
        prefixSpin->setValue(recordInOut->prefixLength);
        targetForm->addField(
            QStringLiteral("前缀长度"),
            prefixSpin,
            QStringLiteral("掩码位数，24 即 255.255.255.0；填 0 会接管所有未匹配的流量"));
        contentLayout->addWidget(targetSection);

        // 3) “转发”分区：下一跳、出接口与跃点数决定匹配的流量怎么发出。
        QGroupBox* forwardSection = nullptr; // forwardSection：转发分区，加入正文布局用。
        ks::ui::ParameterForm* forwardForm = createRouteEditorSection(
            QStringLiteral("转发"),
            QStringLiteral("匹配的流量经哪个网关、从哪个接口发出"),
            content,
            &forwardSection);
        QLineEdit* nextHopEdit = new QLineEdit(recordInOut->nextHopAddress, forwardForm);
        forwardForm->addField(
            QStringLiteral("下一跳"),
            nextHopEdit,
            QStringLiteral("网关地址；留空表示目的网络与接口直连（On-link）"));
        QComboBox* interfaceCombo = new QComboBox(forwardForm);
        PMIB_IF_TABLE2 interfaceTable = nullptr;
        if (GetIfTable2(&interfaceTable) == NO_ERROR && interfaceTable != nullptr)
        {
            for (ULONG index = 0; index < interfaceTable->NumEntries; ++index)
            {
                const MIB_IF_ROW2& interfaceRow = interfaceTable->Table[index];
                const QString alias = QString::fromWCharArray(interfaceRow.Alias).trimmed();
                interfaceCombo->addItem(
                    QStringLiteral("%1 (%2)").arg(alias.isEmpty() ? routeInterfaceName(interfaceRow.InterfaceIndex) : alias).arg(interfaceRow.InterfaceIndex),
                    static_cast<quint32>(interfaceRow.InterfaceIndex));
            }
            FreeMibTable(interfaceTable);
        }
        const int interfaceIndex = interfaceCombo->findData(recordInOut->interfaceIndex);
        if (interfaceIndex >= 0)
        {
            interfaceCombo->setCurrentIndex(interfaceIndex);
        }
        forwardForm->addField(
            QStringLiteral("接口"),
            interfaceCombo,
            QStringLiteral("流量从此网络接口发出，括号内为接口索引"));
        QSpinBox* metricSpin = new QSpinBox(forwardForm);
        metricSpin->setRange(0, std::numeric_limits<int>::max());
        metricSpin->setValue(static_cast<int>(std::min<quint32>(recordInOut->metric, std::numeric_limits<int>::max())));
        forwardForm->addField(
            QStringLiteral("Metric"),
            metricSpin,
            QStringLiteral("跃点数，越小越优先；系统还会加上接口跃点数"));
        contentLayout->addWidget(forwardSection);

        // 4) “有效期与发布”分区：低频选项，新建路由默认永久有效、不发布。
        QGroupBox* lifetimeSection = nullptr; // lifetimeSection：有效期与发布分区，加入正文布局用。
        ks::ui::ParameterForm* lifetimeForm = createRouteEditorSection(
            QStringLiteral("有效期与发布"),
            QStringLiteral("新建时默认永久有效、不发布，一般无需修改"),
            content,
            &lifetimeSection);
        QLineEdit* validLifetimeEdit = new QLineEdit(routeLifetimeText(recordInOut->validLifetime), lifetimeForm);
        lifetimeForm->addField(
            QStringLiteral("有效期"),
            validLifetimeEdit,
            QStringLiteral("单位秒，到期后路由失效；填 infinite 或“无限”表示永久"));
        QLineEdit* preferredLifetimeEdit = new QLineEdit(routeLifetimeText(recordInOut->preferredLifetime), lifetimeForm);
        lifetimeForm->addField(
            QStringLiteral("首选期"),
            preferredLifetimeEdit,
            QStringLiteral("单位秒，通常与有效期相同；填 infinite 表示永久"));
        QCheckBox* publishCheck = new QCheckBox(QStringLiteral("发布路由"), lifetimeForm);
        publishCheck->setChecked(recordInOut->publish);
        lifetimeForm->addWideField(
            publishCheck,
            QStringLiteral("勾选后在 IPv6 路由器通告中向邻居公布此路由"));
        QCheckBox* immortalCheck = new QCheckBox(QStringLiteral("Immortal"), lifetimeForm);
        immortalCheck->setChecked(recordInOut->immortal);
        lifetimeForm->addWideField(
            immortalCheck,
            QStringLiteral("勾选后有效期不倒计时，路由不会自动过期"));
        contentLayout->addWidget(lifetimeSection);

        // 5) “保存方式”分区：是否同时写入重启后仍生效的持久路由，默认不勾选。
        QGroupBox* storeSection = nullptr; // storeSection：保存方式分区，加入正文布局用。
        ks::ui::ParameterForm* storeForm = createRouteEditorSection(
            QStringLiteral("保存方式"),
            QStringLiteral("默认只写入活动路由表，重启后失效"),
            content,
            &storeSection);
        QCheckBox* persistentCheck = new QCheckBox(QStringLiteral("同步写入持久路由"), storeForm);
        persistentCheck->setChecked(false);
        persistentCheck->setToolTip(QStringLiteral("默认仅写入活动路由表；勾选后同时调用 Windows netsh 写入持久存储。"));
        storeForm->addWideField(
            persistentCheck,
            QStringLiteral("勾选后同时用 netsh 写入持久存储，重启后仍生效"));
        contentLayout->addWidget(storeSection);

        // 6) 正文收尾：带标签的分区共用标签列宽，正文交给共享滚动区，底栏保持原确认/取消。
        contentLayout->addStretch(1);
        ks::ui::ParameterForm::alignLabelColumns({ targetForm, forwardForm, lifetimeForm });
        rootLayout->addWidget(ks::ui::CreateSecondaryFormScroll(content, &dialog), 1);
        QDialogButtonBox* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
        rootLayout->addWidget(buttons);
        ks::ui::StyleSecondaryButtonBox(buttons);
        dialog.resize(640, 680);
        QObject::connect(familyCombo, qOverload<int>(&QComboBox::currentIndexChanged), &dialog, [familyCombo, prefixSpin](int) {
            prefixSpin->setMaximum(familyCombo->currentData().toInt() == AF_INET6 ? 128 : 32);
        });
        QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        if (dialog.exec() != QDialog::Accepted)
        {
            return false;
        }
        quint32 validLifetime = 0;
        quint32 preferredLifetime = 0;
        if (!parseRouteLifetime(validLifetimeEdit->text(), &validLifetime) ||
            !parseRouteLifetime(preferredLifetimeEdit->text(), &preferredLifetime))
        {
            QMessageBox::warning(parent, QStringLiteral("路由"), QStringLiteral("有效期和首选期必须是秒数或 infinite。"));
            return false;
        }
        recordInOut->addressFamily = familyCombo->currentData().toInt();
        recordInOut->destinationAddress = destinationEdit->text().trimmed();
        recordInOut->prefixLength = prefixSpin->value();
        recordInOut->nextHopAddress = nextHopEdit->text().trimmed();
        recordInOut->interfaceIndex = interfaceCombo->currentData().toUInt();
        recordInOut->interfaceName = interfaceCombo->currentText();
        recordInOut->metric = static_cast<quint32>(metricSpin->value());
        recordInOut->publish = publishCheck->isChecked();
        recordInOut->immortal = immortalCheck->isChecked();
        recordInOut->validLifetime = validLifetime;
        recordInOut->preferredLifetime = preferredLifetime;
        *persistentOut = persistentCheck->isChecked();
        return true;
    }
}
// ============================================================
// NetworkDock.NetworkDiagnostics.cpp
// 作用：
// - ARP 缓存展示与编辑；
// - DNS 缓存展示与编辑；
// - 存活主机发现（ICMP 扫描）。
// - hosts 文件编辑。
// ============================================================

void NetworkDock::initializeVisibleDiagnosticPage()
{
    if (!isVisible() || m_sideTabWidget == nullptr)
    {
        return;
    }

    QWidget* const page = m_sideTabWidget->currentWidget();
    // Set the one-shot gate before a query/editor load can send nested events.
    if (page == m_routeTablePage && !m_routeInitialReadStarted)
    {
        m_routeInitialReadStarted = true;
        refreshRouteTable();
    }
    else if (page == m_arpCachePage && !m_arpInitialReadStarted)
    {
        m_arpInitialReadStarted = true;
        refreshArpCacheTable();
    }
    else if (page == m_dnsCachePage && !m_dnsInitialReadStarted)
    {
        m_dnsInitialReadStarted = true;
        refreshDnsCacheTable();
    }
    else if (page == m_hostsFileEditorPage && !m_hostsInitialReadStarted)
    {
        m_hostsInitialReadStarted = true;
        loadHostsFileEditor();
    }
}

void NetworkDock::initializeRouteTableTab()
{
    if (m_routeTablePage == nullptr) m_routeTablePage = new QWidget(this);
    m_routeTableLayout = new QVBoxLayout(m_routeTablePage);
    m_routeTableLayout->setContentsMargins(6, 6, 6, 6);
    m_routeTableLayout->setSpacing(6);
    // 本页动作行显式接入共享工具面，结果表仍保留原始模型与伸缩策略。
    auto* routeTableToolbar = new QWidget(m_routeTablePage);
    ks::ui::StylePrimaryToolbar(routeTableToolbar);
    m_routeTableControlLayout = new QHBoxLayout(routeTableToolbar);
    m_routeTableControlLayout->setContentsMargins(8, 4, 8, 4);
    m_routeTableControlLayout->setSpacing(6);

    m_refreshRouteButton = new QPushButton(m_routeTablePage);
    // 逐页引导目标：刷新路由表按钮
    m_refreshRouteButton->setProperty("ks_tour_target", QStringLiteral("ks_network_route_refresh"));
    m_refreshRouteButton->setIcon(QIcon(":/Icon/process_refresh.svg"));
    m_refreshRouteButton->setToolTip(QStringLiteral("刷新 IPv4/IPv6 路由表"));
    ks::ui::ApplyFlatButtonTheme(m_refreshRouteButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshRouteButton);
    m_addRouteButton = new QPushButton(m_routeTablePage);
    // 逐页引导目标：新增路由按钮
    m_addRouteButton->setProperty("ks_tour_target", QStringLiteral("ks_network_route_add"));
    m_addRouteButton->setIcon(QIcon(":/Icon/process_start.svg"));
    m_addRouteButton->setToolTip(QStringLiteral("新增路由，默认仅在本次启动有效"));
    ks::ui::ApplyFlatButtonTheme(m_addRouteButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    KswordTheme::ApplyCompactIconButtonMetrics(m_addRouteButton);
    m_editRouteButton = new QPushButton(m_routeTablePage);
    m_editRouteButton->setIcon(QIcon(":/Icon/process_details.svg"));
    m_editRouteButton->setToolTip(QStringLiteral("编辑选中路由"));
    ks::ui::ApplyFlatButtonTheme(m_editRouteButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    KswordTheme::ApplyCompactIconButtonMetrics(m_editRouteButton);
    m_removeRouteButton = new QPushButton(m_routeTablePage);
    // 逐页引导目标：删除路由按钮
    m_removeRouteButton->setProperty("ks_tour_target", QStringLiteral("ks_network_route_remove"));
    m_removeRouteButton->setIcon(QIcon(":/Icon/log_clear.svg"));
    m_removeRouteButton->setToolTip(QStringLiteral("删除选中活动路由及其同名持久副本"));
    ks::ui::ApplyFlatButtonTheme(m_removeRouteButton,
        ks::ui::FlatButtonTone::Danger, ks::ui::FlatButtonAppearance::Solid);
    KswordTheme::ApplyCompactIconButtonMetrics(m_removeRouteButton);
    m_routeStatusLabel = new QLabel(QStringLiteral("状态：等待刷新"), m_routeTablePage);
    m_routeStatusLabel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    m_routeTableControlLayout->addWidget(m_refreshRouteButton);
    m_routeTableControlLayout->addWidget(m_addRouteButton);
    m_routeTableControlLayout->addWidget(m_editRouteButton);
    m_routeTableControlLayout->addWidget(m_removeRouteButton);
    m_routeTableControlLayout->addWidget(m_routeStatusLabel, 1);
    m_routeTableLayout->addWidget(routeTableToolbar);
    ks::ui::NormalizeToolbarRow(m_routeTableControlLayout);
    // 进度行：紧跟工具带；读取路由表或写入路由超过约 400ms 时显示，默认隐藏不占位。
    ks::ui::InstallInlineProgressStrip(m_routeTablePage, kRouteProgressKey, m_routeTableLayout);

    m_routeTable = new ks::ui::VisibleTableWidget(m_routeTablePage);
    // 路由可能被增删改，保留现场快照与修改前后对比。
    ks::ui::SetTableActionBarMode(m_routeTable, ks::ui::TableActionBarMode::Full);
    m_routeTable->setColumnCount(13);
    m_routeTable->setHorizontalHeaderLabels({
        QStringLiteral("地址族"), QStringLiteral("目的网络"), QStringLiteral("下一跳"),
        QStringLiteral("接口"), QStringLiteral("Metric"), QStringLiteral("协议"),
        QStringLiteral("来源"), QStringLiteral("发布"), QStringLiteral("Immortal"),
        QStringLiteral("Age"), QStringLiteral("有效期"), QStringLiteral("首选期"),
        QStringLiteral("站点前缀")
        });
    m_routeTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_routeTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_routeTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_routeTable->verticalHeader()->setVisible(false);
    m_routeTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_routeTable->horizontalHeader()->setStretchLastSection(true);
    installCopyCurrentRowMenu(m_routeTable);
    m_routeTableLayout->addWidget(m_routeTable, 1);
    network_navigation_detail::AddTab(m_sideTabWidget, m_routeTablePage, QStringLiteral("route"), QIcon(":/Icon/process_tree.svg"));

    connect(m_refreshRouteButton, &QPushButton::clicked, this, [this]() { refreshRouteTable(); });
    connect(m_addRouteButton, &QPushButton::clicked, this, [this]() { addRouteEntry(); });
    connect(m_editRouteButton, &QPushButton::clicked, this, [this]() { editSelectedRouteEntry(); });
    connect(m_removeRouteButton, &QPushButton::clicked, this, [this]() { deleteSelectedRouteEntry(); });
}

void NetworkDock::refreshRouteTable()
{
    if (m_routeTable == nullptr)
    {
        return;
    }
    if (m_routeReadOperation == nullptr)
    {
        m_routeReadOperation = new ks::ui::AsyncOperation(this);
        // 读取控制器空闲（含取消、投递丢失）时收起读取进度行；控制器随页面析构先关闭，不会迟到回调。
        m_routeReadOperation->setStateChangedCallback([this]()
        {
            if (!m_routeReadOperation->isInFlight() && !m_routeReadOperation->hasPending())
            {
                finishPageProgress(m_routeTablePage, kRouteProgressKey, kRouteReadOwner);
            }
        });
    }
    struct Result
    {
        DWORD status = NO_ERROR;
        std::vector<RouteRecord> records;
    };
    // 首次进入、手动刷新与路由写入后的复核都显示读取进度；总量未知，忙碌滑块。
    beginPageProgress(m_routeTablePage, kRouteProgressKey, kRouteReadOwner, QStringLiteral("正在读取路由表"));
    m_routeReadOperation->submit<int, Result>(0,
        [](int, const ks::ui::AsyncOperationToken& token)
        {
            Result result;
            PMIB_IPFORWARD_TABLE2 nativeTable = nullptr;
            result.status = GetIpForwardTable2(AF_UNSPEC, &nativeTable);
            const auto release = [](MIB_IPFORWARD_TABLE2* table)
            {
                if (table != nullptr) FreeMibTable(table);
            };
            const std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(release)> table(nativeTable, release);
            if (result.status != NO_ERROR || table == nullptr)
            {
                if (result.status == NO_ERROR) result.status = ERROR_INVALID_DATA;
                return result;
            }
            result.records.reserve(table->NumEntries);
            for (ULONG index = 0; index < table->NumEntries && !token.isCanceled(); ++index)
            {
                RouteRecord record = routeRecordFromNativeRow(table->Table[index]);
                if (record.addressFamily == AF_INET || record.addressFamily == AF_INET6)
                {
                    result.records.push_back(std::move(record));
                }
            }
            return result;
        },
        [this](const Result& result, const std::uint64_t generation)
        {
            // 读取已返回：先收起进度行，右键菜单期间的延后提交不再计时。
            finishPageProgress(m_routeTablePage, kRouteProgressKey, kRouteReadOwner);
            if (ks::ui::IsTableUiCommitBlockedByContextMenu({m_routeTable}))
            {
                const auto pending = std::make_shared<Result>(result);
                if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this,
                    QStringLiteral("network-route-read"), {m_routeTable},
                    [this, pending, generation]()
                    {
                        if (m_routeReadOperation->isCurrent(generation))
                        {
                            applyRouteTableRead(pending->records, pending->status);
                        }
                        m_routeReadOperation->completeDeferred(generation);
                    }))
                {
                    return false;
                }
            }
            applyRouteTableRead(result.records, result.status);
            return true;
        },
        [this](std::exception_ptr)
        {
            // 读取异常：先收起进度行，再显示失败状态。
            finishPageProgress(m_routeTablePage, kRouteProgressKey, kRouteReadOwner);
            applyRouteTableRead({}, ERROR_NOT_ENOUGH_MEMORY);
        });
}

void NetworkDock::applyRouteTableRead(const std::vector<RouteRecord>& records, const DWORD status)
{
    if (status != NO_ERROR)
    {
        if (m_routeStatusLabel != nullptr)
        {
            m_routeStatusLabel->setText(QStringLiteral("状态：读取路由表失败，错误码=%1").arg(status));
        }
        return;
    }

    m_routeRecordCache = records;
    const bool updatesEnabled = m_routeTable->updatesEnabled();
    m_routeTable->setUpdatesEnabled(false);
    m_routeTable->setRowCount(0);
    for (std::size_t cacheIndex = 0; cacheIndex < m_routeRecordCache.size(); ++cacheIndex)
    {
        const RouteRecord& record = m_routeRecordCache[cacheIndex];
        const int row = m_routeTable->rowCount();
        m_routeTable->insertRow(row);
        const QStringList fields{
            record.addressFamily == AF_INET ? QStringLiteral("IPv4") : QStringLiteral("IPv6"),
            QStringLiteral("%1/%2").arg(record.destinationAddress).arg(record.prefixLength),
            record.nextHopAddress.isEmpty() ? QStringLiteral("On-link") : record.nextHopAddress,
            QStringLiteral("%1 (%2)").arg(record.interfaceName).arg(record.interfaceIndex),
            QString::number(record.metric), routeProtocolText(record.protocol), routeOriginText(record.origin),
            record.publish ? QStringLiteral("是") : QStringLiteral("否"),
            record.immortal ? QStringLiteral("是") : QStringLiteral("否"),
            QString::number(record.age), routeLifetimeText(record.validLifetime),
            routeLifetimeText(record.preferredLifetime), QString::number(record.sitePrefixLength)
        };
        for (int column = 0; column < fields.size(); ++column)
        {
            QTableWidgetItem* item = new QTableWidgetItem(fields.at(column));
            item->setData(Qt::UserRole, static_cast<int>(cacheIndex));
            m_routeTable->setItem(row, column, item);
        }
    }
    m_routeTable->setUpdatesEnabled(updatesEnabled);
    if (m_routeStatusLabel != nullptr)
    {
        m_routeStatusLabel->setText(QStringLiteral("状态：路由项 %1").arg(m_routeRecordCache.size()));
    }
}

void NetworkDock::addRouteEntry()
{
    if (m_routeMutationOperation && m_routeMutationOperation->isBusy()) return;
    RouteRecord record;
    record.addressFamily = AF_INET;
    record.prefixLength = 24;
    record.protocol = MIB_IPPROTO_NETMGMT;
    record.origin = NlroManual;
    record.validLifetime = kInfiniteRouteLifetime;
    record.preferredLifetime = kInfiniteRouteLifetime;
    bool persistent = false;
    if (!editRouteRecordDialog(this, &record, &persistent, false))
    {
        return;
    }
    if (isHighRiskRoute(record) && QMessageBox::question(
        this, QStringLiteral("新增高风险路由"),
        QStringLiteral("将新增以下路由：\n%1\n\n该路由可能影响系统网络连接，是否继续？").arg(routeSummaryText(record)),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
    {
        return;
    }
    submitRouteMutation(0, {}, record, persistent);
}

void NetworkDock::editSelectedRouteEntry()
{
    if (m_routeMutationOperation && m_routeMutationOperation->isBusy()) return;
    if (m_routeTable == nullptr || m_routeTable->currentRow() < 0)
    {
        QMessageBox::information(this, QStringLiteral("编辑路由"), QStringLiteral("请先选择一条路由。"));
        return;
    }
    QTableWidgetItem* sourceItem = m_routeTable->item(m_routeTable->currentRow(), 0);
    const int cacheIndex = sourceItem != nullptr ? sourceItem->data(Qt::UserRole).toInt() : -1;
    if (cacheIndex < 0 || cacheIndex >= static_cast<int>(m_routeRecordCache.size()))
    {
        return;
    }
    const RouteRecord original = m_routeRecordCache.at(static_cast<std::size_t>(cacheIndex));
    RouteRecord target = original;
    bool persistent = false;
    if (!editRouteRecordDialog(this, &target, &persistent, true))
    {
        return;
    }
    if (isHighRiskRoute(original) || isHighRiskRoute(target))
    {
        const QString confirmationText = QStringLiteral("原路由：\n%1\n\n修改后：\n%2\n\n是否继续？")
            .arg(routeSummaryText(original), routeSummaryText(target));
        if (QMessageBox::question(this, QStringLiteral("修改高风险路由"), confirmationText,
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
        {
            return;
        }
    }
    submitRouteMutation(1, original, target, persistent);
}

void NetworkDock::deleteSelectedRouteEntry()
{
    if (m_routeMutationOperation && m_routeMutationOperation->isBusy()) return;
    if (m_routeTable == nullptr || m_routeTable->currentRow() < 0)
    {
        QMessageBox::information(this, QStringLiteral("删除路由"), QStringLiteral("请先选择一条路由。"));
        return;
    }
    QTableWidgetItem* sourceItem = m_routeTable->item(m_routeTable->currentRow(), 0);
    const int cacheIndex = sourceItem != nullptr ? sourceItem->data(Qt::UserRole).toInt() : -1;
    if (cacheIndex < 0 || cacheIndex >= static_cast<int>(m_routeRecordCache.size()))
    {
        return;
    }
    const RouteRecord record = m_routeRecordCache.at(static_cast<std::size_t>(cacheIndex));
    if (isHighRiskRoute(record) && QMessageBox::question(
        this, QStringLiteral("删除高风险路由"),
        QStringLiteral("将删除活动路由及同名持久副本：\n%1\n\n是否继续？").arg(routeSummaryText(record)),
        QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes)
    {
        return;
    }
    submitRouteMutation(2, record, {}, false);
}


void NetworkDock::submitRouteMutation(const int kind, RouteRecord original, RouteRecord target, const bool persistent)
{
    if (m_routeMutationOperation && m_routeMutationOperation->isBusy()) return;
    if (!m_routeMutationOperation) m_routeMutationOperation = new ks::ui::AsyncOperation(this);
    const QPointer<NetworkDock> guard(this);
    const auto updateBusy = [guard]()
    {
        if (!guard) return;
        const bool busy = guard->m_routeMutationOperation->isBusy();
        for (auto* button : {guard->m_refreshRouteButton, guard->m_addRouteButton,
            guard->m_editRouteButton, guard->m_removeRouteButton})
        {
            if (button) button->setEnabled(!busy);
            if (!guard) return;
        }
        // A dropped delivery must still reconcile the authoritative system
        // state. The accepted worker completes its transaction without GUI.
        if (!busy)
        {
            // 写入事务结束：先收起写入进度行，随后的复核读取开始自己的一轮。
            finishPageProgress(guard->m_routeTablePage, kRouteProgressKey, kRouteWriteOwner);
            guard->refreshRouteTable();
        }
    };
    m_routeMutationOperation->setStateChangedCallback(updateBusy);
    // 写入路由（含可选的持久化命令）进度：事务提交后不可中途撤回，不提供取消。
    beginPageProgress(m_routeTablePage, kRouteProgressKey, kRouteWriteOwner,
        kind == 0 ? QStringLiteral("正在新增路由") : kind == 1 ? QStringLiteral("正在修改路由") : QStringLiteral("正在删除路由"));
    struct Request { int kind; RouteRecord original; RouteRecord target; bool persistent; };
    struct Result { DWORD status = NO_ERROR; QString title; QString scope; QString error; };
    try
    {
        m_routeMutationOperation->submitTransaction<Request, Result>({kind, std::move(original), std::move(target), persistent},
            [](const Request& request)
            {
                Result result;
                const auto& original = request.original;
                const auto& target = request.target;
                MIB_IPFORWARD_ROW2 originalRow{};
                MIB_IPFORWARD_ROW2 targetRow{};
                result.title = request.kind == 0 ? QStringLiteral("新增路由")
                    : request.kind == 1 ? QStringLiteral("编辑路由") : QStringLiteral("删除路由");
                if ((request.kind != 0 && !routeRecordToNativeRow(original, &originalRow, &result.error))
                    || (request.kind != 2 && !routeRecordToNativeRow(target, &targetRow, &result.error))) return result;
                if (request.kind == 0)
                {
                    result.scope = QStringLiteral("新增系统路由");
                    result.status = CreateIpForwardEntry2(&targetRow);
                    if (result.status != NO_ERROR)
                        result.error = QStringLiteral("CreateIpForwardEntry2 失败，错误码=%1").arg(result.status);
                    else if (request.persistent && !runNetshRouteCommand(QStringLiteral("add"), target, &result.error))
                    {
                        // Finish the accepted rollback even after owner close;
                        // cancellation only retires delivery, never half a route.
                        (void)DeleteIpForwardEntry2(&targetRow);
                        result.scope = QStringLiteral("持久化新增路由");
                        result.error = QStringLiteral("持久化写入失败，已回滚活动路由。\n%1").arg(result.error);
                    }
                    return result;
                }
                if (request.kind == 2)
                {
                    result.scope = QStringLiteral("删除系统路由");
                    result.status = DeleteIpForwardEntry2(&originalRow);
                    if (result.status != NO_ERROR)
                        result.error = QStringLiteral("DeleteIpForwardEntry2 失败，错误码=%1").arg(result.status);
                    else (void)runNetshRouteCommand(QStringLiteral("delete"), original, nullptr);
                    return result;
                }
                result.scope = QStringLiteral("编辑系统路由");
                const bool sameIdentity = sameRouteIdentity(original, target);
                if (sameIdentity) result.status = SetIpForwardEntry2(&targetRow);
                else
                {
                    result.status = CreateIpForwardEntry2(&targetRow);
                    if (result.status == NO_ERROR) result.status = DeleteIpForwardEntry2(&originalRow);
                }
                if (result.status != NO_ERROR)
                {
                    result.error = QStringLiteral("更新活动路由失败，错误码=%1").arg(result.status);
                    return result;
                }
                if (request.persistent)
                {
                    bool persisted = true;
                    if (!sameIdentity)
                    {
                        (void)runNetshRouteCommand(QStringLiteral("delete"), original, nullptr);
                        persisted = runNetshRouteCommand(QStringLiteral("add"), target, &result.error);
                    }
                    else persisted = runNetshRouteCommand(QStringLiteral("set"), target, &result.error)
                        || runNetshRouteCommand(QStringLiteral("add"), target, &result.error);
                    if (!persisted)
                    {
                        result.scope = QStringLiteral("持久化编辑路由");
                        result.error = QStringLiteral("活动路由已更新，但持久化写入失败：%1").arg(result.error);
                    }
                    else result.error.clear(); // A successful fallback supersedes its first error.
                }
                else (void)runNetshRouteCommand(QStringLiteral("delete"), original, nullptr);
                return result;
            },
            [guard](const Result& result, std::uint64_t)
            {
                // 写入回执到达：先收起写入进度行，失败提示框不再计时。
                if (guard)
                {
                    finishPageProgress(guard->m_routeTablePage, kRouteProgressKey, kRouteWriteOwner);
                }
                if (!guard || result.error.isEmpty()) return true;
                const bool handled = !result.scope.isEmpty() && (result.status != NO_ERROR
                    ? ks::ui::promptForPrivilegeFailure(guard, result.scope, result.status)
                    : ks::ui::promptForPrivilegeFailure(guard, result.scope, result.error));
                if (guard && !handled) QMessageBox::warning(guard, result.title, result.error);
                return true;
            },
            [guard](std::exception_ptr)
            {
                // 写入异常：先收起写入进度行，再提示。
                if (guard)
                {
                    finishPageProgress(guard->m_routeTablePage, kRouteProgressKey, kRouteWriteOwner);
                }
                if (guard) QMessageBox::warning(guard, QStringLiteral("编辑路由"),
                    QStringLiteral("更新活动路由失败，错误码=%1").arg(ERROR_NOT_ENOUGH_MEMORY));
            });
    }
    catch (...)
    {
        updateBusy();
        if (guard) QMessageBox::warning(guard, QStringLiteral("编辑路由"),
            QStringLiteral("更新活动路由失败，错误码=%1").arg(ERROR_NOT_ENOUGH_MEMORY));
    }
}

void NetworkDock::initializeArpCacheTab()
{
    if (m_arpCachePage == nullptr) m_arpCachePage = new QWidget(this);
    m_arpCacheLayout = new QVBoxLayout(m_arpCachePage);
    m_arpCacheLayout->setContentsMargins(6, 6, 6, 6);
    m_arpCacheLayout->setSpacing(6);

    // 本页动作行显式接入共享工具面，结果表仍保留原始模型与伸缩策略。
    auto* arpCacheToolbar = new QWidget(m_arpCachePage);
    ks::ui::StylePrimaryToolbar(arpCacheToolbar);
    m_arpCacheControlLayout = new QHBoxLayout(arpCacheToolbar);
    m_arpCacheControlLayout->setContentsMargins(8, 4, 8, 4);
    m_arpCacheControlLayout->setSpacing(6);

    m_refreshArpButton = new QPushButton(m_arpCachePage);
    m_refreshArpButton->setIcon(QIcon(":/Icon/process_refresh.svg"));
    m_refreshArpButton->setToolTip(QStringLiteral("刷新 ARP 缓存列表"));
    ks::ui::ApplyFlatButtonTheme(m_refreshArpButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshArpButton);

    m_addArpButton = new QPushButton(m_arpCachePage);
    // 逐页引导目标：新增静态 ARP 项按钮
    m_addArpButton->setProperty("ks_tour_target", QStringLiteral("ks_network_arp_add"));
    m_addArpButton->setIcon(QIcon(":/Icon/process_start.svg"));
    m_addArpButton->setToolTip(QStringLiteral("新增静态 ARP 缓存项"));
    ks::ui::ApplyFlatButtonTheme(m_addArpButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    KswordTheme::ApplyCompactIconButtonMetrics(m_addArpButton);

    // 删除与清空的图标、颜色相同，两个按钮都直接显示文字，宽度由 NormalizeToolbarRow 按文字计算。
    m_removeArpButton = new QPushButton(QStringLiteral("删除所选"), m_arpCachePage);
    m_removeArpButton->setIcon(QIcon(":/Icon/log_clear.svg"));
    m_removeArpButton->setToolTip(QStringLiteral("删除选中的 ARP 缓存项"));
    ks::ui::ApplyFlatButtonTheme(m_removeArpButton,
        ks::ui::FlatButtonTone::Danger, ks::ui::FlatButtonAppearance::Solid);

    m_flushArpButton = new QPushButton(QStringLiteral("清空全部"), m_arpCachePage);
    // 逐页引导目标：清空 ARP 缓存按钮
    m_flushArpButton->setProperty("ks_tour_target", QStringLiteral("ks_network_arp_flush"));
    m_flushArpButton->setIcon(QIcon(":/Icon/log_clear.svg"));
    m_flushArpButton->setToolTip(QStringLiteral("清空全部 ARP 缓存"));
    ks::ui::ApplyFlatButtonTheme(m_flushArpButton,
        ks::ui::FlatButtonTone::Danger, ks::ui::FlatButtonAppearance::Solid);

    m_arpStatusLabel = new QLabel(QStringLiteral("状态：等待刷新"), m_arpCachePage);
    m_arpStatusLabel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);

    m_arpCacheControlLayout->addWidget(m_refreshArpButton);
    m_arpCacheControlLayout->addWidget(m_addArpButton);
    m_arpCacheControlLayout->addWidget(m_removeArpButton);
    m_arpCacheControlLayout->addWidget(m_flushArpButton);
    m_arpCacheControlLayout->addWidget(m_arpStatusLabel, 1);
    m_arpCacheLayout->addWidget(arpCacheToolbar);
    ks::ui::NormalizeToolbarRow(m_arpCacheControlLayout);
    // 进度行：紧跟工具带；读取 ARP 缓存超过约 400ms 时显示，默认隐藏不占位。
    ks::ui::InstallInlineProgressStrip(m_arpCachePage, kArpProgressKey, m_arpCacheLayout);

    m_arpTable = new ks::ui::VisibleTableWidget(m_arpCachePage);
    // 四列缓存页主要用于查看和删除条目，紧凑复制/导出足够。
    ks::ui::SetTableActionBarMode(m_arpTable, ks::ui::TableActionBarMode::Compact);
    m_arpTable->setColumnCount(4);
    m_arpTable->setHorizontalHeaderLabels({
        QStringLiteral("IPv4地址"),
        QStringLiteral("MAC地址"),
        QStringLiteral("类型"),
        QStringLiteral("接口索引")
        });
    m_arpTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_arpTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_arpTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_arpTable->verticalHeader()->setVisible(false);
    m_arpTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    // 横向滚动条不强制关闭：默认由全局列宽自适应压入 viewport，用户拖宽列后按需出现。
    installCopyCurrentRowMenu(m_arpTable);
    m_arpCacheLayout->addWidget(m_arpTable, 1);

    network_navigation_detail::AddTab(m_sideTabWidget, m_arpCachePage, QStringLiteral("arp"), QIcon(":/Icon/process_tree.svg"));
}

void NetworkDock::initializeDnsCacheTab()
{
    if (m_dnsCachePage == nullptr) m_dnsCachePage = new QWidget(this);
    m_dnsCacheLayout = new QVBoxLayout(m_dnsCachePage);
    m_dnsCacheLayout->setContentsMargins(6, 6, 6, 6);
    m_dnsCacheLayout->setSpacing(6);

    // 本页动作行显式接入共享工具面，结果表仍保留原始模型与伸缩策略。
    auto* dnsCacheToolbar = new QWidget(m_dnsCachePage);
    ks::ui::StylePrimaryToolbar(dnsCacheToolbar);
    m_dnsCacheControlLayout = new QHBoxLayout(dnsCacheToolbar);
    m_dnsCacheControlLayout->setContentsMargins(8, 4, 8, 4);
    m_dnsCacheControlLayout->setSpacing(6);

    m_refreshDnsButton = new QPushButton(QStringLiteral("刷新"), m_dnsCachePage);
    m_refreshDnsButton->setIcon(QIcon(":/Icon/process_refresh.svg"));
    m_refreshDnsButton->setToolTip(QStringLiteral("刷新 DNS 缓存列表"));
    ks::ui::ApplyFlatButtonTheme(m_refreshDnsButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    m_dnsEntryEdit = new QLineEdit(m_dnsCachePage);
    // 逐页引导目标：待删除域名输入框
    m_dnsEntryEdit->setProperty("ks_tour_target", QStringLiteral("ks_network_dns_entry"));
    m_dnsEntryEdit->setPlaceholderText(QStringLiteral("输入要删除的 DNS 域名，或先在表格里选择"));
    m_dnsEntryEdit->setToolTip(QStringLiteral("删除指定域名的 DNS 缓存条目"));
    // 指定域名是操作参数，不作为结果过滤搜索处理。
    ks::ui::StyleStandaloneInput(m_dnsEntryEdit);

    m_removeDnsButton = new QPushButton(QStringLiteral("删除"), m_dnsCachePage);
    m_removeDnsButton->setIcon(QIcon(":/Icon/log_clear.svg"));
    m_removeDnsButton->setToolTip(QStringLiteral("删除输入框域名或表格选中的 DNS 缓存条目，支持多选"));
    ks::ui::ApplyFlatButtonTheme(m_removeDnsButton,
        ks::ui::FlatButtonTone::Danger, ks::ui::FlatButtonAppearance::Solid);

    m_flushDnsButton = new QPushButton(QStringLiteral("清空"), m_dnsCachePage);
    // 逐页引导目标：清空 DNS 缓存按钮
    m_flushDnsButton->setProperty("ks_tour_target", QStringLiteral("ks_network_dns_flush"));
    m_flushDnsButton->setIcon(QIcon(":/Icon/log_clear.svg"));
    m_flushDnsButton->setToolTip(QStringLiteral("清空 DNS 缓存"));
    ks::ui::ApplyFlatButtonTheme(m_flushDnsButton,
        ks::ui::FlatButtonTone::Danger, ks::ui::FlatButtonAppearance::Solid);

    m_dnsStatusLabel = new QLabel(QStringLiteral("状态：等待刷新"), m_dnsCachePage);
    m_dnsStatusLabel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);

    m_dnsCacheControlLayout->addWidget(m_refreshDnsButton);
    m_dnsCacheControlLayout->addWidget(m_dnsEntryEdit, 1);
    m_dnsCacheControlLayout->addWidget(m_removeDnsButton);
    m_dnsCacheControlLayout->addWidget(m_flushDnsButton);
    m_dnsCacheControlLayout->addWidget(m_dnsStatusLabel, 1);
    m_dnsCacheLayout->addWidget(dnsCacheToolbar);
    ks::ui::NormalizeToolbarRow(m_dnsCacheControlLayout);
    // 进度行：紧跟工具带；读取 DNS 缓存超过约 400ms 时显示，默认隐藏不占位。
    ks::ui::InstallInlineProgressStrip(m_dnsCachePage, kDnsProgressKey, m_dnsCacheLayout);

    m_dnsTable = new ks::ui::VisibleTableWidget(m_dnsCachePage);
    ks::ui::SetTableActionBarMode(m_dnsTable, ks::ui::TableActionBarMode::Compact);
    m_dnsTable->setColumnCount(3);
    m_dnsTable->setHorizontalHeaderLabels({
        QStringLiteral("域名"),
        QStringLiteral("记录类型"),
        QStringLiteral("标志")
        });
    m_dnsTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_dnsTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_dnsTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_dnsTable->verticalHeader()->setVisible(false);
    m_dnsTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    // 横向滚动条不强制关闭：默认由全局列宽自适应压入 viewport，用户拖宽列后按需出现。
    installCopyCurrentRowMenu(m_dnsTable);
    m_dnsCacheLayout->addWidget(m_dnsTable, 1);

    network_navigation_detail::AddTab(m_sideTabWidget, m_dnsCachePage, QStringLiteral("dns"), QIcon(":/Icon/process_list.svg"));
}

// ==================== 存活主机页：按本机网卡填入扫描网段 ====================
namespace
{
    // “本机网卡”下拉每一项保存的数据角色（与语言包自动翻译使用的 UserRole+91 以后的角色不冲突）。
    constexpr int kAliveScanAdapterStartRole = Qt::UserRole;      // 扫描起始 IP（主机序，uint）。
    constexpr int kAliveScanAdapterEndRole = Qt::UserRole + 1;    // 扫描结束 IP（主机序，uint）。
    constexpr int kAliveScanAdapterNameRole = Qt::UserRole + 2;   // 网卡友好名称，用于状态说明。
    constexpr int kAliveScanAdapterLimitedRole = Qt::UserRole + 3; // 网段是否大于 /24 而只取了本机所在的 /24。
    constexpr int kAliveScanAdapterPrefixRole = Qt::UserRole + 4; // 网卡地址的实际前缀长度。

    // AliveScanAdapterCandidate：存活主机页“本机网卡”下拉里的一项。
    struct AliveScanAdapterCandidate
    {
        QString adapterName;                   // adapterName：网卡友好名称，例如“以太网”“WLAN”。
        std::uint32_t addressHostOrder = 0;    // addressHostOrder：网卡上的 IPv4 单播地址（主机序）。
        int prefixLength = 0;                  // prefixLength：网卡地址的实际前缀长度。
        std::uint32_t rangeStartHostOrder = 0; // rangeStartHostOrder：算出的扫描起始 IP（主机序）。
        std::uint32_t rangeEndHostOrder = 0;   // rangeEndHostOrder：算出的扫描结束 IP（主机序）。
        bool rangeLimitedTo24 = false;         // rangeLimitedTo24：网段大于 /24 时只取本机所在的 /24。
        bool hasDefaultGateway = false;        // hasDefaultGateway：网卡配置了 IPv4 默认网关，排序时优先。
    };

    // computeAliveScanRange 作用：
    // - 按地址和前缀长度算出扫描起止 IP；
    // - 前缀短于 /24（网段超过 254 台主机）时只取本机所在的 /24，避免扫描范围过大；
    // - /31 取两个地址，/32 只取本机地址，其它去掉网络地址和广播地址；
    // - 入参 candidate：已填 addressHostOrder 与 prefixLength 的候选项；
    // - 传出：写回 rangeStartHostOrder、rangeEndHostOrder 与 rangeLimitedTo24；无返回值。
    void computeAliveScanRange(AliveScanAdapterCandidate& candidate)
    {
        // effectivePrefix：实际用于计算的前缀长度，最短按 /24 处理。
        int effectivePrefix = std::clamp(candidate.prefixLength, 0, 32);
        candidate.rangeLimitedTo24 = effectivePrefix < 24;
        if (effectivePrefix < 24)
        {
            effectivePrefix = 24;
        }
        if (effectivePrefix >= 32)
        {
            candidate.rangeStartHostOrder = candidate.addressHostOrder;
            candidate.rangeEndHostOrder = candidate.addressHostOrder;
            return;
        }

        // networkMask / networkAddress / broadcastAddress：按前缀算出的掩码、网络地址与广播地址（主机序）。
        const std::uint32_t networkMask = 0xFFFFFFFFu << (32 - effectivePrefix);
        const std::uint32_t networkAddress = candidate.addressHostOrder & networkMask;
        const std::uint32_t broadcastAddress = networkAddress | ~networkMask;
        if (effectivePrefix == 31)
        {
            // /31 点对点链路没有网络地址和广播地址，两个地址都可用。
            candidate.rangeStartHostOrder = networkAddress;
            candidate.rangeEndHostOrder = broadcastAddress;
            return;
        }
        candidate.rangeStartHostOrder = networkAddress + 1U;
        candidate.rangeEndHostOrder = broadcastAddress - 1U;
    }

    // enumerateAliveScanAdapters 作用：
    // - 用 GetAdaptersAddresses 列出已连接（OperStatus Up）、非回环、带 IPv4 单播地址的网卡；
    // - 跳过 169.254.x.x 自动地址（网卡没拿到正式地址时才会出现）和 127.x.x.x；
    // - 有默认网关的网卡排在前面，首项就是自动填入使用的网卡；
    // - 调用方式：只在后台线程调用，不访问任何控件；
    // - 入参 candidatesOut：输出候选列表；errorCodeOut：系统调用失败时的 Win32 错误码；
    // - 返回：true 表示读取成功（列表可能为空），false 表示系统调用失败。
    bool enumerateAliveScanAdapters(
        std::vector<AliveScanAdapterCandidate>& candidatesOut,
        unsigned long& errorCodeOut)
    {
        candidatesOut.clear();
        errorCodeOut = NO_ERROR;

        // queryFlags：需要网关信息，跳过任播、多播与 DNS 服务器列表。
        const ULONG queryFlags =
            GAA_FLAG_INCLUDE_GATEWAYS |
            GAA_FLAG_SKIP_ANYCAST |
            GAA_FLAG_SKIP_MULTICAST |
            GAA_FLAG_SKIP_DNS_SERVER;
        // bufferLength / buffer：先给 15KB，不够时按系统返回的长度扩容，最多重试三次。
        ULONG bufferLength = 15U * 1024U;
        std::vector<std::uint8_t> buffer;
        ULONG queryResult = ERROR_BUFFER_OVERFLOW;
        for (int attempt = 0; attempt < 3 && queryResult == ERROR_BUFFER_OVERFLOW; ++attempt)
        {
            buffer.assign(bufferLength, 0);
            queryResult = ::GetAdaptersAddresses(
                AF_INET,
                queryFlags,
                nullptr,
                reinterpret_cast<IP_ADAPTER_ADDRESSES*>(buffer.data()),
                &bufferLength);
        }
        if (queryResult == ERROR_NO_DATA)
        {
            // 系统里没有任何 IPv4 网卡：读取成功但列表为空。
            return true;
        }
        if (queryResult != NO_ERROR)
        {
            errorCodeOut = queryResult;
            return false;
        }

        // ---- 逐块网卡筛选：已连接、非回环，再逐个取 IPv4 单播地址 ----
        const auto* adapterList = reinterpret_cast<const IP_ADAPTER_ADDRESSES*>(buffer.data());
        for (const IP_ADAPTER_ADDRESSES* adapter = adapterList; adapter != nullptr; adapter = adapter->Next)
        {
            if (adapter->OperStatus != IfOperStatusUp || adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
            {
                continue;
            }

            // hasDefaultGateway：网卡至少有一个非零 IPv4 网关。
            bool hasDefaultGateway = false;
            for (const IP_ADAPTER_GATEWAY_ADDRESS_LH* gateway = adapter->FirstGatewayAddress;
                gateway != nullptr;
                gateway = gateway->Next)
            {
                if (gateway->Address.lpSockaddr == nullptr || gateway->Address.lpSockaddr->sa_family != AF_INET)
                {
                    continue;
                }
                const auto* gatewayAddress = reinterpret_cast<const sockaddr_in*>(gateway->Address.lpSockaddr);
                if (gatewayAddress->sin_addr.s_addr != 0U)
                {
                    hasDefaultGateway = true;
                    break;
                }
            }

            // adapterName：网卡友好名称；系统没给名称时用接口序号代替。
            QString adapterName = adapter->FriendlyName != nullptr
                ? QString::fromWCharArray(adapter->FriendlyName).trimmed()
                : QString();
            if (adapterName.isEmpty())
            {
                adapterName = QStringLiteral("ifIndex %1").arg(adapter->IfIndex);
            }

            for (const IP_ADAPTER_UNICAST_ADDRESS* unicast = adapter->FirstUnicastAddress;
                unicast != nullptr;
                unicast = unicast->Next)
            {
                if (unicast->Address.lpSockaddr == nullptr || unicast->Address.lpSockaddr->sa_family != AF_INET)
                {
                    continue;
                }
                // hostOrderAddress：单播地址（主机序）；跳过 0、127.x 与 169.254.x。
                const auto* ipv4Address = reinterpret_cast<const sockaddr_in*>(unicast->Address.lpSockaddr);
                const std::uint32_t hostOrderAddress = ntohl(ipv4Address->sin_addr.s_addr);
                if (hostOrderAddress == 0U
                    || (hostOrderAddress >> 24) == 127U
                    || (hostOrderAddress >> 16) == 0xA9FEU)
                {
                    continue;
                }

                AliveScanAdapterCandidate candidate;
                candidate.adapterName = adapterName;
                candidate.addressHostOrder = hostOrderAddress;
                candidate.prefixLength = static_cast<int>(unicast->OnLinkPrefixLength);
                candidate.hasDefaultGateway = hasDefaultGateway;
                computeAliveScanRange(candidate);
                candidatesOut.push_back(std::move(candidate));
            }
        }

        // 有默认网关的网卡排前面，其余保持系统给出的顺序。
        std::stable_sort(
            candidatesOut.begin(),
            candidatesOut.end(),
            [](const AliveScanAdapterCandidate& left, const AliveScanAdapterCandidate& right)
            {
                return left.hasDefaultGateway && !right.hasDefaultGateway;
            });
        return true;
    }

    // setAliveScanAdapterControlsEnabled 作用：
    // - 统一设置“本机网卡”下拉与“填入”按钮的可用状态；
    // - 只有 allowed 为 true 且下拉里已有网卡数据时才可用（读取中或没找到网卡时保持不可用）；
    // - 入参 adapterCombo / fillButton：存活主机页的两个控件，可为空；allowed：当前是否允许修改起止框；
    // - 返回：无。
    void setAliveScanAdapterControlsEnabled(QComboBox* adapterCombo, QPushButton* fillButton, const bool allowed)
    {
        // hasAdapters：首项带有起始 IP 数据，说明下拉里是真实网卡而非占位提示。
        const bool hasAdapters = adapterCombo != nullptr
            && adapterCombo->count() > 0
            && adapterCombo->itemData(0, kAliveScanAdapterStartRole).isValid();
        if (adapterCombo != nullptr)
        {
            adapterCombo->setEnabled(allowed && hasAdapters);
        }
        if (fillButton != nullptr)
        {
            fillButton->setEnabled(allowed && hasAdapters);
        }
    }
}

void NetworkDock::initializeAliveHostScanTab()
{
    if (m_aliveScanPage == nullptr) m_aliveScanPage = new QWidget(this);
    m_aliveScanLayout = new QVBoxLayout(m_aliveScanPage);
    m_aliveScanLayout->setContentsMargins(0, 0, 0, 0);
    auto* workspace = new ks::ui::ParameterWorkspace(m_aliveScanPage, 360); // 扫描参数独立滚动。
    m_aliveScanLayout->addWidget(workspace);

    m_aliveScanControlLayout = workspace->actions();

    // 扫描范围分区：标题 + 一行用途说明 + 字段表单，起止地址各带一行释义。
    QGroupBox* rangeGroup = new QGroupBox(QStringLiteral("扫描范围"), m_aliveScanPage); // rangeGroup：扫描范围参数分区。
    QVBoxLayout* rangeGroupLayout = new QVBoxLayout(rangeGroup); // rangeGroupLayout：分区纵向布局，只放字段表单。
    ks::ui::StyleParameterSection(rangeGroup);
    ks::ui::SetParameterSectionDescription(rangeGroup, QStringLiteral("要探测的 IPv4 地址段，包含起止两端"));
    auto* rangeForm = new ks::ui::ParameterForm(rangeGroup); // rangeForm：起止地址字段行容器。
    rangeGroupLayout->addWidget(rangeForm);

    // ---- 本机网卡行：下拉选网卡 + “填入”按钮，按网卡网段改写下面的起止 IP；先选网卡再看起止 IP ----
    m_aliveScanAdapterCombo = new QComboBox(rangeForm);
    // 逐页引导目标：扫描网卡下拉框
    m_aliveScanAdapterCombo->setProperty("ks_tour_target", QStringLiteral("ks_network_alive_adapter"));
    // 网卡名称可能很长：下拉只按较短内容定宽，窄窗时随表单收缩。
    m_aliveScanAdapterCombo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_aliveScanAdapterCombo->setMinimumContentsLength(10);
    m_aliveScanAdapterCombo->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    m_aliveScanAdapterCombo->setToolTip(QStringLiteral("选择本机网卡；网段超过 254 台主机时只取本机所在的 /24"));
    m_aliveScanAdapterCombo->setEnabled(false);
    m_aliveScanFillButton = new QPushButton(QStringLiteral("填入"), rangeForm);
    m_aliveScanFillButton->setToolTip(QStringLiteral("用所选网卡的网段填入起止 IP，不会开始扫描"));
    m_aliveScanFillButton->setEnabled(false);
    // combineFields：下拉占据剩余宽度，按钮紧随右侧，作为同一个字段加入表单。
    rangeForm->addField(
        QStringLiteral("本机网卡"),
        ks::ui::ParameterForm::combineFields({ m_aliveScanAdapterCombo, m_aliveScanFillButton }, 0, rangeForm),
        QStringLiteral("用所选网卡的网段填入起止 IP，不会开始扫描"));

    m_aliveScanStartIpEdit = new QLineEdit(rangeForm);
    m_aliveScanStartIpEdit->setPlaceholderText(QStringLiteral("例如 192.168.1.1"));
    m_aliveScanStartIpEdit->setText(QStringLiteral("192.168.1.1"));
    rangeForm->addField(
        QStringLiteral("起始 IP"),
        m_aliveScanStartIpEdit,
        QStringLiteral("IPv4 地址；与结束 IP 填反时自动调换"));

    m_aliveScanEndIpEdit = new QLineEdit(rangeForm);
    m_aliveScanEndIpEdit->setPlaceholderText(QStringLiteral("例如 192.168.1.254"));
    m_aliveScanEndIpEdit->setText(QStringLiteral("192.168.1.254"));
    rangeForm->addField(
        QStringLiteral("结束 IP"),
        m_aliveScanEndIpEdit,
        QStringLiteral("一次最多扫描 4096 个主机"));

    // 探测设置分区：每个地址等待回复的超时，单位毫秒。
    QGroupBox* probeGroup = new QGroupBox(QStringLiteral("探测设置"), m_aliveScanPage); // probeGroup：探测设置参数分区。
    QVBoxLayout* probeGroupLayout = new QVBoxLayout(probeGroup); // probeGroupLayout：分区纵向布局，只放字段表单。
    ks::ui::StyleParameterSection(probeGroup);
    ks::ui::SetParameterSectionDescription(probeGroup, QStringLiteral("向每个地址发送 ICMP 回显（ping）并等待回复"));
    auto* probeForm = new ks::ui::ParameterForm(probeGroup); // probeForm：超时字段行容器。
    probeGroupLayout->addWidget(probeForm);

    m_aliveScanTimeoutSpin = new QSpinBox(probeForm);
    m_aliveScanTimeoutSpin->setRange(50, 3000);
    m_aliveScanTimeoutSpin->setValue(220);
    probeForm->addField(
        QStringLiteral("超时"),
        m_aliveScanTimeoutSpin,
        QStringLiteral("等待每个地址回复的毫秒数，50–3000，默认 220；网络慢时可调大"));
    ks::ui::ParameterForm::alignLabelColumns({ rangeForm, probeForm });

    m_startAliveScanButton = new QPushButton(m_aliveScanPage);
    // 逐页引导目标：开始扫描按钮
    m_startAliveScanButton->setProperty("ks_tour_target", QStringLiteral("ks_network_alive_start"));
    m_startAliveScanButton->setIcon(QIcon(":/Icon/process_start.svg"));
    m_startAliveScanButton->setToolTip(QStringLiteral("开始扫描指定 IP 段的存活主机"));

    m_stopAliveScanButton = new QPushButton(m_aliveScanPage);
    m_stopAliveScanButton->setIcon(QIcon(":/Icon/process_pause.svg"));
    m_stopAliveScanButton->setToolTip(QStringLiteral("停止当前主机扫描任务"));
    m_stopAliveScanButton->setEnabled(false);

    workspace->parameters()->addWidget(rangeGroup);
    workspace->parameters()->addWidget(probeGroup);
    m_aliveScanControlLayout->addWidget(m_startAliveScanButton);
    m_aliveScanControlLayout->addWidget(m_stopAliveScanButton);
    m_aliveScanControlLayout->addStretch();

    // 扫描进度行：替代原常驻百分比进度条；扫描时显示“已探测/总数”与用时，空闲时隐藏不占位。
    // 取消图标与“停止”按钮同一路径：各探测线程在下一个地址前退出，已发现的主机保留。
    m_aliveScanProgressStrip = new ks::ui::InlineProgressStrip(m_aliveScanPage);
    m_aliveScanProgressStrip->setValueFormat(ks::ui::InlineProgressStrip::ValueFormat::Count);
    m_aliveScanProgressStrip->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止扫描，已发现的主机保留")));
    m_aliveScanProgressStrip->setCancelHandler([this]()
    {
        stopAliveHostScan();
    });
    workspace->results()->addWidget(m_aliveScanProgressStrip);

    m_aliveScanStatusLabel = new QLabel(QStringLiteral("状态：待机"), m_aliveScanPage);
    m_aliveScanStatusLabel->setWordWrap(true);
    workspace->results()->addWidget(m_aliveScanStatusLabel);
    m_aliveScanSourceLabel = new QLabel(m_aliveScanPage);
    m_aliveScanSourceLabel->setTextFormat(Qt::PlainText);
    m_aliveScanSourceLabel->setWordWrap(true);
    workspace->results()->addWidget(m_aliveScanSourceLabel);
    connect(m_aliveScanStartIpEdit, &QLineEdit::textChanged, this, [this] { updateAliveScanSource(); });
    connect(m_aliveScanEndIpEdit, &QLineEdit::textChanged, this, [this] { updateAliveScanSource(); });
    connect(m_aliveScanTimeoutSpin, &QSpinBox::valueChanged, this, [this] { updateAliveScanSource(); });
    // textEdited 只在用户手动输入时触发（程序 setText 不触发），用它记录“用户改过起止框”。
    connect(m_aliveScanStartIpEdit, &QLineEdit::textEdited, this, [this] { m_aliveScanRangeUserEdited = true; });
    connect(m_aliveScanEndIpEdit, &QLineEdit::textEdited, this, [this] { m_aliveScanRangeUserEdited = true; });
    // “填入”是用户明确的操作：按所选网卡改写起止 IP，不开始扫描。
    connect(m_aliveScanFillButton, &QPushButton::clicked, this, [this] { fillAliveScanRangeFromAdapter(false); });

    m_aliveScanTable = new ks::ui::VisibleTableWidget(m_aliveScanPage);
    // 逐页引导目标：存活主机扫描结果列表
    m_aliveScanTable->setProperty("ks_tour_target", QStringLiteral("ks_network_alive_table"));
    // 单次发现结果需要导出，不需要每个结果表的冻结/对比操作。
    ks::ui::SetTableActionBarMode(m_aliveScanTable, ks::ui::TableActionBarMode::Compact);
    m_aliveScanTable->setColumnCount(4);
    m_aliveScanTable->setHorizontalHeaderLabels({
        QStringLiteral("IP"),
        QStringLiteral("状态"),
        QStringLiteral("RTT(ms)"),
        QStringLiteral("详情")
        });
    m_aliveScanTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_aliveScanTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_aliveScanTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_aliveScanTable->verticalHeader()->setVisible(false);
    m_aliveScanTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Stretch);
    // 横向滚动条不强制关闭：默认由全局列宽自适应压入 viewport，用户拖宽列后按需出现。
    installCopyCurrentRowMenu(m_aliveScanTable);
    workspace->results()->addWidget(m_aliveScanTable, 1);
    workspace->finish();

    network_navigation_detail::AddTab(m_sideTabWidget, m_aliveScanPage, QStringLiteral("alive-hosts"), QIcon(":/Icon/process_main.svg"));

    // 页面只在首次显示时创建一次，这里顺带在后台读取本机网卡。
    loadAliveScanAdaptersAsync();
}

void NetworkDock::loadAliveScanAdaptersAsync()
{
    if (m_aliveScanAdapterCombo == nullptr)
    {
        return;
    }

    // 读取期间下拉只显示占位提示，下拉与“填入”按钮都不可用。
    m_aliveScanAdapterCombo->clear();
    m_aliveScanAdapterCombo->addItem(ks::i18n::sourceText(QStringLiteral("正在读取本机网卡…")));
    setAliveScanAdapterControlsEnabled(m_aliveScanAdapterCombo, m_aliveScanFillButton, false);

    // 复用存活主机页的界面回投门禁：Dock 析构时先关闭，后台结果不再回投。
    if (!m_aliveScanDispatcher)
    {
        m_aliveScanDispatcher = std::make_shared<ks::ui::AsyncUiDispatcher>(this);
    }
    const auto dispatcher = m_aliveScanDispatcher;
    QPointer<NetworkDock> guardThis(this);
    auto* adapterTask = QRunnable::create([guardThis, dispatcher]()
        {
            // ---- 后台线程：只调用系统接口，不碰任何控件 ----
            std::vector<AliveScanAdapterCandidate> candidates;
            unsigned long errorCode = NO_ERROR;
            const bool queryOk = enumerateAliveScanAdapters(candidates, errorCode);

            dispatcher->post([guardThis, candidates, queryOk, errorCode]()
                {
                    // ---- 界面线程：填充下拉，按需自动填入起止 IP ----
                    if (guardThis == nullptr || guardThis->m_aliveScanAdapterCombo == nullptr)
                    {
                        return;
                    }
                    QComboBox* const adapterCombo = guardThis->m_aliveScanAdapterCombo;
                    // scanning：用户可能已经开始扫描，此时起止框锁定，不改状态也不自动填入。
                    const bool scanning = guardThis->m_aliveScanRunning.load();
                    // adapterEvent：本次网卡读取结果的日志事件。
                    kLogEvent adapterEvent;
                    adapterCombo->clear();

                    if (candidates.empty())
                    {
                        // 没有可用网卡：保留原默认起止 IP，并在状态里说明。
                        adapterCombo->addItem(ks::i18n::sourceText(QStringLiteral("未找到已连接的网卡")));
                        setAliveScanAdapterControlsEnabled(adapterCombo, guardThis->m_aliveScanFillButton, false);
                        if (!scanning && guardThis->m_aliveScanStatusLabel != nullptr)
                        {
                            guardThis->m_aliveScanStatusLabel->setText(queryOk
                                ? ks::i18n::sourceText(QStringLiteral("状态：待机。没有找到已连接的 IPv4 网卡，起止 IP 保留默认值，可以手动修改。"))
                                : ks::i18n::sourceText(QStringLiteral("状态：待机。读取本机网卡失败，起止 IP 保留默认值，可以手动修改。错误码 %1"))
                                    .arg(errorCode));
                        }
                        if (queryOk)
                        {
                            info << adapterEvent
                                << "[NetworkDock] 存活主机页未找到已连接的 IPv4 网卡。"
                                << eol;
                        }
                        else
                        {
                            warn << adapterEvent
                                << "[NetworkDock] 存活主机页读取本机网卡失败, error="
                                << errorCode
                                << eol;
                        }
                        return;
                    }

                    // ---- 每块网卡一项：显示“名称 地址/前缀”，数据角色保存算好的起止 IP ----
                    for (const AliveScanAdapterCandidate& candidate : candidates)
                    {
                        // itemIndex：新加入项的下标，用于写入数据角色。
                        const int itemIndex = adapterCombo->count();
                        adapterCombo->addItem(QStringLiteral("%1  %2/%3")
                            .arg(candidate.adapterName, formatIpv4HostOrder(candidate.addressHostOrder))
                            .arg(candidate.prefixLength));
                        adapterCombo->setItemData(itemIndex, static_cast<uint>(candidate.rangeStartHostOrder), kAliveScanAdapterStartRole);
                        adapterCombo->setItemData(itemIndex, static_cast<uint>(candidate.rangeEndHostOrder), kAliveScanAdapterEndRole);
                        adapterCombo->setItemData(itemIndex, candidate.adapterName, kAliveScanAdapterNameRole);
                        adapterCombo->setItemData(itemIndex, candidate.rangeLimitedTo24, kAliveScanAdapterLimitedRole);
                        adapterCombo->setItemData(itemIndex, candidate.prefixLength, kAliveScanAdapterPrefixRole);
                        if (candidate.rangeLimitedTo24)
                        {
                            // 大网段在悬停提示里说明只取本机所在的 /24。
                            adapterCombo->setItemData(
                                itemIndex,
                                ks::i18n::sourceText(QStringLiteral("网段是 /%1，只填入本机所在的 /24"))
                                    .arg(candidate.prefixLength),
                                Qt::ToolTipRole);
                        }
                    }
                    adapterCombo->setCurrentIndex(0);
                    setAliveScanAdapterControlsEnabled(adapterCombo, guardThis->m_aliveScanFillButton, !scanning);
                    info << adapterEvent
                        << "[NetworkDock] 存活主机页已读取本机网卡, count="
                        << candidates.size()
                        << eol;

                    // 用户还没改过起止框时，按排在首位的网卡自动填入一次。
                    if (!scanning && !guardThis->m_aliveScanRangeUserEdited)
                    {
                        guardThis->fillAliveScanRangeFromAdapter(true);
                    }
                });
        });
    QThreadPool::globalInstance()->start(adapterTask);
}

void NetworkDock::fillAliveScanRangeFromAdapter(const bool automatic)
{
    if (m_aliveScanAdapterCombo == nullptr
        || m_aliveScanStartIpEdit == nullptr
        || m_aliveScanEndIpEdit == nullptr)
    {
        return;
    }
    // 扫描进行中起止框已锁定，不改写正在使用的参数。
    if (m_aliveScanRunning.load())
    {
        return;
    }

    // ---- 取下拉当前项保存的网段；占位提示项没有数据，直接返回 ----
    // itemIndex：当前选中的网卡项。
    const int itemIndex = m_aliveScanAdapterCombo->currentIndex();
    if (itemIndex < 0)
    {
        return;
    }
    // startOk / endOk / rangeStart / rangeEnd：该项保存的扫描起止 IP（主机序）。
    bool startOk = false;
    bool endOk = false;
    const uint rangeStart = m_aliveScanAdapterCombo->itemData(itemIndex, kAliveScanAdapterStartRole).toUInt(&startOk);
    const uint rangeEnd = m_aliveScanAdapterCombo->itemData(itemIndex, kAliveScanAdapterEndRole).toUInt(&endOk);
    if (!startOk || !endOk)
    {
        return;
    }
    // adapterName / rangeLimited / prefixLength：用于状态说明的网卡名称与网段信息。
    const QString adapterName = m_aliveScanAdapterCombo->itemData(itemIndex, kAliveScanAdapterNameRole).toString();
    const bool rangeLimited = m_aliveScanAdapterCombo->itemData(itemIndex, kAliveScanAdapterLimitedRole).toBool();
    const int prefixLength = m_aliveScanAdapterCombo->itemData(itemIndex, kAliveScanAdapterPrefixRole).toInt();

    // 程序 setText 不触发 textEdited，不会被记成用户手动修改；
    // textChanged 仍会刷新“结果范围”说明，已有结果会标出“新参数尚未扫描”。
    m_aliveScanStartIpEdit->setText(formatIpv4HostOrder(rangeStart));
    m_aliveScanEndIpEdit->setText(formatIpv4HostOrder(rangeEnd));

    // 还没扫描过时才改状态行，避免盖掉上一次扫描的结论。
    if (m_aliveScanStartedAt.isEmpty() && m_aliveScanStatusLabel != nullptr)
    {
        m_aliveScanStatusLabel->setText(rangeLimited
            ? ks::i18n::sourceText(QStringLiteral("状态：待机。已按网卡“%1”填入起止 IP；网段是 /%2，只填入本机所在的 /24。"))
                .arg(adapterName)
                .arg(prefixLength)
            : ks::i18n::sourceText(QStringLiteral("状态：待机。已按网卡“%1”填入起止 IP。"))
                .arg(adapterName));
    }

    kLogEvent fillEvent;
    info << fillEvent
        << "[NetworkDock] 存活主机页按网卡填入起止 IP, adapter="
        << adapterName.toStdString()
        << ", start="
        << formatIpv4HostOrder(rangeStart).toStdString()
        << ", end="
        << formatIpv4HostOrder(rangeEnd).toStdString()
        << ", automatic="
        << (automatic ? "true" : "false")
        << eol;
}

void NetworkDock::initializeHostsFileEditorTab()
{
    if (m_hostsFileEditorPage == nullptr) m_hostsFileEditorPage = new QWidget(this);
    m_hostsFileEditorLayout = new QVBoxLayout(m_hostsFileEditorPage);
    m_hostsFileEditorLayout->setContentsMargins(0, 0, 0, 0);
    m_hostsFileEditorLayout->setSpacing(0);

    m_hostsFileEditor = new CodeEditorWidget(m_hostsFileEditorPage);
    m_hostsFileEditor->setReadOnly(false);
    m_hostsFileEditorLayout->addWidget(m_hostsFileEditor, 1);

    network_navigation_detail::AddTab(m_sideTabWidget, m_hostsFileEditorPage, QStringLiteral("hosts-editor"), QIcon(":/Icon/codeeditor_open.svg"));
}

void NetworkDock::loadHostsFileEditor()
{
    QString windowsDirectory = qEnvironmentVariable("WINDIR").trimmed();
    if (windowsDirectory.isEmpty())
    {
        windowsDirectory = QStringLiteral("C:/Windows");
    }
    const QString hostsFilePath = QDir(windowsDirectory)
        .absoluteFilePath(QStringLiteral("System32/drivers/etc/hosts"));

    const QPointer<NetworkDock> guard(this);
    m_hostsFileEditor->openInitialLocalFileAsync(hostsFilePath, [guard, hostsFilePath](bool success)
    {
        if (!guard || guard->m_hostsFileEditor == nullptr) return;
    if (success)
    {
        kLogEvent openHostsEvent;
        info << openHostsEvent
            << "[NetworkDock] hosts文件编辑页已加载, path="
            << hostsFilePath.toStdString()
            << eol;
    }
    else
    {
        guard->m_hostsFileEditor->setCurrentFilePath(hostsFilePath);
        // hosts 正文必须保持原文；这里只翻译本程序生成的读取失败说明。
        const QString hostsReadFailureText =
            ks::i18n::sourceText(QStringLiteral("# hosts 文件读取失败。\n"))
            + ks::i18n::sourceText(QStringLiteral("# 目标路径: %1\n")).arg(hostsFilePath)
            + ks::i18n::sourceText(QStringLiteral("# 如需直接保存系统 hosts，请以管理员权限运行程序。"));
        guard->m_hostsFileEditor->setRawText(hostsReadFailureText);

        kLogEvent openHostsFailEvent;
        warn << openHostsFailEvent
            << "[NetworkDock] hosts文件编辑页加载失败, path="
            << hostsFilePath.toStdString()
            << eol;
    }

    });

}

void NetworkDock::refreshArpCacheTable()
{
    if (m_arpTable == nullptr)
    {
        return;
    }
    if (m_arpReadOperation == nullptr)
    {
        m_arpReadOperation = new ks::ui::AsyncOperation(this);
        // 读取控制器空闲（含取消、投递丢失）时收起读取进度行；控制器随页面析构先关闭。
        m_arpReadOperation->setStateChangedCallback([this]()
        {
            if (!m_arpReadOperation->isInFlight() && !m_arpReadOperation->hasPending())
            {
                finishPageProgress(m_arpCachePage, kArpProgressKey, kArpReadOwner);
            }
        });
    }
    struct Result
    {
        bool success = false;
        std::vector<QStringList> rows;
    };
    // 首次进入、手动刷新与增删后的复核都显示读取进度；总量未知，忙碌滑块。
    beginPageProgress(m_arpCachePage, kArpProgressKey, kArpReadOwner, QStringLiteral("正在读取 ARP 缓存"));
    m_arpReadOperation->submit<int, Result>(0,
        [](int, const ks::ui::AsyncOperationToken& token)
        {
            Result result;
            ULONG tableSize = 0;
            if (GetIpNetTable(nullptr, &tableSize, FALSE) != ERROR_INSUFFICIENT_BUFFER)
            {
                return result;
            }
            std::vector<std::uint8_t> buffer(tableSize, 0);
            PMIB_IPNETTABLE table = reinterpret_cast<PMIB_IPNETTABLE>(buffer.data());
            if (token.isCanceled() || GetIpNetTable(table, &tableSize, FALSE) != NO_ERROR)
            {
                return result;
            }
            result.rows.reserve(table->dwNumEntries);
            for (DWORD index = 0; index < table->dwNumEntries && !token.isCanceled(); ++index)
            {
                const MIB_IPNETROW& row = table->table[index];
                result.rows.push_back({
                    toQString(ks::network::FormatIpv4HostOrder(ntohl(row.dwAddr))),
                    toQString(ks::network::FormatHardwareAddress(
                        reinterpret_cast<const std::uint8_t*>(row.bPhysAddr),
                        static_cast<std::size_t>(row.dwPhysAddrLen))),
                    toQString(ks::network::ArpEntryTypeToString(row.dwType)),
                    QString::number(row.dwIndex)
                });
            }
            result.success = true;
            return result;
        },
        [this](const Result& result, const std::uint64_t generation)
        {
            // 读取已返回：先收起进度行，右键菜单期间的延后提交不再计时。
            finishPageProgress(m_arpCachePage, kArpProgressKey, kArpReadOwner);
            if (ks::ui::IsTableUiCommitBlockedByContextMenu({m_arpTable}))
            {
                const auto pending = std::make_shared<Result>(result);
                if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this,
                    QStringLiteral("network-arp-read"), {m_arpTable},
                    [this, pending, generation]()
                    {
                        if (m_arpReadOperation->isCurrent(generation))
                        {
                            applyArpTableRead(pending->rows, pending->success);
                        }
                        m_arpReadOperation->completeDeferred(generation);
                    }))
                {
                    return false;
                }
            }
            applyArpTableRead(result.rows, result.success);
            return true;
        },
        [this](std::exception_ptr)
        {
            // 读取异常：先收起进度行，再显示失败状态。
            finishPageProgress(m_arpCachePage, kArpProgressKey, kArpReadOwner);
            applyArpTableRead({}, false);
        });
}

void NetworkDock::applyArpTableRead(const std::vector<QStringList>& rows, const bool success)
{
    if (!success)
    {
        m_arpStatusLabel->setText(QStringLiteral("状态：读取ARP缓存失败"));
        return;
    }
    const bool updatesEnabled = m_arpTable->updatesEnabled();
    m_arpTable->setUpdatesEnabled(false);
    m_arpTable->setRowCount(0);
    for (const QStringList& fields : rows)
    {
        const int row = m_arpTable->rowCount();
        m_arpTable->insertRow(row);
        for (int column = 0; column < fields.size(); ++column)
        {
            m_arpTable->setItem(row, column, new QTableWidgetItem(fields.at(column)));
        }
    }
    m_arpTable->setUpdatesEnabled(updatesEnabled);
    m_arpStatusLabel->setText(QString("状态：ARP缓存项 %1").arg(m_arpTable->rowCount()));
}

void NetworkDock::addArpCacheEntry()
{
    kLogEvent startEvent;
    info << startEvent
        << "[NetworkDock] 用户触发新增ARP缓存项。"
        << eol;

    // 三项参数在同一个对话框里填写并就地校验；返回 true 时 IPv4、MAC 与接口索引都已合法。
    network_arp_dialog::ArpEntryRequest entryRequest; // entryRequest：对话框确认后的已校验参数。
    if (!network_arp_dialog::ExecAddArpEntryDialog(this, &entryRequest))
    {
        dbg << startEvent
            << "[NetworkDock] 新增ARP取消：用户关闭了参数对话框。"
            << eol;
        return;
    }

    // ipText / macText / ipHostOrder / macBytes / interfaceIndex：沿用原变量名，供下方写入与日志使用。
    const QString ipText = entryRequest.ipText;
    const QString macText = entryRequest.macText;
    const std::uint32_t ipHostOrder = entryRequest.ipv4HostOrder;
    const std::vector<std::uint8_t>& macBytes = entryRequest.macBytes;
    const std::uint32_t interfaceIndex = entryRequest.interfaceIndex;

    MIB_IPNETROW row{};
    row.dwIndex = static_cast<DWORD>(interfaceIndex);
    row.dwAddr = htonl(ipHostOrder);
    row.dwType = MIB_IPNET_TYPE_STATIC;
    row.dwPhysAddrLen = static_cast<DWORD>(macBytes.size());
    for (std::size_t segmentIndex = 0; segmentIndex < macBytes.size(); ++segmentIndex)
    {
        row.bPhysAddr[segmentIndex] = static_cast<BYTE>(macBytes[segmentIndex]);
    }

    const DWORD createResult = CreateIpNetEntry(&row);
    if (createResult != NO_ERROR)
    {
        // privilegePromptHandled：权限恢复提示已展示时仅保留错误日志。
        const bool privilegePromptHandled =
            ks::ui::promptForPrivilegeFailure(this, QStringLiteral("新增 ARP 项"), createResult);
        kLogEvent event;
        err << event
            << "[NetworkDock] 新增ARP失败, errorCode="
            << createResult
            << eol;
        if (!privilegePromptHandled)
        {
            QMessageBox::warning(
                this,
                QStringLiteral("新增ARP"),
                QString("CreateIpNetEntry 失败，错误码=%1").arg(createResult));
        }
        return;
    }

    kLogEvent event;
    info << event
        << "[NetworkDock] 新增ARP成功, ip="
        << ipText.toStdString()
        << ", mac="
        << macText.toStdString()
        << ", interfaceIndex="
        << interfaceIndex
        << eol;

    refreshArpCacheTable();
}

void NetworkDock::removeSelectedArpCacheEntry()
{
    if (m_arpTable == nullptr || m_arpTable->currentRow() < 0)
    {
        kLogEvent event;
        dbg << event
            << "[NetworkDock] 删除ARP取消：未选中行。"
            << eol;
        return;
    }

    const int selectedRow = m_arpTable->currentRow();
    const QString ipText = m_arpTable->item(selectedRow, 0) != nullptr
        ? m_arpTable->item(selectedRow, 0)->text().trimmed()
        : QString();
    const QString indexText = m_arpTable->item(selectedRow, 3) != nullptr
        ? m_arpTable->item(selectedRow, 3)->text().trimmed()
        : QString();

    std::uint32_t ipHostOrder = 0;
    bool indexOk = false;
    const DWORD interfaceIndex = static_cast<DWORD>(indexText.toUInt(&indexOk));
    if (!tryParseIpv4Text(ipText, ipHostOrder) || !indexOk)
    {
        kLogEvent event;
        warn << event
            << "[NetworkDock] 删除ARP失败：选中行解析失败, ip="
            << ipText.toStdString()
            << ", index="
            << indexText.toStdString()
            << eol;
        return;
    }

    MIB_IPNETROW deleteRow{};
    deleteRow.dwAddr = htonl(ipHostOrder);
    deleteRow.dwIndex = interfaceIndex;
    const DWORD deleteResult = DeleteIpNetEntry(&deleteRow);
    if (deleteResult != NO_ERROR)
    {
        // privilegePromptHandled：权限恢复提示已展示时仅保留错误日志。
        const bool privilegePromptHandled =
            ks::ui::promptForPrivilegeFailure(this, QStringLiteral("删除 ARP 项"), deleteResult);
        kLogEvent event;
        err << event
            << "[NetworkDock] 删除ARP失败, ip="
            << ipText.toStdString()
            << ", errorCode="
            << deleteResult
            << eol;
        if (!privilegePromptHandled)
        {
            QMessageBox::warning(
                this,
                QStringLiteral("删除ARP"),
                QString("DeleteIpNetEntry 失败，错误码=%1").arg(deleteResult));
        }
        return;
    }

    kLogEvent event;
    info << event
        << "[NetworkDock] 删除ARP成功, ip="
        << ipText.toStdString()
        << ", interfaceIndex="
        << interfaceIndex
        << eol;
    refreshArpCacheTable();
}

void NetworkDock::flushArpCache()
{
    if (m_arpTable == nullptr)
    {
        return;
    }

    // interfaceIndexSet：列表中出现过的网络接口，确认框的数量与实际清空范围都取自它。
    std::unordered_set<DWORD> interfaceIndexSet;
    for (int row = 0; row < m_arpTable->rowCount(); ++row)
    {
        bool indexOk = false;
        const DWORD interfaceIndex = static_cast<DWORD>(
            m_arpTable->item(row, 3)->text().toUInt(&indexOk));
        if (indexOk)
        {
            interfaceIndexSet.insert(interfaceIndex);
        }
    }

    // 清空会影响列表里的每个接口且无法撤销，执行前列出条目数、接口数和后果。
    // 列表为空时没有要清空的接口，直接走下面的刷新。
    if (!interfaceIndexSet.empty())
    {
        // confirmRequest：确认框文字，全部先翻译再填入数量。
        ks::ui::DestructiveConfirmRequest confirmRequest;
        confirmRequest.actionTitle = ks::i18n::sourceText(QStringLiteral("清空 ARP 缓存"));
        confirmRequest.targetDescription =
            ks::i18n::sourceText(QStringLiteral("目标：列表中的 %1 条 ARP 缓存项，涉及 %2 个网络接口"))
            .arg(m_arpTable->rowCount())
            .arg(static_cast<qulonglong>(interfaceIndexSet.size()));
        confirmRequest.riskDescription = ks::i18n::sourceText(QStringLiteral(
            "动态项会在下次通信时重新获取；手动添加的静态项可能一并删除，需要重新添加。此操作无法撤销。"));

        // guard：确认框打开期间页面可能被关闭，返回后先确认页面仍在。
        const QPointer<NetworkDock> guard(this);
        const bool confirmed = ks::ui::confirmDestructiveAction(this, confirmRequest);
        if (guard.isNull())
        {
            return;
        }
        if (!confirmed)
        {
            return;
        }
    }

    kLogEvent startEvent;
    info << startEvent
        << "[NetworkDock] 开始清空ARP缓存。"
        << eol;

    // firstFailureResult：第一个清空失败的接口错误码，全部接口都尝试清空后再统一提示。
    DWORD firstFailureResult = NO_ERROR;
    DWORD firstFailureInterfaceIndex = 0;
    for (DWORD interfaceIndex : interfaceIndexSet)
    {
        const DWORD flushResult = FlushIpNetTable(interfaceIndex);
        if (flushResult != NO_ERROR && firstFailureResult == NO_ERROR)
        {
            firstFailureResult = flushResult;
            firstFailureInterfaceIndex = interfaceIndex;
        }
    }

    // 无论是否全部成功都重新读取列表：个别接口失败时，其它接口可能已经清空。
    refreshArpCacheTable();

    if (firstFailureResult != NO_ERROR)
    {
        // privilegePromptHandled：权限恢复提示已展示时仅保留错误日志。
        const bool privilegePromptHandled =
            ks::ui::promptForPrivilegeFailure(this, QStringLiteral("清空 ARP 缓存"), firstFailureResult);
        kLogEvent failureEvent;
        err << failureEvent
            << "[NetworkDock] 清空ARP失败, interfaceIndex="
            << firstFailureInterfaceIndex
            << ", errorCode="
            << firstFailureResult
            << eol;
        if (!privilegePromptHandled)
        {
            QMessageBox::warning(
                this,
                QStringLiteral("清空ARP"),
                QString("FlushIpNetTable 失败，错误码=%1").arg(firstFailureResult));
        }
        return;
    }

    kLogEvent event;
    info << event
        << "[NetworkDock] 清空ARP缓存完成, interfaceCount="
        << interfaceIndexSet.size()
        << eol;
}

void NetworkDock::refreshDnsCacheTable()
{
    if (m_dnsTable == nullptr)
    {
        return;
    }
    if (m_dnsReadOperation == nullptr)
    {
        m_dnsReadOperation = new ks::ui::AsyncOperation(this);
        // 读取控制器空闲（含取消、投递丢失）时收起读取进度行；控制器随页面析构先关闭。
        m_dnsReadOperation->setStateChangedCallback([this]()
        {
            if (!m_dnsReadOperation->isInFlight() && !m_dnsReadOperation->hasPending())
            {
                finishPageProgress(m_dnsCachePage, kDnsProgressKey, kDnsReadOwner);
            }
        });
    }
    struct Result
    {
        std::vector<QStringList> rows;
        QString errorText;
    };
    // 首次进入、手动刷新与删除/清空后的复核都显示读取进度；总量未知，忙碌滑块。
    beginPageProgress(m_dnsCachePage, kDnsProgressKey, kDnsReadOwner, QStringLiteral("正在读取 DNS 缓存"));
    m_dnsReadOperation->submit<int, Result>(0,
        [](int, const ks::ui::AsyncOperationToken& token)
        {
            Result result;
            using DnsGetCacheDataTableFn = BOOL(WINAPI*)(PVOID);
            struct DnsCacheEntryRecord
            {
                DnsCacheEntryRecord* next = nullptr;
                PWSTR name = nullptr;
                WORD type = 0;
                WORD dataLength = 0;
                DWORD flags = 0;
            };
            HMODULE module = GetModuleHandleW(L"dnsapi.dll");
            if (module == nullptr) module = LoadLibraryW(L"dnsapi.dll");
            if (module == nullptr)
            {
                result.errorText = QStringLiteral("状态：dnsapi.dll 不可用");
                return result;
            }
            const auto query = reinterpret_cast<DnsGetCacheDataTableFn>(
                GetProcAddress(module, "DnsGetCacheDataTable"));
            if (query == nullptr)
            {
                result.errorText = QStringLiteral("状态：DnsGetCacheDataTable 不可用");
                return result;
            }
            DnsCacheEntryRecord rootEntry{};
            if (token.isCanceled()) return result;
            if (query(&rootEntry) == FALSE)
            {
                result.errorText = QStringLiteral("状态：读取DNS缓存失败");
                return result;
            }
            // Retain the existing native enumeration ownership contract; only
            // copy the value rows before returning to the GUI controller.
            for (DnsCacheEntryRecord* node = rootEntry.next;
                node != nullptr && !token.isCanceled(); node = node->next)
            {
                result.rows.push_back({
                    node->name != nullptr ? QString::fromWCharArray(node->name) : QStringLiteral("<null>"),
                    QString::number(node->type),
                    toQString(ks::network::FormatDnsFlags(node->flags))
                });
            }
            return result;
        },
        [this](const Result& result, const std::uint64_t generation)
        {
            // 读取已返回：先收起进度行，右键菜单期间的延后提交不再计时。
            finishPageProgress(m_dnsCachePage, kDnsProgressKey, kDnsReadOwner);
            if (ks::ui::IsTableUiCommitBlockedByContextMenu({m_dnsTable}))
            {
                const auto pending = std::make_shared<Result>(result);
                if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this,
                    QStringLiteral("network-dns-read"), {m_dnsTable},
                    [this, pending, generation]()
                    {
                        if (m_dnsReadOperation->isCurrent(generation))
                        {
                            applyDnsTableRead(pending->rows, pending->errorText);
                        }
                        m_dnsReadOperation->completeDeferred(generation);
                    }))
                {
                    return false;
                }
            }
            applyDnsTableRead(result.rows, result.errorText);
            return true;
        },
        [this](std::exception_ptr)
        {
            // 读取异常：先收起进度行，再显示失败状态。
            finishPageProgress(m_dnsCachePage, kDnsProgressKey, kDnsReadOwner);
            applyDnsTableRead({}, QStringLiteral("状态：读取DNS缓存失败"));
        });
}

void NetworkDock::applyDnsTableRead(
    const std::vector<QStringList>& rows, const QString& errorText)
{
    if (!errorText.isEmpty())
    {
        m_dnsStatusLabel->setText(errorText);
        return;
    }
    const bool updatesEnabled = m_dnsTable->updatesEnabled();
    m_dnsTable->setUpdatesEnabled(false);
    m_dnsTable->setRowCount(0);
    for (const QStringList& fields : rows)
    {
        const int row = m_dnsTable->rowCount();
        m_dnsTable->insertRow(row);
        for (int column = 0; column < fields.size(); ++column)
        {
            m_dnsTable->setItem(row, column, new QTableWidgetItem(fields.at(column)));
        }
    }
    m_dnsTable->setUpdatesEnabled(updatesEnabled);
    m_dnsStatusLabel->setText(QString("状态：DNS缓存项 %1").arg(m_dnsTable->rowCount()));
}

void NetworkDock::removeDnsCacheEntry()
{
    QStringList entryNameList;
    const QString typedEntryName = m_dnsEntryEdit != nullptr ? m_dnsEntryEdit->text().trimmed() : QString();
    if (m_dnsEntryEdit != nullptr && m_dnsEntryEdit->hasFocus() && !typedEntryName.isEmpty())
    {
        entryNameList.push_back(typedEntryName);
    }
    if (entryNameList.isEmpty() && m_dnsTable != nullptr)
    {
        // 删除优先使用表格选中集合：
        // - 多选删除时，输入框通常会被 selectionChanged 同步成第一行域名；
        // - 如果这里仍优先读取输入框，就会退化成只能删除一个条目。
        // - 例外：用户焦点仍在输入框内时，优先尊重手动输入的单个域名。
        const QList<QTableWidgetItem*> selectedItems = m_dnsTable->selectedItems();
        std::set<int> selectedRowSet;
        for (QTableWidgetItem* item : selectedItems)
        {
            if (item != nullptr)
            {
                selectedRowSet.insert(item->row());
            }
        }
        if (selectedRowSet.empty() && m_dnsTable->currentRow() >= 0)
        {
            selectedRowSet.insert(m_dnsTable->currentRow());
        }

        for (const int row : selectedRowSet)
        {
            QTableWidgetItem* hostItem = m_dnsTable->item(row, 0);
            if (hostItem == nullptr)
            {
                continue;
            }

            const QString rowEntryName = hostItem->text().trimmed();
            if (!rowEntryName.isEmpty() && !entryNameList.contains(rowEntryName, Qt::CaseInsensitive))
            {
                entryNameList.push_back(rowEntryName);
            }
        }
    }
    if (entryNameList.isEmpty())
    {
        if (!typedEntryName.isEmpty())
        {
            entryNameList.push_back(typedEntryName);
        }
    }
    if (entryNameList.isEmpty())
    {
        kLogEvent event;
        dbg << event
            << "[NetworkDock] 删除DNS缓存取消：未指定域名。"
            << eol;
        return;
    }

    {
        kLogEvent event;
        info << event
            << "[NetworkDock] 尝试删除DNS缓存项, count="
            << entryNameList.size()
            << eol;
    }

    using DnsFlushResolverCacheEntryFn = DNS_STATUS(WINAPI*)(PCWSTR);
    HMODULE dnsapiModule = GetModuleHandleW(L"dnsapi.dll");
    if (dnsapiModule == nullptr)
    {
        dnsapiModule = LoadLibraryW(L"dnsapi.dll");
    }
    if (dnsapiModule == nullptr)
    {
        kLogEvent event;
        err << event
            << "[NetworkDock] 删除DNS缓存失败：dnsapi.dll不可用。"
            << eol;
        QMessageBox::warning(this, QStringLiteral("删除DNS缓存"), QStringLiteral("dnsapi.dll 不可用。"));
        return;
    }

    auto dnsFlushResolverCacheEntry = reinterpret_cast<DnsFlushResolverCacheEntryFn>(
        GetProcAddress(dnsapiModule, "DnsFlushResolverCacheEntry_W"));
    if (dnsFlushResolverCacheEntry == nullptr)
    {
        kLogEvent event;
        err << event
            << "[NetworkDock] 删除DNS缓存失败：按项删除API不可用。"
            << eol;
        QMessageBox::warning(this, QStringLiteral("删除DNS缓存"), QStringLiteral("当前系统不支持按项删除 DNS 缓存。"));
        return;
    }

    QStringList failedEntryList;
    for (const QString& entryName : entryNameList)
    {
        const DNS_STATUS flushStatus = dnsFlushResolverCacheEntry(reinterpret_cast<PCWSTR>(entryName.utf16()));
        if (flushStatus != 0)
        {
            failedEntryList.push_back(QStringLiteral("%1（错误码=%2）").arg(entryName).arg(flushStatus));
        }
    }

    kLogEvent event;
    if (!failedEntryList.isEmpty())
    {
        warn << event
            << "[NetworkDock] 删除DNS缓存部分失败, requestCount="
            << entryNameList.size()
            << ", failedCount="
            << failedEntryList.size()
            << eol;
        QMessageBox::warning(
            this,
            QStringLiteral("删除DNS缓存"),
            QStringLiteral("部分 DNS 缓存删除失败：\n%1").arg(failedEntryList.join(QStringLiteral("\n"))));
    }
    else
    {
        info << event
            << "[NetworkDock] 删除DNS缓存成功, count="
            << entryNameList.size()
            << eol;
    }
    refreshDnsCacheTable();
}

void NetworkDock::flushDnsCache()
{
    kLogEvent startEvent;
    info << startEvent
        << "[NetworkDock] 尝试清空DNS缓存。"
        << eol;

    using DnsFlushResolverCacheFn = BOOL(WINAPI*)();
    HMODULE dnsapiModule = GetModuleHandleW(L"dnsapi.dll");
    if (dnsapiModule == nullptr)
    {
        dnsapiModule = LoadLibraryW(L"dnsapi.dll");
    }
    if (dnsapiModule == nullptr)
    {
        kLogEvent event;
        err << event
            << "[NetworkDock] 清空DNS缓存失败：dnsapi.dll不可用。"
            << eol;
        QMessageBox::warning(this, QStringLiteral("清空DNS缓存"), QStringLiteral("dnsapi.dll 不可用。"));
        return;
    }

    auto dnsFlushResolverCache = reinterpret_cast<DnsFlushResolverCacheFn>(
        GetProcAddress(dnsapiModule, "DnsFlushResolverCache"));
    if (dnsFlushResolverCache == nullptr)
    {
        kLogEvent event;
        err << event
            << "[NetworkDock] 清空DNS缓存失败：API不可用。"
            << eol;
        QMessageBox::warning(this, QStringLiteral("清空DNS缓存"), QStringLiteral("当前系统不支持清空 DNS 缓存 API。"));
        return;
    }

    // DnsFlushResolverCache 返回 BOOL：非 0 表示成功，0 表示失败。
    // 旧代码把返回值当成 DNS_STATUS，导致成功时进入“清空失败”分支，看起来按钮无效。
    const BOOL flushOk = dnsFlushResolverCache();
    if (flushOk == FALSE)
    {
        const DWORD lastError = GetLastError();
        kLogEvent event;
        err << event
            << "[NetworkDock] 清空DNS缓存失败, errorCode="
            << lastError
            << eol;
        QMessageBox::warning(this, QStringLiteral("清空DNS缓存"), QString("清空失败，错误码=%1").arg(lastError));
        return;
    }

    kLogEvent event;
    info << event
        << "[NetworkDock] 清空DNS缓存成功。"
        << eol;
    refreshDnsCacheTable();
}

void NetworkDock::updateAliveScanSource()
{
    if (!m_aliveScanSourceLabel) return;
    m_aliveScanSourceLabel->setVisible(!m_aliveScanStartedAt.isEmpty());
    if (m_aliveScanStartedAt.isEmpty()) return;
    std::uint32_t start = 0, end = 0;
    const bool valid = tryParseIpv4Text(m_aliveScanStartIpEdit->text().trimmed(), start)
        && tryParseIpv4Text(m_aliveScanEndIpEdit->text().trimmed(), end);
    const bool same = valid && (std::min)(start, end) == m_aliveScanSubmittedStart
        && (std::max)(start, end) == m_aliveScanSubmittedEnd
        && m_aliveScanTimeoutSpin->value() == m_aliveScanSubmittedTimeout;
    QString source = ks::i18n::sourceText(QStringLiteral("结果范围：%1 — %2；超时 %3 ms；开始于 %4。"))
        .arg(formatIpv4HostOrder(m_aliveScanSubmittedStart), formatIpv4HostOrder(m_aliveScanSubmittedEnd))
        .arg(m_aliveScanSubmittedTimeout).arg(m_aliveScanStartedAt);
    if (!same) source += ks::i18n::sourceText(QStringLiteral(" 新参数尚未扫描。"));
    m_aliveScanSourceLabel->setText(source);
}

void NetworkDock::startAliveHostScan()
{
    if (m_aliveScanRunning.load())
    {
        kLogEvent event;
        dbg << event
            << "[NetworkDock] 忽略存活主机扫描启动：扫描已在进行中。"
            << eol;
        return;
    }

    std::uint32_t startIpHostOrder = 0;
    std::uint32_t endIpHostOrder = 0;
    if (!tryParseIpv4Text(m_aliveScanStartIpEdit->text().trimmed(), startIpHostOrder) ||
        !tryParseIpv4Text(m_aliveScanEndIpEdit->text().trimmed(), endIpHostOrder))
    {
        kLogEvent event;
        warn << event
            << "[NetworkDock] 启动存活主机扫描失败：IP地址格式非法, start="
            << m_aliveScanStartIpEdit->text().trimmed().toStdString()
            << ", end="
            << m_aliveScanEndIpEdit->text().trimmed().toStdString()
            << eol;
        QMessageBox::warning(this, QStringLiteral("存活主机扫描"), QStringLiteral("请输入正确的起止 IPv4 地址。"));
        return;
    }
    const ks::network::Ipv4ScanRange scanRange =
        ks::network::NormalizeIpv4ScanRange(startIpHostOrder, endIpHostOrder, 4096);
    startIpHostOrder = scanRange.beginHostOrder;
    endIpHostOrder = scanRange.endHostOrder;
    const std::uint64_t hostCount = scanRange.hostCount;
    if (!scanRange.withinLimit)
    {
        kLogEvent event;
        warn << event
            << "[NetworkDock] 启动存活主机扫描失败：扫描范围过大, hostCount="
            << hostCount
            << eol;
        QMessageBox::warning(this, QStringLiteral("存活主机扫描"), QStringLiteral("扫描范围过大，请控制在 4096 个主机以内。"));
        return;
    }

    const int timeoutMs = m_aliveScanTimeoutSpin->value();
    m_aliveScanSubmittedStart = startIpHostOrder; m_aliveScanSubmittedEnd = endIpHostOrder;
    m_aliveScanSubmittedTimeout = timeoutMs;
    m_aliveScanStartedAt = QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
    updateAliveScanSource();
    m_aliveScanStartIpEdit->setEnabled(false); m_aliveScanEndIpEdit->setEnabled(false); m_aliveScanTimeoutSpin->setEnabled(false);
    // 扫描期间起止框锁定，按网卡填入的下拉与按钮一并锁定。
    setAliveScanAdapterControlsEnabled(m_aliveScanAdapterCombo, m_aliveScanFillButton, false);
    m_aliveScanTable->setRowCount(0);
    // 总量已知：进度行显示“已探测/总数”，超过约 400ms 才出现。
    m_aliveScanProgressStrip->start(QStringLiteral("正在探测存活主机"), static_cast<qint64>(hostCount));
    m_aliveScanStatusLabel->setText(QString("状态：正在扫描 %1 个主机").arg(hostCount));
    m_startAliveScanButton->setEnabled(false);
    m_stopAliveScanButton->setEnabled(true);

    if (m_aliveScanProgressPid == 0)
    {
        m_aliveScanProgressPid = kPro.addReusable(this, "网络", "存活主机扫描");
    }
    // 任务卡片沿用已有的真实百分比：开始时为 0，随探测进度更新。
    kPro.set(m_aliveScanProgressPid, "开始ICMP探测", 0, 0.0f);

    m_aliveScanRunning.store(true);
    m_aliveScanCancel.store(false);
    const std::shared_ptr<AliveScanTaskState> taskState = m_aliveScanTaskState;
    taskState->cancelRequested.store(false);
    if (!m_aliveScanDispatcher) m_aliveScanDispatcher = std::make_shared<ks::ui::AsyncUiDispatcher>(this);
    const auto dispatcher = m_aliveScanDispatcher;

    {
        kLogEvent event;
        info << event
            << "[NetworkDock] 开始存活主机扫描, startIp="
            << formatIpv4HostOrder(startIpHostOrder).toStdString()
            << ", endIp="
            << formatIpv4HostOrder(endIpHostOrder).toStdString()
            << ", hostCount="
            << hostCount
            << ", timeoutMs="
            << timeoutMs
            << eol;
    }

    QPointer<NetworkDock> guardThis(this);
    auto* scanTask = QRunnable::create([guardThis, dispatcher, taskState, startIpHostOrder, endIpHostOrder, timeoutMs]()
        {
            const std::uint64_t totalCount =
                static_cast<std::uint64_t>(endIpHostOrder) - startIpHostOrder + 1;
            std::atomic<std::uint64_t> nextIpHostOrder{ startIpHostOrder };
            std::atomic<std::uint64_t> finishedCount{ 0 };
            std::atomic<std::uint64_t> aliveCount{ 0 };
            std::atomic<std::uint32_t> icmpHandleFailCount{ 0 };

            unsigned int workerCount = std::thread::hardware_concurrency();
            if (workerCount == 0)
            {
                workerCount = 8;
            }
            workerCount = std::clamp(workerCount, 2u, 32u);

            std::vector<std::thread> workers;
            workers.reserve(workerCount);
            for (unsigned int workerIndex = 0; workerIndex < workerCount; ++workerIndex)
            {
                workers.emplace_back([guardThis,
                    dispatcher, taskState,
                    endIpHostOrder,
                    timeoutMs,
                    totalCount,
                    &nextIpHostOrder,
                    &finishedCount,
                    &aliveCount,
                    &icmpHandleFailCount]()
                    {
                        HANDLE icmpHandle = IcmpCreateFile();
                        if (icmpHandle == INVALID_HANDLE_VALUE)
                        {
                            ++icmpHandleFailCount;
                            return;
                        }

                        char sendData[] = "KSWORD";
                        while (true)
                        {
                            if (taskState->cancelRequested.load())
                            {
                                break;
                            }

                            const std::uint64_t currentIpTicket = nextIpHostOrder.fetch_add(1);
                            if (currentIpTicket > endIpHostOrder)
                            {
                                break;
                            }
                            const std::uint32_t currentIpHostOrder = static_cast<std::uint32_t>(currentIpTicket);

                            std::uint8_t replyBuffer[sizeof(ICMP_ECHO_REPLY) + 64] = {};
                            const DWORD replyCount = IcmpSendEcho(
                                icmpHandle,
                                htonl(currentIpHostOrder),
                                sendData,
                                static_cast<WORD>(sizeof(sendData)),
                                nullptr,
                                replyBuffer,
                                static_cast<DWORD>(sizeof(replyBuffer)),
                                static_cast<DWORD>(timeoutMs));

                            bool alive = false;
                            std::uint32_t rttMs = 0;
                            QString detailText = QStringLiteral("Timeout");
                            if (replyCount > 0)
                            {
                                const auto* echoReply = reinterpret_cast<const ICMP_ECHO_REPLY*>(replyBuffer);
                                alive = (echoReply->Status == IP_SUCCESS);
                                rttMs = echoReply->RoundTripTime;
                                detailText = toQString(ks::network::FormatIcmpEchoDetail(
                                    alive,
                                    echoReply->Status,
                                    echoReply->Options.Ttl));
                            }

                            const std::uint64_t doneCount = finishedCount.fetch_add(1) + 1;
                            const std::uint64_t aliveNow = alive
                                ? (aliveCount.fetch_add(1) + 1)
                                : aliveCount.load();
                            const QString ipText = toQString(ks::network::FormatIpv4HostOrder(currentIpHostOrder));
                            dispatcher->post(
                                [guardThis, taskState, ipText, alive, rttMs, detailText, doneCount, totalCount, aliveNow]()
                                {
                                    if (guardThis == nullptr || taskState->cancelRequested.load())
                                    {
                                        return;
                                    }
                                    // 结果列表只展示存活主机，Down 主机不入表。
                                    if (alive)
                                    {
                                        guardThis->appendAliveHostRow(ipText, true, rttMs, detailText);
                                    }
                                    const int progressValue = ks::network::CalculateIntegerProgressPercent(doneCount, totalCount);
                                    // 进度行写入真实“已探测/总数”；扫描已结束时进度行不再接受迟到更新。
                                    guardThis->m_aliveScanProgressStrip->setProgress(
                                        static_cast<qint64>(doneCount),
                                        static_cast<qint64>(totalCount));
                                    guardThis->m_aliveScanStatusLabel->setText(
                                        QString("状态：扫描中 %1/%2，存活 %3")
                                        .arg(doneCount)
                                        .arg(totalCount)
                                        .arg(aliveNow));
                                    kPro.set(guardThis->m_aliveScanProgressPid, "ICMP探测中", 0, static_cast<float>(progressValue));
                                });
                        }

                        IcmpCloseHandle(icmpHandle);
                    });
            }

            for (std::thread& workerThread : workers)
            {
                if (workerThread.joinable())
                {
                    workerThread.join();
                }
            }

            const std::uint64_t finishedCountValue = finishedCount.load();
            const std::uint64_t aliveCountValue = aliveCount.load();
            const std::uint32_t icmpHandleFailCountValue = icmpHandleFailCount.load();

            dispatcher->post(
                [guardThis, taskState, totalCount, finishedCountValue, aliveCountValue, icmpHandleFailCountValue, workerCount]()
                {
                    if (guardThis == nullptr)
                    {
                        return;
                    }
                    guardThis->m_aliveScanRunning.store(false);
                    guardThis->m_startAliveScanButton->setEnabled(true);
                    guardThis->m_stopAliveScanButton->setEnabled(false);
                    guardThis->m_aliveScanStartIpEdit->setEnabled(true);
                    guardThis->m_aliveScanEndIpEdit->setEnabled(true);
                    guardThis->m_aliveScanTimeoutSpin->setEnabled(true);
                    // 扫描结束后恢复网卡下拉与“填入”按钮；没读到网卡时仍保持不可用。
                    setAliveScanAdapterControlsEnabled(
                        guardThis->m_aliveScanAdapterCombo,
                        guardThis->m_aliveScanFillButton,
                        true);
                    guardThis->updateAliveScanSource();
                    const bool canceled = taskState->cancelRequested.load() || guardThis->m_aliveScanCancel.load();
                    const int progressValue = ks::network::CalculateIntegerProgressPercent(
                        finishedCountValue,
                        totalCount);
                    // 扫描结束（完成、停止或句柄创建失败）：收起进度行，结果与计数保留在状态文字里。
                    guardThis->m_aliveScanProgressStrip->finish();

                    QString statusText;
                    if (icmpHandleFailCountValue >= workerCount)
                    {
                        statusText = QStringLiteral("状态：ICMP句柄创建失败，扫描未执行");
                    }
                    else if (canceled)
                    {
                        statusText = ks::i18n::sourceText(QStringLiteral("状态：已停止，已探测 %1/%2；已发现 %3，当前显示 %4。以下为部分结果。"))
                            .arg(finishedCountValue)
                            .arg(totalCount)
                            .arg(aliveCountValue).arg(guardThis->m_aliveScanTable->rowCount());
                    }
                    else
                    {
                        statusText = QString("状态：扫描完成，存活 %1 台").arg(aliveCountValue);
                    }
                    guardThis->m_aliveScanStatusLabel->setText(statusText);
                    kPro.set(
                        guardThis->m_aliveScanProgressPid,
                        canceled ? "ICMP扫描已停止" : "ICMP扫描完成",
                        0,
                        canceled ? static_cast<float>(progressValue) : 100.0f);

                    kLogEvent event;
                    info << event
                        << "[NetworkDock] 存活主机扫描结束, resultRowCount="
                        << guardThis->m_aliveScanTable->rowCount()
                        << ", finished="
                        << finishedCountValue
                        << ", total="
                        << totalCount
                        << ", alive="
                        << aliveCountValue
                        << ", icmpHandleFailCount="
                        << icmpHandleFailCountValue
                        << ", canceled="
                        << (canceled ? "true" : "false")
                        << eol;
                });
        });
    QThreadPool::globalInstance()->start(scanTask);
}

void NetworkDock::stopAliveHostScan()
{
    m_aliveScanCancel.store(true);
    m_aliveScanTaskState->cancelRequested.store(true);
    m_aliveScanStatusLabel->setText(QStringLiteral("状态：正在停止扫描..."));

    kLogEvent event;
    info << event
        << "[NetworkDock] 用户请求停止存活主机扫描。"
        << eol;
}

void NetworkDock::cancelAliveHostScan()
{
    m_aliveScanCancel.store(true);
    m_aliveScanTaskState->cancelRequested.store(true);
    m_aliveScanRunning.store(false);
}

void NetworkDock::appendAliveHostRow(
    const QString& ipText,
    const bool alive,
    const std::uint32_t rttMs,
    const QString& detailText)
{
    if (m_aliveScanTable == nullptr)
    {
        return;
    }
    if (!alive)
    {
        // 结果表仅保留 Alive 项，Down/Timeout 不写入列表。
        return;
    }

    const int row = m_aliveScanTable->rowCount();
    m_aliveScanTable->insertRow(row);
    m_aliveScanTable->setItem(row, 0, new QTableWidgetItem(ipText));
    auto* stateItem = new QTableWidgetItem(QStringLiteral("Alive"));
    stateItem->setForeground(KswordTheme::SuccessColor());
    stateItem->setTextAlignment(Qt::AlignCenter);
    m_aliveScanTable->setItem(row, 1, stateItem);
    m_aliveScanTable->setItem(row, 2, new QTableWidgetItem(QString::number(rttMs)));
    m_aliveScanTable->setItem(row, 3, new QTableWidgetItem(detailText));
}


