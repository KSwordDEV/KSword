#include "ServiceDock.Internal.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/TableColumnAutoFit.h"

#include <QTreeWidget>

#include <cwchar>
#include <sddl.h>

using namespace service_dock_detail;

namespace
{
    // parseMultiSzText 作用：解析 Win32 MULTI_SZ 文本到 QStringList。
    QStringList parseMultiSzText(const wchar_t* multiSzPointer)
    {
        QStringList resultList;
        if (multiSzPointer == nullptr)
        {
            return resultList;
        }

        const wchar_t* cursorPointer = multiSzPointer;
        while (*cursorPointer != L'\0')
        {
            const QString itemText = QString::fromWCharArray(cursorPointer).trimmed();
            if (!itemText.isEmpty())
            {
                resultList.push_back(itemText);
            }
            cursorPointer += wcslen(cursorPointer) + 1;
        }
        return resultList;
    }

    // queryConfig2BufferByName reads a variable-size SERVICE_CONFIG_* block via ks::service.
    bool queryConfig2BufferByName(
        const QString& serviceNameText,
        const DWORD infoLevel,
        std::vector<std::uint8_t>* dataBufferOut)
    {
        if (dataBufferOut == nullptr || serviceNameText.trimmed().isEmpty())
        {
            return false;
        }

        // UI passes only the service name and requested info level; ks::service owns SCM handles.
        return ks::service::QueryServiceConfig2Raw(
            serviceNameText.trimmed().toStdWString(),
            static_cast<std::uint32_t>(infoLevel),
            dataBufferOut);
    }

    // queryServicePermissionVisible checks OpenService access through ks::service.
    bool queryServicePermissionVisible(const QString& serviceNameText, const DWORD desiredAccess)
    {
        return ks::service::CanOpenServiceWithAccess(
            serviceNameText.trimmed().toStdWString(),
            static_cast<std::uint32_t>(desiredAccess));
    }

    // scActionTypeToText 作用：把失败动作类型值转成可读文本。
    QString scActionTypeToText(const SC_ACTION_TYPE actionTypeValue)
    {
        switch (actionTypeValue)
        {
        case SC_ACTION_NONE:
            return QStringLiteral("无动作");
        case SC_ACTION_RESTART:
            return QStringLiteral("重启服务");
        case SC_ACTION_REBOOT:
            return QStringLiteral("重启系统");
        case SC_ACTION_RUN_COMMAND:
            return QStringLiteral("执行命令");
        default:
            return QStringLiteral("未知");
        }
    }

    // triggerTypeToText 作用：把触发器类型值转换为友好文本。
    QString triggerTypeToText(const DWORD triggerTypeValue)
    {
        switch (triggerTypeValue)
        {
        case SERVICE_TRIGGER_TYPE_DEVICE_INTERFACE_ARRIVAL:
            return QStringLiteral("设备接口到达");
        case SERVICE_TRIGGER_TYPE_IP_ADDRESS_AVAILABILITY:
            return QStringLiteral("IP 地址可用性变化");
        case SERVICE_TRIGGER_TYPE_DOMAIN_JOIN:
            return QStringLiteral("域加入/退出");
        case SERVICE_TRIGGER_TYPE_FIREWALL_PORT_EVENT:
            return QStringLiteral("防火墙端口事件");
        case SERVICE_TRIGGER_TYPE_GROUP_POLICY:
            return QStringLiteral("组策略变更");
        case SERVICE_TRIGGER_TYPE_NETWORK_ENDPOINT:
            return QStringLiteral("网络端点");
        case SERVICE_TRIGGER_TYPE_CUSTOM_SYSTEM_STATE_CHANGE:
            return QStringLiteral("自定义系统状态变化");
        case SERVICE_TRIGGER_TYPE_CUSTOM:
            return QStringLiteral("自定义触发器");
        default:
            return QStringLiteral("未知类型");
        }
    }

    // triggerActionToText 作用：把触发器动作值转换为友好文本。
    QString triggerActionToText(const DWORD triggerActionValue)
    {
        switch (triggerActionValue)
        {
        case SERVICE_TRIGGER_ACTION_SERVICE_START:
            return QStringLiteral("启动服务");
        case SERVICE_TRIGGER_ACTION_SERVICE_STOP:
            return QStringLiteral("停止服务");
        default:
            return QStringLiteral("未知动作");
        }
    }

    // guidToText 作用：把 GUID 转成标准字符串。
    QString guidToText(const GUID& guidValue)
    {
        wchar_t guidBuffer[64] = {};
        const int guidBufferCount = static_cast<int>(sizeof(guidBuffer) / sizeof(guidBuffer[0]));
        if (::StringFromGUID2(guidValue, guidBuffer, guidBufferCount) <= 0)
        {
            return QStringLiteral("<invalid-guid>");
        }
        return QString::fromWCharArray(guidBuffer);
    }

}

QString ServiceDock::queryServiceDllPathByName(const QString& serviceNameText) const
{
    const QString normalizedServiceNameText = serviceNameText.trimmed();
    if (normalizedServiceNameText.isEmpty())
    {
        return QString();
    }

    const QString registryPathText = QStringLiteral(
        "SYSTEM\\CurrentControlSet\\Services\\%1\\Parameters").arg(normalizedServiceNameText);
    HKEY openedKey = nullptr;
    const LONG openResult = ::RegOpenKeyExW(
        HKEY_LOCAL_MACHINE,
        reinterpret_cast<LPCWSTR>(registryPathText.utf16()),
        0,
        KEY_READ,
        &openedKey);
    if (openResult != ERROR_SUCCESS || openedKey == nullptr)
    {
        return QString();
    }

    DWORD valueType = 0;
    DWORD requiredBytes = 0;
    LONG queryResult = ::RegQueryValueExW(openedKey, L"ServiceDll", nullptr, &valueType, nullptr, &requiredBytes);
    if (queryResult != ERROR_SUCCESS || requiredBytes == 0 || (valueType != REG_EXPAND_SZ && valueType != REG_SZ))
    {
        ::RegCloseKey(openedKey);
        return QString();
    }

    std::vector<wchar_t> valueBuffer((requiredBytes / sizeof(wchar_t)) + 2, L'\0');
    queryResult = ::RegQueryValueExW(
        openedKey,
        L"ServiceDll",
        nullptr,
        &valueType,
        reinterpret_cast<LPBYTE>(valueBuffer.data()),
        &requiredBytes);
    ::RegCloseKey(openedKey);
    if (queryResult != ERROR_SUCCESS)
    {
        return QString();
    }

    QString rawPathText = QString::fromWCharArray(valueBuffer.data()).trimmed();
    if (rawPathText.isEmpty())
    {
        return QString();
    }

    wchar_t expandedPathBuffer[MAX_PATH * 4] = {};
    const DWORD expandedPathBufferCount =
        static_cast<DWORD>(sizeof(expandedPathBuffer) / sizeof(expandedPathBuffer[0]));
    const DWORD expandedLength = ::ExpandEnvironmentStringsW(
        reinterpret_cast<LPCWSTR>(rawPathText.utf16()),
        expandedPathBuffer,
        expandedPathBufferCount);
    if (expandedLength > 0 && expandedLength < expandedPathBufferCount)
    {
        rawPathText = QString::fromWCharArray(expandedPathBuffer).trimmed();
    }
    return QDir::toNativeSeparators(rawPathText);
}

bool ServiceDock::isServiceFilePresent(const QString& filePathText) const
{
    const QFileInfo fileInfo(filePathText.trimmed());
    return fileInfo.exists() && fileInfo.isFile();
}





ks::ui::FieldDocument ServiceDock::buildDependencyDetailText(const ServiceEntry& entry, const QHash<QString, DWORD>& states, const std::function<bool()>& shouldStop, ServiceDependencyLinks* linksOut)
{
    QStringList forwardServiceList;
    QStringList forwardGroupList;

    if (shouldStop()) return {};
    ks::service::ServiceConfig config;
    std::string configError;
    const bool configOk = ks::service::QueryServiceConfig(entry.serviceNameText.toStdWString(), &config, nullptr, &configError);
    if (configOk &&
        !config.dependenciesMultiSz.empty())
    {
        const QStringList rawDependencyList = parseMultiSzText(config.dependenciesMultiSz.c_str());
        for (const QString& dependencyText : rawDependencyList)
        {
            if (dependencyText.startsWith('+'))
            {
                forwardGroupList.push_back(dependencyText.mid(1));
            }
            else
            {
                forwardServiceList.push_back(dependencyText);
            }
        }
    }

    if (shouldStop()) return {};
    QStringList reverseServiceList;
    std::vector<std::wstring> reverseNames;
    std::string reverseError;
    const bool reverseOk = ks::service::QueryDependentServiceNames(
        entry.serviceNameText.toStdWString(), SERVICE_STATE_ALL, &reverseNames, &reverseError);
    if (reverseOk)
    {
        for (const std::wstring& reverseName : reverseNames)
        {
            reverseServiceList.push_back(QString::fromStdWString(reverseName));
        }
    }

    ks::ui::FieldDocument detailLineList;
    detailLineList.section(QStringLiteral("依存关系"));
    detailLineList.field(QStringLiteral("当前服务"), QStringLiteral("%1").arg(entry.serviceNameText));
    if (!configOk) detailLineList.field(QStringLiteral("正向依赖"), QString::fromUtf8(configError.c_str()));
    else if (forwardServiceList.isEmpty() && forwardGroupList.isEmpty())
    {
        detailLineList.field(QStringLiteral("正向依赖"), QStringLiteral("无"), true);
    }
    else
    {
        for (const QString& serviceDependencyText : forwardServiceList)
        {
            const QString runningMarkText =
                (states.value(serviceDependencyText.toCaseFolded(), 0) == SERVICE_RUNNING)
                ? QStringLiteral("运行中")
                : QStringLiteral("未运行/缺失");
            detailLineList.field(QStringLiteral("依赖服务"), QStringLiteral("%1 [%2]").arg(QStringLiteral("%1").arg(serviceDependencyText)).arg(QStringLiteral("%1").arg(runningMarkText)));
        }
        for (const QString& groupDependencyText : forwardGroupList)
        {
            detailLineList.field(QStringLiteral("依赖组"), QStringLiteral("%1").arg(groupDependencyText));
        }
    }
    if (!reverseOk) detailLineList.field(QStringLiteral("反向依赖"), QString::fromUtf8(reverseError.c_str()));
    else if (reverseServiceList.isEmpty())
    {
        detailLineList.field(QStringLiteral("反向依赖"), QStringLiteral("无"), true);
    }
    else
    {
        for (const QString& reverseServiceText : reverseServiceList)
        {
            detailLineList.field(QStringLiteral("被依赖"), QStringLiteral("%1").arg(reverseServiceText));
        }
    }
    detailLineList.field(QStringLiteral("正向依赖数量"), QStringLiteral("%1").arg(forwardServiceList.size() + forwardGroupList.size()));
    detailLineList.field(QStringLiteral("反向依赖数量"), QStringLiteral("%1").arg(reverseServiceList.size()));

    // 同一次查询的名单顺带交给依存页“转到”列表，不再额外访问 SCM。
    if (linksOut != nullptr)
    {
        ServiceDependencyLinks links; // links：本次查询带出的相关项，最后整体写回调用方。
        links.forwardOk = configOk;
        links.reverseOk = reverseOk;

        // 先放当前服务依赖的单个服务。
        for (const QString& serviceDependencyText : forwardServiceList)
        {
            ServiceDependencyLink link; // link：一个被当前服务依赖的服务。
            link.nameText = serviceDependencyText;
            links.items.push_back(link);
        }

        // 再放服务组：组名已去掉前导 +，界面上标明是服务组且不能转到。
        for (const QString& groupDependencyText : forwardGroupList)
        {
            ServiceDependencyLink link; // link：一个被当前服务依赖的服务组。
            link.nameText = groupDependencyText;
            link.group = true;
            links.items.push_back(link);
        }

        // 最后放依赖当前服务的服务（反向依赖）。
        for (const QString& reverseServiceText : reverseServiceList)
        {
            ServiceDependencyLink link; // link：一个依赖当前服务的服务。
            link.nameText = reverseServiceText;
            link.reverse = true;
            links.items.push_back(link);
        }
        *linksOut = std::move(links);
    }
    return detailLineList;
}

void ServiceDock::clearDependencyJumpList(const QString& statusText)
{
    if (m_dependencyJumpTree == nullptr || m_dependencyJumpStatusLabel == nullptr)
    {
        return;
    }

    // 清空旧名单时屏蔽选择信号，状态在下面统一刷新一次。
    {
        const QSignalBlocker treeBlocker(m_dependencyJumpTree);
        m_dependencyJumpTree->clear();
    }

    // 没有可选项时，下方说明就是调用方给出的状态（未选择服务/读取中/读取失败）。
    m_dependencyJumpIdleText = statusText;
    fitDependencyJumpListHeight();
    updateDependencyJumpState();
}

void ServiceDock::populateDependencyJumpList(const ServiceDependencyLinks& links)
{
    if (m_dependencyJumpTree == nullptr)
    {
        return;
    }

    // 方向列文字：说明这一行与当前服务的关系。
    const QString forwardText = ks::i18n::sourceText(QStringLiteral("依赖的服务"));
    const QString forwardGroupText = ks::i18n::sourceText(QStringLiteral("依赖的服务组"));
    const QString reverseText = ks::i18n::sourceText(QStringLiteral("依赖此服务"));
    const QString groupStateText = ks::i18n::sourceText(QStringLiteral("服务组，不能转到"));
    const QString missingStateText = ks::i18n::sourceText(QStringLiteral("服务列表中没有"));

    {
        const QSignalBlocker treeBlocker(m_dependencyJumpTree);
        m_dependencyJumpTree->clear();
        for (const ServiceDependencyLink& link : links.items)
        {
            // 类别在建表时冻结：服务组和服务列表中找不到的服务都不能转到。
            const int serviceIndex = link.group ? -1 : findServiceIndexByName(link.nameText);
            const bool serviceFound = serviceIndex >= 0 && serviceIndex < static_cast<int>(m_serviceList.size());
            int kindValue = DependencyJumpService; // kindValue：这一行的类别，写入列表项数据。
            QString stateText;                     // stateText：状态列文字。
            QString nameToolTipText = link.nameText; // nameToolTipText：名称列悬停文字，服务存在时附上显示名。
            if (link.group)
            {
                kindValue = DependencyJumpGroup;
                stateText = groupStateText;
            }
            else if (!serviceFound)
            {
                kindValue = DependencyJumpMissing;
                stateText = missingStateText;
            }
            else
            {
                const ServiceEntry& targetEntry = m_serviceList[static_cast<std::size_t>(serviceIndex)];
                stateText = targetEntry.stateText;
                nameToolTipText = QStringLiteral("%1\n%2").arg(targetEntry.serviceNameText, targetEntry.displayNameText);
            }

            // 生成列表行：方向 / 名称 / 状态，名称与类别同时冻结在第 0 列的数据角色上。
            auto* jumpItem = new QTreeWidgetItem(m_dependencyJumpTree);
            jumpItem->setText(0, link.group ? forwardGroupText : (link.reverse ? reverseText : forwardText));
            jumpItem->setText(1, link.nameText);
            jumpItem->setText(2, stateText);
            jumpItem->setToolTip(1, nameToolTipText);
            jumpItem->setToolTip(2, stateText);
            jumpItem->setData(0, kDependencyNameRole, link.nameText);
            jumpItem->setData(0, kDependencyKindRole, kindValue);
        }
    }

    // 没有选中项时的说明：区分“读取不完整”“没有相关项”“可以选择转到”三种情况。
    if (!links.forwardOk || !links.reverseOk)
    {
        m_dependencyJumpIdleText = ks::i18n::sourceText(QStringLiteral("部分依存关系没有读出来，列表可能不完整，原因见上方。"));
    }
    else if (links.items.empty())
    {
        m_dependencyJumpIdleText = ks::i18n::sourceText(QStringLiteral("此服务没有依赖项，也没有被其他服务依赖。"));
    }
    else
    {
        m_dependencyJumpIdleText = ks::i18n::sourceText(QStringLiteral("双击一项，或选中后点右侧箭头按钮，在服务列表中定位到该服务。"));
    }

    fitDependencyJumpListHeight();
    ks::ui::RequestTableColumnAutoFit(m_dependencyJumpTree);
    updateDependencyJumpState();
}

void ServiceDock::updateDependencyJumpState()
{
    if (m_dependencyJumpTree == nullptr || m_dependencyJumpButton == nullptr || m_dependencyJumpStatusLabel == nullptr)
    {
        return;
    }

    // 只认“当前且已选中”的项；键盘焦点进入时 Qt 可能只设置当前项而不选中。
    QTreeWidgetItem* currentItem = m_dependencyJumpTree->currentItem();
    if (currentItem == nullptr || !currentItem->isSelected())
    {
        m_dependencyJumpButton->setEnabled(false);
        m_dependencyJumpButton->setToolTip(ks::i18n::sourceText(QStringLiteral("先在列表中选中一个服务")));
        m_dependencyJumpStatusLabel->setText(m_dependencyJumpIdleText);
        return;
    }

    // 按冻结的类别给出不能转到的原因；能转到时原因为空。
    const QString nameText = currentItem->data(0, kDependencyNameRole).toString();
    const int kindValue = currentItem->data(0, kDependencyKindRole).toInt();
    QString reasonText; // reasonText：不能转到的原因，同时用作按钮悬停说明和下方说明。
    if (kindValue == DependencyJumpGroup)
    {
        reasonText = ks::i18n::sourceText(QStringLiteral("%1 是服务组，包含多个服务，不能直接转到。")).arg(nameText);
    }
    else if (kindValue == DependencyJumpMissing)
    {
        reasonText = ks::i18n::sourceText(QStringLiteral("服务列表中没有 %1，它可能已被删除或尚未安装。刷新服务列表后再试。")).arg(nameText);
    }

    const bool canJump = reasonText.isEmpty();
    m_dependencyJumpButton->setEnabled(canJump);
    m_dependencyJumpButton->setToolTip(canJump
        ? ks::i18n::sourceText(QStringLiteral("在服务列表中定位到选中的服务"))
        : reasonText);
    m_dependencyJumpStatusLabel->setText(canJump
        ? ks::i18n::sourceText(QStringLiteral("双击或点右侧箭头按钮，在服务列表中定位到 %1。")).arg(nameText)
        : reasonText);
}

void ServiceDock::jumpToDependencyTarget(const QString& nameText, const int kindValue)
{
    const QString targetName = nameText.trimmed();
    if (targetName.isEmpty() || kindValue != DependencyJumpService || m_dependencyJumpStatusLabel == nullptr)
    {
        // 服务组或列表中没有的服务不能转到，原因已经显示在列表下方。
        updateDependencyJumpState();
        return;
    }

    // 目标被当前筛选条件隐藏时直接说明，不去改用户的筛选。
    const int targetIndex = findServiceIndexByName(targetName);
    if (targetIndex >= 0
        && targetIndex < static_cast<int>(m_serviceList.size())
        && !entryMatchesCurrentFilter(m_serviceList[static_cast<std::size_t>(targetIndex)]))
    {
        m_dependencyJumpStatusLabel->setText(
            ks::i18n::sourceText(QStringLiteral("%1 被当前筛选条件隐藏。清除筛选后再转到。")).arg(targetName));
        return;
    }

    // sourceServiceName：跳转前选中的服务，只用于日志。
    const QString sourceServiceName = selectedServiceName();
    focusServiceByName(targetName);
    if (QString::compare(selectedServiceName(), targetName, Qt::CaseInsensitive) == 0)
    {
        // 选中行已切换；依存页随新服务重新读取，列表会换成新服务的相关项。
        kLogEvent jumpEvent;
        info << jumpEvent
            << "[ServiceDock] 依存页转到服务, from="
            << sourceServiceName.toStdString()
            << ", to="
            << targetName.toStdString()
            << eol;
        return;
    }

    // 刷新进行中：focusServiceByName 已记下待定位的服务，刷新完成后会自动选中。
    if (m_refreshInProgress)
    {
        m_dependencyJumpStatusLabel->setText(
            ks::i18n::sourceText(QStringLiteral("服务列表正在刷新，完成后会自动定位到 %1。")).arg(targetName));
        return;
    }

    // 其余情况没能定位：撤销待定位请求，避免之后突然跳走，并说明可以怎么做。
    m_pendingFocusServiceName.clear();
    m_dependencyJumpStatusLabel->setText(
        ks::i18n::sourceText(QStringLiteral("没能在服务列表中定位到 %1。刷新服务列表后再试。")).arg(targetName));
}

void ServiceDock::fitDependencyJumpListHeight()
{
    if (m_dependencyJumpTree == nullptr)
    {
        return;
    }

    // rowHeight：单行高度；有行时取真实行高，空表时按字体估算。
    const int itemCount = m_dependencyJumpTree->topLevelItemCount();
    int rowHeight = itemCount > 0 ? m_dependencyJumpTree->sizeHintForRow(0) : 0;
    if (rowHeight <= 0)
    {
        rowHeight = m_dependencyJumpTree->fontMetrics().height() + 8;
    }

    // headerHeight / frameHeight：表头与边框占用的高度，一并计入固定高度。
    const QHeaderView* headerView = m_dependencyJumpTree->header();
    const int headerHeight = (headerView != nullptr && !headerView->isHidden()) ? headerView->sizeHint().height() : 0;
    const int frameHeight = m_dependencyJumpTree->frameWidth() * 2;

    // visibleRows：显示 2~6 行，条目更多时列表内部滚动。
    const int visibleRows = std::clamp(itemCount, 2, 6);
    m_dependencyJumpTree->setFixedHeight(headerHeight + rowHeight * visibleRows + frameHeight);
}





ks::ui::FieldDocument ServiceDock::buildTriggerDetailText(const ServiceEntry& entry, const std::function<bool()>& shouldStop)
{
    ks::ui::FieldDocument detailLineList;
    std::vector<std::uint8_t> triggerBuffer;
    if (shouldStop()) return {};
    if (!queryConfig2BufferByName(entry.serviceNameText, SERVICE_CONFIG_TRIGGER_INFO, &triggerBuffer))
    {
        return ks::ui::FieldDocument{}.note(QStringLiteral("触发器：未配置或当前系统不支持读取"));
    }

    const SERVICE_TRIGGER_INFO* triggerInfoPointer =
        reinterpret_cast<const SERVICE_TRIGGER_INFO*>(triggerBuffer.data());
    detailLineList.field(QStringLiteral("触发器数量"), QStringLiteral("%1").arg(triggerInfoPointer->cTriggers));
    for (DWORD triggerIndex = 0; triggerIndex < triggerInfoPointer->cTriggers; ++triggerIndex)
    {
        const SERVICE_TRIGGER& triggerItem = triggerInfoPointer->pTriggers[triggerIndex];
        detailLineList.section(QStringLiteral("Trigger"));
        detailLineList.field(QStringLiteral("Index"), QString::number(triggerIndex + 1));
        detailLineList.field(QStringLiteral("类型"), QStringLiteral("%1 (%2)").arg(QStringLiteral("%1").arg(triggerTypeToText(triggerItem.dwTriggerType))).arg(QStringLiteral("%1").arg(triggerItem.dwTriggerType)));
        detailLineList.field(QStringLiteral("动作"), QStringLiteral("%1 (%2)").arg(QStringLiteral("%1").arg(triggerActionToText(triggerItem.dwAction))).arg(QStringLiteral("%1").arg(triggerItem.dwAction)));
        detailLineList.field(QStringLiteral("子类型GUID"), QStringLiteral("%1").arg((triggerItem.pTriggerSubtype != nullptr)
                ? guidToText(*triggerItem.pTriggerSubtype)
                : QStringLiteral("未提供")));
        detailLineList.field(QStringLiteral("数据项数量"), QStringLiteral("%1").arg(triggerItem.cDataItems));

        for (DWORD dataIndex = 0; dataIndex < triggerItem.cDataItems; ++dataIndex)
        {
            const SERVICE_TRIGGER_SPECIFIC_DATA_ITEM& dataItem = triggerItem.pDataItems[dataIndex];
            QString dataPreviewText;
            if (dataItem.cbData == 0 || dataItem.pData == nullptr)
            {
                dataPreviewText = QStringLiteral("空数据");
            }
            else if (dataItem.dwDataType == SERVICE_TRIGGER_DATA_TYPE_STRING
                || dataItem.dwDataType == SERVICE_TRIGGER_DATA_TYPE_LEVEL
                || dataItem.dwDataType == SERVICE_TRIGGER_DATA_TYPE_KEYWORD_ANY
                || dataItem.dwDataType == SERVICE_TRIGGER_DATA_TYPE_KEYWORD_ALL)
            {
                dataPreviewText = QString::fromWCharArray(reinterpret_cast<const wchar_t*>(dataItem.pData));
            }
            else
            {
                QByteArray rawBytes(reinterpret_cast<const char*>(dataItem.pData), static_cast<int>(dataItem.cbData));
                dataPreviewText = QString::fromLatin1(rawBytes.toHex(' '));
            }
            detailLineList.section(QStringLiteral("Data item"));
            detailLineList.field(QStringLiteral("Index"), QString::number(dataIndex));
            detailLineList.field(QStringLiteral("Type"), QString::number(dataItem.dwDataType));
            detailLineList.field(QStringLiteral("Size"), QString::number(dataItem.cbData));
            detailLineList.field(QStringLiteral("Value"), dataPreviewText);
        }
    }

    return detailLineList;
}


ks::ui::FieldDocument ServiceDock::buildSecurityDetailText(const ServiceEntry& entry, const std::function<bool()>& shouldStop)
{
    ks::ui::FieldDocument detailLineList;

    if (shouldStop()) return {};
    std::vector<std::uint8_t> sidTypeBuffer;
    if (queryConfig2BufferByName(entry.serviceNameText, SERVICE_CONFIG_SERVICE_SID_INFO, &sidTypeBuffer))
    {
        const SERVICE_SID_INFO* sidInfoPointer = reinterpret_cast<const SERVICE_SID_INFO*>(sidTypeBuffer.data());
        detailLineList.field(QStringLiteral("ServiceSidType"), QStringLiteral("%1").arg(sidInfoPointer->dwServiceSidType));
    }

    if (shouldStop()) return {};
    std::vector<std::uint8_t> privilegeBuffer;
    if (queryConfig2BufferByName(entry.serviceNameText, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO, &privilegeBuffer))
    {
        const SERVICE_REQUIRED_PRIVILEGES_INFOW* privilegeInfoPointer =
            reinterpret_cast<const SERVICE_REQUIRED_PRIVILEGES_INFOW*>(privilegeBuffer.data());
        const QStringList privilegeList = parseMultiSzText(privilegeInfoPointer->pmszRequiredPrivileges);
        detailLineList.field(QStringLiteral("RequiredPrivileges"), privilegeList.isEmpty()
            ? QStringLiteral("未声明") : privilegeList.join(QStringLiteral(", ")), privilegeList.isEmpty());
    }

    if (shouldStop()) return {};
    std::vector<std::uint8_t> launchProtectedBuffer;
    if (queryConfig2BufferByName(entry.serviceNameText, SERVICE_CONFIG_LAUNCH_PROTECTED, &launchProtectedBuffer))
    {
        const SERVICE_LAUNCH_PROTECTED_INFO* launchProtectedPointer =
            reinterpret_cast<const SERVICE_LAUNCH_PROTECTED_INFO*>(launchProtectedBuffer.data());
        detailLineList.field(QStringLiteral("LaunchProtected"), QStringLiteral("%1").arg(launchProtectedPointer->dwLaunchProtected));
    }

    if (shouldStop()) return {};
    std::wstring sddlText;
    if (ks::service::QueryServiceSecuritySddl(
        entry.serviceNameText.toStdWString(),
        DACL_SECURITY_INFORMATION,
        &sddlText))
    {
        detailLineList.field(QStringLiteral("SDDL"), QStringLiteral("%1").arg(QString::fromStdWString(sddlText)));
    }

    detailLineList.section(QStringLiteral("权限可见化"));
    if (shouldStop()) return {};
    detailLineList.field(QStringLiteral("Start"), queryServicePermissionVisible(entry.serviceNameText, SERVICE_START) ? QStringLiteral("可用") : QStringLiteral("不可用"), true);
    if (shouldStop()) return {};
    detailLineList.field(QStringLiteral("Stop"), queryServicePermissionVisible(entry.serviceNameText, SERVICE_STOP) ? QStringLiteral("可用") : QStringLiteral("不可用"), true);
    if (shouldStop()) return {};
    detailLineList.field(QStringLiteral("ChangeConfig"), queryServicePermissionVisible(entry.serviceNameText, SERVICE_CHANGE_CONFIG) ? QStringLiteral("可用") : QStringLiteral("不可用"), true);
    if (shouldStop()) return {};
    detailLineList.field(QStringLiteral("Delete"), queryServicePermissionVisible(entry.serviceNameText, DELETE) ? QStringLiteral("可用") : QStringLiteral("不可用"), true);
    return detailLineList;
}


ks::ui::FieldDocument ServiceDock::buildRiskDetailText(const ServiceEntry& entry)
{
    ks::ui::FieldDocument detailLineList;
    detailLineList.field(QStringLiteral("风险摘要"), QStringLiteral("%1").arg(entry.riskSummaryText));
    if (entry.riskTagList.isEmpty())
    {
        detailLineList.note(QStringLiteral("未命中风险标签。"));
    }
    else
    {
        for (const QString& riskTagText : entry.riskTagList)
        {
            detailLineList.note(QStringLiteral("- %1").arg(QStringLiteral("%1").arg(riskTagText)));
        }
    }
    return detailLineList;
}

ks::ui::FieldDocument ServiceDock::buildExportDetailText(const ServiceEntry& entry, const int visibleCount)
{
    ks::ui::FieldDocument detailLineList;
    detailLineList.field(QStringLiteral("当前服务"), QStringLiteral("%1").arg(entry.serviceNameText));
    detailLineList.field(QStringLiteral("当前可见服务数"), QStringLiteral("%1").arg(visibleCount));
    detailLineList.field(QStringLiteral("导出列表"), QStringLiteral("支持 TSV（当前筛选结果）"), true);
    detailLineList.field(QStringLiteral("导出单服务"), QStringLiteral("支持 JSON（完整配置快照）"), true);
    detailLineList.field(QStringLiteral("刷新策略"), QStringLiteral("支持“刷新当前服务”与“刷新全部服务”分层更新"), true);
    return detailLineList;
}
