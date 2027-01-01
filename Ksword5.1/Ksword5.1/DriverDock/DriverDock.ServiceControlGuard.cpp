#include "DriverDock.Internal.h"

// ============================================================
// DriverDock.ServiceControlGuard.cpp
// 作用：
// 1) 挂载遇到服务未注册（错误 1060）时，从操作页发起的请求可选择“注册并挂载”；
// 2) 挂载失败时按错误码整理成“原因 + 怎么办 + 错误码”的一句话；
// 3) 操作页表单回填（单击、双击服务行或右键“填入驱动操作页”时调用）与按驱动文件名预填服务名；
// 4) 服务列表右键“标准启动 / 标准卸载”的可用性与灰显原因。
// 真正的 SCM 调用仍在 DriverDock.Operation.cpp 中，本文件只负责提示与表单。
// ============================================================

#include "../Framework/DestructiveActionConfirmation.h"

using namespace ksword::driver_dock_internal;

namespace
{
    // stripTrailingSentencePunctuation：
    // - 作用：去掉系统错误消息末尾的句号和空白，拼进提示句子时不出现双句号；
    // - 传入 text：系统错误消息；传出：去掉末尾标点后的文本。
    QString stripTrailingSentencePunctuation(QString text)
    {
        text = text.trimmed();
        while (!text.isEmpty()
            && (text.endsWith(QChar(0x3002)) || text.endsWith(QLatin1Char('.'))))
        {
            text.chop(1);
            text = text.trimmed();
        }
        return text;
    }

    // userFacingServiceErrorDetail：
    // - 作用：从服务层错误文本里取出给用户看的部分；
    // - 处理：服务层格式为“上下文: 错误码: 系统消息”；上下文只是接口名（以 failed 结尾）时丢弃，
    //   其它上下文（例如 KswordARK 服务的管理说明）保留在消息前面；
    // - 传入 errorText：服务层原始错误文本；errorCode：Win32 错误码（0 表示没有系统错误码）；
    // - 传出：去掉接口名后的说明，末尾不带句号。
    QString userFacingServiceErrorDetail(const QString& errorText, const std::uint32_t errorCode)
    {
        // trimmedText：去掉首尾空白的原始错误文本。
        const QString trimmedText = errorText.trimmed();
        if (errorCode == 0U || trimmedText.isEmpty())
        {
            return stripTrailingSentencePunctuation(trimmedText);
        }

        // codeMarker：上下文与系统消息之间的“: 错误码: ”分隔；codeLead：没有上下文时开头的“错误码: ”。
        const QString codeMarker = QStringLiteral(": %1: ").arg(errorCode);
        const QString codeLead = QStringLiteral("%1: ").arg(errorCode);
        // markerIndex：分隔符位置；找不到时按整段文本处理。
        const qsizetype markerIndex = trimmedText.indexOf(codeMarker);
        if (markerIndex < 0)
        {
            if (trimmedText.startsWith(codeLead))
            {
                return stripTrailingSentencePunctuation(trimmedText.mid(codeLead.size()));
            }
            return stripTrailingSentencePunctuation(trimmedText);
        }

        // contextText：分隔符前的上下文；messageText：分隔符后的系统消息。
        const QString contextText = trimmedText.left(markerIndex).trimmed();
        const QString messageText = stripTrailingSentencePunctuation(
            trimmedText.mid(markerIndex + codeMarker.size()));
        // 以 failed 结尾的上下文只是接口名，对用户没有帮助。
        if (contextText.isEmpty() || contextText.endsWith(QStringLiteral(" failed"), Qt::CaseInsensitive))
        {
            return messageText;
        }
        return stripTrailingSentencePunctuation(contextText) + QStringLiteral("; ") + messageText;
    }
}

const DriverDock::DriverServiceRecord* DriverDock::findCachedDriverService(const QString& serviceName) const
{
    // trimmedName：去掉首尾空白的服务名；为空时没有可查的目标。
    const QString trimmedName = serviceName.trimmed();
    if (trimmedName.isEmpty())
    {
        return nullptr;
    }

    // SCM 服务名不区分大小写，缓存查找同样忽略大小写。
    const auto iterator = std::find_if(
        m_driverServiceCache.cbegin(),
        m_driverServiceCache.cend(),
        [&trimmedName](const DriverServiceRecord& record)
        {
            return record.serviceName.compare(trimmedName, Qt::CaseInsensitive) == 0;
        });
    if (iterator == m_driverServiceCache.cend())
    {
        return nullptr;
    }
    return &(*iterator);
}

bool DriverDock::confirmRegisterAndLoadDriverService(const QString& serviceName, const QString& binaryPath)
{
    // startTypeText：将要写入的启动类型（下拉框当前选项名称）。
    const QString startTypeText = m_startTypeCombo != nullptr ? m_startTypeCombo->currentText() : QString();

    // request：询问框的全部文字；这是“注册并挂载”的入口本身（不选就不注册），不提供“不再弹出”。
    ks::ui::DestructiveConfirmRequest request;
    request.windowTitle = ks::i18n::sourceText(QStringLiteral("服务尚未注册"));
    request.headline = ks::i18n::sourceText(QStringLiteral("服务 %1 尚未注册，挂载没有执行。"))
        .arg(serviceName);
    request.actionTitle = ks::i18n::sourceText(QStringLiteral("注册并挂载"));
    request.targetDescription = ks::i18n::sourceText(QStringLiteral("服务 %1\n驱动文件：%2\n启动类型：%3"))
        .arg(serviceName, binaryPath, startTypeText);
    request.riskDescription = ks::i18n::sourceText(QStringLiteral(
        "选“注册并挂载”会用驱动操作页填写的内容新建这个服务并立即挂载；之后可用“删除注册”移除。"));
    return ks::ui::confirmDestructiveAction(this, request);
}

void DriverDock::handleMissingDriverServiceOnLoad(
    const kLogEvent& operationEvent,
    const QString& serviceName,
    const DriverServiceActionOrigin origin)
{
    // failureText：不注册时写进日志的“原因 + 怎么办 + 错误码”。
    const QString failureText = driverServiceLoadFailureText(
        serviceName,
        static_cast<std::uint32_t>(ERROR_SERVICE_DOES_NOT_EXIST),
        QString(),
        origin);

    // 服务列表右键入口：服务刚被删除，表单内容与它无关，只写原因与做法。
    if (origin != DriverServiceActionOrigin::OperatePage
        || m_serviceNameEdit == nullptr
        || m_binaryPathEdit == nullptr)
    {
        appendOperateLogLine(failureText);
        return;
    }

    // 挂载执行期间用户改了服务名：不替用户决定注册哪个服务。
    if (m_serviceNameEdit->text().trimmed().compare(serviceName, Qt::CaseInsensitive) != 0)
    {
        appendOperateLogLine(failureText);
        return;
    }

    // binaryPathText：注册时要写入的驱动文件；为空时没法注册，提示先选文件。
    const QString binaryPathText = trimQuotedText(m_binaryPathEdit->text());
    if (binaryPathText.isEmpty())
    {
        appendOperateLogLine(ks::i18n::sourceText(QStringLiteral(
            "服务 %1 尚未注册，挂载没有执行。先在“驱动文件”里选择 .sys 文件，点“注册/更新”后再挂载（错误 1060）。"))
            .arg(serviceName));
        return;
    }

    // 用户不注册：保留原因与做法，表单保持原样。
    if (!confirmRegisterAndLoadDriverService(serviceName, binaryPathText))
    {
        appendOperateLogLine(failureText);
        return;
    }

    // 用户选择“注册并挂载”：沿用本页现成的注册流程，注册成功后由它接着挂载。
    info << operationEvent
        << ks::i18n::sourceText(QStringLiteral("[DriverDock] 服务未注册，用户选择注册并挂载, service="))
        << serviceName.toStdString()
        << eol;
    appendOperateLogLine(ks::i18n::sourceText(QStringLiteral("服务 %1 尚未注册，开始注册并挂载。"))
        .arg(serviceName));
    registerOrUpdateDriverService(true);
}

QString DriverDock::driverServiceLoadFailureText(
    const QString& serviceName,
    const std::uint32_t errorCode,
    const QString& errorText,
    const DriverServiceActionOrigin origin)
{
    // 常见错误码给出具体原因与做法；句子结构统一为“发生了什么，怎么做（错误 N）”。
    // 按 Win32 惯用写法以 DWORD 分支，ERROR_* 常量与之直接比较。
    switch (static_cast<DWORD>(errorCode))
    {
    case ERROR_SERVICE_DOES_NOT_EXIST:
        // 操作页：服务名是用户填的，多半还没注册；服务列表：刚才还在，说明已被删除。
        if (origin == DriverServiceActionOrigin::ServiceList)
        {
            return ks::i18n::sourceText(QStringLiteral(
                "服务 %1 已不在系统中，挂载没有执行。刷新服务列表后重试（错误 1060）。"))
                .arg(serviceName);
        }
        return ks::i18n::sourceText(QStringLiteral(
            "服务 %1 尚未注册，挂载没有执行。点“注册/更新”注册这个服务后再挂载（错误 1060）。"))
            .arg(serviceName);
    case ERROR_SERVICE_DISABLED:
        return ks::i18n::sourceText(QStringLiteral(
            "服务 %1 已被禁用，挂载没有执行。把启动类型改为“手动启动”并点“注册/更新”，再挂载（错误 1058）。"))
            .arg(serviceName);
    case ERROR_FILE_NOT_FOUND:
    case ERROR_PATH_NOT_FOUND:
        return ks::i18n::sourceText(QStringLiteral(
            "服务 %1 登记的驱动文件找不到，挂载失败。确认驱动文件路径，改好后点“注册/更新”再挂载（错误 %2）。"))
            .arg(serviceName, QString::number(errorCode));
    case ERROR_SERVICE_MARKED_FOR_DELETE:
        return ks::i18n::sourceText(QStringLiteral(
            "服务 %1 已被标记为待删除，暂时无法挂载。关闭正在查看服务的程序或重启电脑，再重新注册（错误 1072）。"))
            .arg(serviceName);
    case ERROR_BAD_EXE_FORMAT:
        return ks::i18n::sourceText(QStringLiteral(
            "服务 %1 的驱动文件无法在本机加载，挂载失败。换用与本机系统匹配的 64 位驱动文件后重试（错误 193）。"))
            .arg(serviceName);
    case ERROR_ACCESS_DENIED:
        return ks::i18n::sourceText(QStringLiteral(
            "系统拒绝挂载服务 %1。确认以管理员身份运行，并检查安全软件是否拦截，然后重试（错误 5）。"))
            .arg(serviceName);
    default:
        break;
    }

    // detailText：其它错误保留系统给出的说明（去掉接口名），错误码放在末尾括号里。
    // 三个占位符一次替换，避免服务名或系统消息里恰好含有 %2、%3 时被二次替换。
    const QString detailText = userFacingServiceErrorDetail(errorText, errorCode);
    if (errorCode == 0U)
    {
        return ks::i18n::sourceText(QStringLiteral("服务 %1 挂载失败：%2。"))
            .arg(serviceName, detailText);
    }
    return ks::i18n::sourceText(QStringLiteral(
        "服务 %1 挂载失败：%2。检查驱动文件和系统事件日志后重试（错误 %3）。"))
        .arg(serviceName, detailText, QString::number(errorCode));
}

bool DriverDock::fillOperateFormFromService(const QString& serviceName)
{
    // record：缓存中的服务配置；找不到时不改动表单。
    const DriverServiceRecord* const record = findCachedDriverService(serviceName);
    if (record == nullptr)
    {
        return false;
    }

    // 服务标识三个字段：服务名、显示名、描述。
    if (m_serviceNameEdit != nullptr)
    {
        m_serviceNameEdit->setText(record->serviceName);
    }
    if (m_displayNameEdit != nullptr)
    {
        m_displayNameEdit->setText(record->displayName);
    }
    if (m_descriptionEdit != nullptr)
    {
        m_descriptionEdit->setText(record->description);
    }
    // 从列表带入的服务名是用户选定的目标，之后浏览驱动文件不再按文件名覆盖它。
    m_autoFilledServiceName.clear();

    // 驱动文件与启动方式三个字段：路径、启动类型、错误控制。
    if (m_binaryPathEdit != nullptr)
    {
        m_binaryPathEdit->setText(trimQuotedText(record->binaryPath));
    }
    if (m_startTypeCombo != nullptr)
    {
        // startTypeIndex：缓存启动类型对应的下拉项；未知取值时保持原选择。
        const int startTypeIndex = m_startTypeCombo->findData(static_cast<int>(record->startType));
        if (startTypeIndex >= 0)
        {
            m_startTypeCombo->setCurrentIndex(startTypeIndex);
        }
    }
    if (m_errorControlCombo != nullptr)
    {
        // errorControlIndex：缓存错误控制对应的下拉项；未知取值时保持原选择。
        const int errorControlIndex = m_errorControlCombo->findData(static_cast<int>(record->errorControl));
        if (errorControlIndex >= 0)
        {
            m_errorControlCombo->setCurrentIndex(errorControlIndex);
        }
    }
    return true;
}

void DriverDock::prefillServiceNameFromDriverFile(const QString& filePath)
{
    if (m_serviceNameEdit == nullptr)
    {
        return;
    }

    // suggestedName：驱动文件名去掉扩展名，例如 mydrv.sys → mydrv。
    const QString suggestedName = QFileInfo(filePath).completeBaseName().trimmed();
    if (suggestedName.isEmpty())
    {
        return;
    }

    // currentName：服务名框当前内容；只有为空或仍是上次自动填的值时才替换，用户输入过的保持不动。
    const QString currentName = m_serviceNameEdit->text().trimmed();
    const bool nameIsEmpty = currentName.isEmpty();
    const bool nameIsLastAutoFill =
        !m_autoFilledServiceName.isEmpty() && currentName == m_autoFilledServiceName;
    if (!nameIsEmpty && !nameIsLastAutoFill)
    {
        return;
    }

    m_serviceNameEdit->setText(suggestedName);
    m_autoFilledServiceName = suggestedName;
}

void DriverDock::applyServiceLifecycleActionState(
    QAction* const startAction,
    QAction* const stopAction,
    const QString& serviceName,
    const bool controlBusy) const
{
    // startBlockedReason / stopBlockedReason：为空表示可用，否则灰显并把原因写进悬停提示。
    QString startBlockedReason;
    QString stopBlockedReason;

    if (serviceName.trimmed().isEmpty())
    {
        // 没有服务名：两项都无法执行。
        startBlockedReason = ks::i18n::sourceText(QStringLiteral("当前行没有服务名。"));
        stopBlockedReason = startBlockedReason;
    }
    else if (controlBusy)
    {
        // 挂载、卸载、注册等服务操作同一时间只允许一个。
        startBlockedReason = ks::i18n::sourceText(QStringLiteral("已有服务操作正在进行，请等待完成。"));
        stopBlockedReason = startBlockedReason;
    }
    else if (const DriverServiceRecord* const record = findCachedDriverService(serviceName))
    {
        // stateValue：最近一次刷新时的服务状态；startTypeValue：启动类型。
        const std::uint32_t stateValue = record->currentState;
        const std::uint32_t startTypeValue = record->startType;
        // 启动：已在运行、正在切换状态或被禁用时不可用。
        if (stateValue == SERVICE_RUNNING)
        {
            startBlockedReason = ks::i18n::sourceText(QStringLiteral("驱动已在运行。"));
        }
        else if (stateValue == SERVICE_START_PENDING
            || stateValue == SERVICE_STOP_PENDING
            || stateValue == SERVICE_CONTINUE_PENDING
            || stateValue == SERVICE_PAUSE_PENDING)
        {
            startBlockedReason = ks::i18n::sourceText(QStringLiteral("驱动正在启动或停止，刷新列表后再试。"));
        }
        else if (startTypeValue == SERVICE_DISABLED)
        {
            startBlockedReason = ks::i18n::sourceText(QStringLiteral(
                "服务已被禁用。先在驱动操作页把启动类型改为手动启动，点“注册/更新”后再启动。"));
        }
        // 卸载：已经停止时没有可卸载的驱动。
        if (stateValue == SERVICE_STOPPED)
        {
            stopBlockedReason = ks::i18n::sourceText(QStringLiteral("驱动未运行，无需卸载。"));
        }
    }

    // 灰显时用原因替换默认悬停提示；可用时保留创建菜单项时写好的说明。
    if (startAction != nullptr)
    {
        startAction->setEnabled(startBlockedReason.isEmpty());
        if (!startBlockedReason.isEmpty())
        {
            startAction->setToolTip(startBlockedReason);
        }
    }
    if (stopAction != nullptr)
    {
        stopAction->setEnabled(stopBlockedReason.isEmpty());
        if (!stopBlockedReason.isEmpty())
        {
            stopAction->setToolTip(stopBlockedReason);
        }
    }
}
