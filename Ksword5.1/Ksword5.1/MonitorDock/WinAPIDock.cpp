#include "MonitorCanonicalExport.h"
#include "WinAPIDock.h"
#include "../Framework/BackgroundTaskRegistry.h" // 登记 WinAPI 监控会话与入表定时器。
#include "WinAPIEventTableModel.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ThemeItemForeground.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/EnumValueCombo.h"
// ParameterWorkspace.h：预填伪造规则后把规则分区滚动到可见位置。
#include "../UI/ParameterWorkspace.h"

// ============================================================
// WinAPIDock.cpp
// 作用：
// 1) 放置 WinAPI Dock 的基础样式、构造析构和轻量工具函数；
// 2) 把与 UI 结构无关的通用逻辑集中起来；
// 3) 避免把初始化、动作和管道代码堆进同一个实现文件。
// ============================================================

#include "../theme.h"

#include <QCoreApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QDir>
#include <QEvent>
#include <QFileInfo>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTimer>

WinAPIDock::WinAPIDock(QWidget* parent)
    : QWidget(parent)
{
    // initEvent：
    // - 作用：串起整个 Dock 初始化链路；
    // - 约束：初始化阶段统一使用同一个 kLogEvent。
    kLogEvent initEvent;
    info << initEvent << "[WinAPIDock] 开始初始化 WinAPI 监控页。" << eol;

    m_sessionOperation = new ks::ui::AsyncOperation(this);
    m_eventRules = std::make_shared<ks::monitor::WinAPIFilterRules>(QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("config/winapi-filter.cfg")));
    m_eventRulesValid = m_eventRules->load();
    initializeUi();
    initializeEventProjection();
    initializeConnections();
    // 完整信息流开关：默认关，构造时只连接信号，不读取也不保存设置。
    initializeFullEventStreamToggle();
    updateActionState();
    updateStatusLabel();

    // 后台任务登记：监控会话通过管道持续接收目标进程的 API 事件，页面切走也不停；
    // 入表定时器从构造起一直运行。会话没有暂停功能，停止仍在本页；入表定时器不能单独暂停。
    auto& taskRegistry = ks::ui::BackgroundTaskRegistry::instance(); // taskRegistry：全局后台任务登记表。
    ks::ui::BackgroundTaskRegistry::External pipeSession; // pipeSession：只读取会话运行标记。
    pipeSession.running = [this]() { return m_pipeRunning.load(); };
    taskRegistry.addExternal(QStringLiteral("monitor.winapi"), QStringLiteral("WinAPI 监控"),
        QStringLiteral("监控"), this, std::move(pipeSession),
        QStringLiteral("此会话由所属页面管理，不能在这里暂停。"));
    ks::ui::BackgroundTaskRegistry::Policy drainPolicy; // drainPolicy：事件入表定时器不能暂停或改间隔。
    drainPolicy.canPause = false;
    drainPolicy.canChangeInterval = false;
    drainPolicy.allowMultipleInstances = false;
    drainPolicy.minimumIntervalMs = 1;
    drainPolicy.restriction = QStringLiteral("事件队列必须随会话排空；请使用所属页面的停止入口。");
    taskRegistry.addTimer(QStringLiteral("monitor.winapi_drain"), QStringLiteral("WinAPI 事件排空"),
        QStringLiteral("监控"), m_uiFlushTimer, std::move(drainPolicy));

    info << initEvent << "[WinAPIDock] WinAPI 监控页初始化完成。" << eol;
}

void WinAPIDock::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event == nullptr || (event->type() != QEvent::PaletteChange
        && event->type() != QEvent::ApplicationPaletteChange) || m_itemThemeRefreshScheduled)
    {
        return;
    }
    // 已有事件只按 Info/Error 角色重新求色；保留排序、隐藏行、选择和监控代次。
    m_itemThemeRefreshScheduled = true;
    QTimer::singleShot(0, this, [this]() {
        ks::ui::RefreshThemeItemForegrounds(m_eventTable);
        m_itemThemeRefreshScheduled = false;
    });
}

WinAPIDock::~WinAPIDock()
{
    if (m_eventExport) m_eventExport->close();
    if (m_eventModel) m_eventModel->close();
    if (m_sessionOperation) m_sessionOperation->close();
    if (m_coverageDispatcher) m_coverageDispatcher->close();
    ++m_coverageFilterTicket;
    stopMonitoringInternal(true);

    if (m_uiFlushTimer != nullptr)
    {
        m_uiFlushTimer->stop();
    }

    kLogEvent destroyEvent;
    info << destroyEvent << "[WinAPIDock] WinAPI 监控页已析构。" << eol;
}

void WinAPIDock::notifyPageActivated()
{
    // 首次进入页签时立即刷新；之后 5 秒内重复切换不再重复扫进程，避免无意义抖动。
    const qint64 nowMs = QDateTime::currentMSecsSinceEpoch();
    const bool shouldRefresh = !m_hasActivatedOnce
        || (m_lastProcessRefreshMs <= 0)
        || ((nowMs - m_lastProcessRefreshMs) >= 5000);
    // firstActivation：首次进入页签；只有这次自动刷新显示页内进度行，之后的重新激活静默刷新。
    const bool firstActivation = !m_hasActivatedOnce;

    m_hasActivatedOnce = true;
    if (m_coverageDirty) QTimer::singleShot(0, this, [this]() { updateCoverageView(); });
    if (shouldRefresh)
    {
        refreshProcessListAsync(firstActivation);
    }
}

QString WinAPIDock::blueButtonStyle()
{
    return KswordTheme::ThemedButtonStyle();
}

QString WinAPIDock::blueInputStyle()
{
    return QStringLiteral(
        "QLineEdit{border:1px solid %2;border-radius:3px;background:transparent;/* %3 */color:%4;padding:2px 6px;}"
        "QPlainTextEdit{border:1px solid %2;border-radius:3px;background:transparent;/* %3 */color:%4;padding:4px 6px;}"
        "QTableWidget{border:1px solid %2;border-radius:3px;background:transparent;background-color:transparent;color:%4;padding:2px 6px;gridline-color:%2;alternate-background-color:transparent;}"
        "QTableWidget::viewport{background:transparent;background-color:transparent;}"
        "QLineEdit:focus,QPlainTextEdit:focus{border:1px solid %1;}")
        .arg(KswordTheme::PrimaryBlueHex)
        .arg(KswordTheme::BorderHex())
        .arg(KswordTheme::SurfaceHex())
        .arg(KswordTheme::TextPrimaryHex());
}

QString WinAPIDock::blueHeaderStyle()
{
    return QStringLiteral(
        "QHeaderView::section{color:%1;background:transparent;/* %2 */border:1px solid %3;padding:4px;font-weight:600;}")
        .arg(KswordTheme::PrimaryBlueHex)
        .arg(KswordTheme::SurfaceHex())
        .arg(KswordTheme::BorderHex());
}

QString WinAPIDock::eventCategoryText(const std::uint32_t categoryValue)
{
    return QString::fromStdWString(
        ks::winapi_monitor::eventCategoryToText(
            static_cast<ks::winapi_monitor::EventCategory>(categoryValue)));
}

QString WinAPIDock::defaultDllPathHint()
{
    const QDir appDir(QCoreApplication::applicationDirPath());
    const QStringList candidatePathList{
        appDir.filePath(QStringLiteral("APIMonitor_x64.dll")),
        appDir.filePath(QStringLiteral("../APIMonitor_x64.dll")),
        appDir.filePath(QStringLiteral("../../APIMonitor_x64.dll")),
        appDir.filePath(QStringLiteral("../../../../APIMonitor_x64/x64/Debug/APIMonitor_x64.dll")),
        appDir.filePath(QStringLiteral("../../../../APIMonitor_x64/x64/Release/APIMonitor_x64.dll"))
    };

    for (const QString& candidatePath : candidatePathList)
    {
        const QFileInfo fileInfo(candidatePath);
        if (fileInfo.exists() && fileInfo.isFile())
        {
            return QDir::cleanPath(fileInfo.absoluteFilePath());
        }
    }

    return QDir::cleanPath(candidatePathList.front());
}

QString WinAPIDock::defaultRawHookModulesText()
{
    // defaultRawHookModulesText：
    // - 输入：无；
    // - 处理：从共享协议常量读取 Raw Fallback 默认模块目录；
    // - 返回：分号分隔文本，供 UI 编辑框展示和会话 INI 写入。
    return QString::fromWCharArray(ks::winapi_monitor::kDefaultRawHookModules);
}

QString WinAPIDock::defaultRawHookDenyListText()
{
    // defaultRawHookDenyListText：
    // - 输入：无；
    // - 处理：从共享协议常量读取 Raw Fallback 内置默认黑名单；
    // - 返回：分号分隔文本，主要供 tooltip/说明展示；用户额外黑名单不应默认填入该值。
    return QString::fromWCharArray(ks::winapi_monitor::kDefaultRawHookDenyList);
}

QString WinAPIDock::resultCodeText(const std::int32_t resultCodeValue)
{
    if (resultCodeValue == 0)
    {
        return QStringLiteral("OK");
    }
    return QStringLiteral("%1 (0x%2)")
        .arg(resultCodeValue)
        .arg(QString::number(static_cast<quint32>(resultCodeValue), 16).toUpper());
}

QString WinAPIDock::now100nsText()
{
    FILETIME fileTimeValue{};
    ::GetSystemTimeAsFileTime(&fileTimeValue);

    ULARGE_INTEGER largeValue{};
    largeValue.LowPart = fileTimeValue.dwLowDateTime;
    largeValue.HighPart = fileTimeValue.dwHighDateTime;
    return QString::number(static_cast<qulonglong>(largeValue.QuadPart));
}

bool WinAPIDock::tryParseUint32Text(const QString& textValue, std::uint32_t* valueOut)
{
    if (valueOut == nullptr)
    {
        return false;
    }

    bool parseOk = false;
    const QString normalizedText = textValue.trimmed();
    if (normalizedText.isEmpty())
    {
        return false;
    }

    const std::uint32_t parsedValue = normalizedText.toUInt(&parseOk, 10);
    if (!parseOk || parsedValue == 0)
    {
        return false;
    }

    *valueOut = parsedValue;
    return true;
}

QTableWidgetItem* WinAPIDock::createReadOnlyItem(const QString& textValue)
{
    QTableWidgetItem* itemPointer = new QTableWidgetItem(textValue);
    itemPointer->setFlags(itemPointer->flags() & ~Qt::ItemIsEditable);
    itemPointer->setToolTip(textValue);
    return itemPointer;
}

void WinAPIDock::updateActionState()
{
    std::uint32_t currentPidValue = 0;
    const bool hasPid = currentSelectedPid(&currentPidValue);
    const bool running = m_pipeRunning.load() || (m_sessionOperation && m_sessionOperation->isBusy());
    for (QCheckBox* check : {m_hookFileCheck, m_hookRegistryCheck, m_hookNetworkCheck,
            m_hookProcessCheck, m_hookMemoryCheck, m_hookThreadCheck, m_hookServiceCheck, m_hookSecurityCheck, m_hookCryptoCheck, m_hookComCheck, m_hookWindowCheck, m_hookGuiCheck, m_hookLoaderCheck, m_hookClipboardCheck, m_autoInjectChildCheck, m_r0InjectCheck})
        if (check) check->setEnabled(!running);
    const bool hasEvents = m_eventArchive.size() > 0;

    if (m_processRefreshButton != nullptr)
    {
        m_processRefreshButton->setEnabled(!m_processRefreshPending.load() && !running);
    }
    if (m_processCombo != nullptr)
    {
        m_processCombo->setEnabled(!running);
    }
    if (m_browseAgentDllButton != nullptr)
    {
        m_browseAgentDllButton->setEnabled(!running);
    }
    if (m_manualPidEdit != nullptr)
    {
        m_manualPidEdit->setEnabled(!running);
    }
    if (m_agentDllPathEdit != nullptr)
    {
        m_agentDllPathEdit->setEnabled(!running);
    }
    if (m_rawFallbackCheck != nullptr)
    {
        m_rawFallbackCheck->setEnabled(!running);
    }
    if (m_rawDefaultDenyListCheck != nullptr)
    {
        m_rawDefaultDenyListCheck->setEnabled(!running && m_rawFallbackCheck != nullptr && m_rawFallbackCheck->isChecked());
    }
    if (m_rawModuleListEdit != nullptr)
    {
        m_rawModuleListEdit->setEnabled(!running && m_rawFallbackCheck != nullptr && m_rawFallbackCheck->isChecked());
    }
    if (m_rawDenyListEdit != nullptr)
    {
        m_rawDenyListEdit->setEnabled(!running && m_rawFallbackCheck != nullptr && m_rawFallbackCheck->isChecked());
    }
    if (m_fakeModuleEdit != nullptr)
    {
        m_fakeModuleEdit->setEnabled(!running);
    }
    if (m_fakeApiEdit != nullptr)
    {
        m_fakeApiEdit->setEnabled(!running);
    }
    if (m_fakeReturnTypeCombo != nullptr)
    {
        m_fakeReturnTypeCombo->setEnabled(!running);
    }
    if (m_fakeReturnValueEdit != nullptr)
    {
        m_fakeReturnValueEdit->setEnabled(!running);
    }
    if (m_fakeLastErrorKindCombo != nullptr)
    {
        m_fakeLastErrorKindCombo->setEnabled(!running);
    }
    if (m_fakeLastErrorValueEdit != nullptr)
    {
        m_fakeLastErrorValueEdit->setEnabled(!running);
    }
    if (m_fakeX86StackBytesEdit != nullptr) m_fakeX86StackBytesEdit->setEnabled(!running);
    if (m_fakeRawFallbackCheck != nullptr)
    {
        m_fakeRawFallbackCheck->setEnabled(!running);
    }
    if (m_fakeAddRuleButton != nullptr)
    {
        m_fakeAddRuleButton->setEnabled(!running);
    }
    if (m_fakeRemoveRuleButton != nullptr)
    {
        m_fakeRemoveRuleButton->setEnabled(
            !running
            && m_fakeRuleTable != nullptr
            && !m_fakeRuleTable->selectedItems().isEmpty());
    }
    if (m_fakeApplyRuleButton != nullptr)
    {
        m_fakeApplyRuleButton->setEnabled(
            !running
            && hasPid
            && m_agentDllPathEdit != nullptr
            && !m_agentDllPathEdit->text().trimmed().isEmpty());
    }
    if (m_fakeStopRuleButton != nullptr)
    {
        m_fakeStopRuleButton->setEnabled(running);
    }
    if (m_fakeRuleTable != nullptr)
    {
        m_fakeRuleTable->setEnabled(!running);
    }
    // 伪造规则在会话启动时写入 Agent 配置，运行中不支持热更新，输入区保持置灰；
    // 运行中把模块、API 输入框和“添加规则”按钮的悬停说明换成原因，停止后恢复原状：
    // 模块、API 的精确匹配规则已写在参数表单的字段释义行里，停止后清空悬停说明，不重复同一句话；
    // “添加规则”按钮恢复构造时的悬停说明。
    // setToolTipIfChanged：只在说明文字真正变化时写入，避免高频刷新反复触发翻译与重绘。
    const auto setToolTipIfChanged = [](QWidget* widget, const QString& toolTipText)
    {
        if (widget != nullptr && widget->toolTip() != toolTipText)
        {
            widget->setToolTip(toolTipText);
        }
    };
    // fakeRuleLockedToolTip：运行中三个控件共用的置灰原因。
    const QString fakeRuleLockedToolTip = ks::i18n::sourceText(
        QStringLiteral("监控运行中不能修改规则，停止后再编辑"));
    setToolTipIfChanged(
        m_fakeModuleEdit,
        running ? fakeRuleLockedToolTip : QString());
    setToolTipIfChanged(
        m_fakeApiEdit,
        running ? fakeRuleLockedToolTip : QString());
    setToolTipIfChanged(
        m_fakeAddRuleButton,
        running
            ? fakeRuleLockedToolTip
            : ks::i18n::sourceText(QStringLiteral("把上方输入加入规则表；启动 WinAPI 监控时写入 Agent 配置并生效。")));
    if (m_startButton != nullptr)
    {
        m_startButton->setEnabled(
            !running
            && hasPid
            && m_agentDllPathEdit != nullptr
            && !m_agentDllPathEdit->text().trimmed().isEmpty());
    }
    if (m_stopButton != nullptr)
    {
        m_stopButton->setEnabled(running);
    }
    if (m_terminateHookButton != nullptr)
    {
        m_terminateHookButton->setEnabled(hasPid && (!running || currentPidValue == m_currentSessionPid));
    }
    updateEventExportAction();
    if (m_clearEventButton != nullptr)
    {
        m_clearEventButton->setEnabled(hasEvents && !running);
    }
}

void WinAPIDock::prefillFakeSuccessRuleFromEvent(const QString& moduleText, const QString& apiText)
{
    // prefillFakeSuccessRuleFromEvent：
    // - 作用：把事件里的模块名和 API 名填进伪造规则输入框，展开规则分区并滚动到可见位置；
    // - 调用方式：事件右键“用此 API 新建伪造规则”点击后调用；
    // - 入参 moduleText / apiText：弹菜单前冻结的模块名与导出名；
    // - 返回：无。只预填两个输入框，不加入规则表、不启动会话；返回模板、返回值等字段保留用户原值。
    if (m_fakeModuleEdit == nullptr || m_fakeApiEdit == nullptr)
    {
        return;
    }

    // 写入模块名和 API 名；监控运行中输入框是置灰的，文字照样写入，停止后可直接点“添加规则”。
    m_fakeModuleEdit->setText(moduleText.trimmed());
    m_fakeApiEdit->setText(apiText.trimmed());

    // 展开伪造规则分区：分区由共享 FoldParameterSection 生成，用对应的共享入口展开，
    // 会同步显示分区正文和标题箭头状态。
    ks::ui::ExpandFoldParameterSection(m_fakeSuccessSection);

    // 展开后布局要到下一轮事件循环才更新高度；延后一轮再滚动到分区，并在可编辑时聚焦 API 输入框。
    // 以 this 作为上下文，页面销毁后回调不会执行。
    QTimer::singleShot(0, this, [this]()
    {
        if (m_parameterWorkspace != nullptr && m_fakeSuccessSection != nullptr)
        {
            m_parameterWorkspace->revealParameter(m_fakeSuccessSection);
        }
        if (m_fakeApiEdit != nullptr && m_fakeApiEdit->isEnabled())
        {
            m_fakeApiEdit->setFocus(Qt::OtherFocusReason);
        }
    });
}

void WinAPIDock::updateStatusLabel()
{
    if (m_sessionStatusLabel == nullptr)
    {
        return;
    }

    const int eventCount = static_cast<int>(m_eventArchive.size());
    const QString pidText = m_currentSessionPid == 0
        ? QStringLiteral("-")
        : QString::number(m_currentSessionPid);

    if (m_pipeRunning.load())
    {
        if (m_stopping)
        {
            m_sessionStatusLabel->setText(QStringLiteral("停止监控"));
            ks::ui::ApplyStatusRole(m_sessionStatusLabel, ks::ui::StatusRole::Warning);
        }
        else if (m_pipeConnected.load())
        {
            QString text;
            ks::ui::StatusRole role = ks::ui::StatusRole::Warning;
            switch (m_hookState)
            {
            case HookState::Active:
                text = QStringLiteral("● 监控中  PID=%1 | 事件=%2");
                role = ks::ui::StatusRole::Info;
                break;
            case HookState::Partial:
                text = QStringLiteral("● 部分 Hook 生效  PID=%1 | 事件=%2");
                break;
            case HookState::Failed:
                text = QStringLiteral("● Hook 安装失败  PID=%1 | 事件=%2");
                role = ks::ui::StatusRole::Error;
                break;
            case HookState::Removed:
                text = QStringLiteral("● Hook 已移除  PID=%1 | 事件=%2");
                break;
            case HookState::Paused:
                text = m_pauseEventsCheck && m_pauseEventsCheck->isChecked()
                    ? QStringLiteral("● 已暂停，Hook 已移除  PID=%1 | 事件=%2")
                    : QStringLiteral("● 正在恢复 Hook  PID=%1 | 事件=%2");
                break;
            case HookState::PauseFailed:
                text = QStringLiteral("● 暂停控制未生效  PID=%1 | 事件=%2");
                role = ks::ui::StatusRole::Error;
                break;
            default:
                text = QStringLiteral("● Agent 已连接，正在安装 Hook  PID=%1 | 事件=%2");
                break;
            }
            if (m_pauseEventsCheck && m_pauseEventsCheck->isChecked()
                && m_hookState != HookState::Paused && m_hookState != HookState::PauseFailed)
                text = QStringLiteral("● 正在暂停 Hook  PID=%1 | 事件=%2");
            m_sessionStatusLabel->setText(text.arg(pidText).arg(eventCount));
            ks::ui::ApplyStatusRole(m_sessionStatusLabel, role);
        }
        else
        {
            m_sessionStatusLabel->setText(
                QStringLiteral("● 等待 Agent 连接  PID=%1 | 事件=%2").arg(pidText).arg(eventCount));
            ks::ui::ApplyStatusRole(m_sessionStatusLabel, ks::ui::StatusRole::Warning);
        }
    }
    else
    {
        m_sessionStatusLabel->setText(
            QStringLiteral("● 空闲  PID=%1 | 事件=%2").arg(pidText).arg(eventCount));
        ks::ui::ApplyStatusRole(m_sessionStatusLabel, ks::ui::StatusRole::Idle);
    }
    m_sessionStatusLabel->setText(m_sessionStatusLabel->text() + eventLossSummary());
    if (m_sessionBackend && (m_sessionBackend->drainIncomplete.load() || m_sessionBackend->invalidPackets.load()))
        ks::ui::ApplyStatusRole(m_sessionStatusLabel, ks::ui::StatusRole::Warning);
    if (m_definitionMismatch)
    {
        m_sessionStatusLabel->setText(m_sessionStatusLabel->text() + QStringLiteral(" | API 定义不匹配或缺失"));
        ks::ui::ApplyStatusRole(m_sessionStatusLabel, ks::ui::StatusRole::Warning);
    }
    // 完整信息流开启期间在状态文字末尾另起一行常驻提示；未开启时返回空串，不改变原文字。
    const QString fullStreamText = fullEventStreamStatusText();
    if (!fullStreamText.isEmpty())
    {
        m_sessionStatusLabel->setText(m_sessionStatusLabel->text() + fullStreamText);
    }
}

QString WinAPIDock::eventLossSummary()
{
    std::lock_guard<std::mutex> lock(m_pendingMutex);
    std::uint64_t agentDropped = 0;
    for (const auto& entry : m_agentDroppedRows) agentDropped += entry.second;
    QString summary = QStringLiteral(" | Agent 丢失=%1，UI 丢失=%2，已移出表格=%3，待显示=%4")
        .arg(static_cast<qulonglong>(agentDropped)).arg(static_cast<qulonglong>(m_pendingDroppedRows))
        .arg(static_cast<qulonglong>(m_evictedRows)).arg(static_cast<qulonglong>(m_pendingRows.size()));
    if (m_sessionBackend) {
        summary += QStringLiteral(" | 前置拒收=%1，无效包=%2")
            .arg(static_cast<qulonglong>(m_sessionBackend->prefilteredPackets.load()))
            .arg(static_cast<qulonglong>(m_sessionBackend->invalidPackets.load()));
        summary += QStringLiteral(" | 暂停丢弃=%1")
            .arg(static_cast<qulonglong>(m_sessionBackend->pausedDropped.load()));
        if (m_sessionBackend->drainIncomplete.load())
            summary += QStringLiteral(" | 停止排空未确认");
    }
    return summary;
}
