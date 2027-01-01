#include "NetworkDock.InternalCommon.h"
#include "NetworkQosPage.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/ThemedMessageBox.h"

using namespace network_dock_detail;
void NetworkDock::applyOrUpdateRateLimitRule()
{
    if (m_trafficService == nullptr || m_rateLimitPidEdit == nullptr ||
        m_rateLimitKBpsSpin == nullptr || m_rateLimitSuspendMsSpin == nullptr)
    {
        return;
    }

    std::uint32_t targetPid = 0;
    if (!tryParsePidText(m_rateLimitPidEdit->text(), targetPid))
    {
        QMessageBox::warning(this, QStringLiteral("进程限速"), QStringLiteral("请输入有效的 PID。"));
        return;
    }

    std::uint64_t processCreationTime100ns = 0U;
    if (!ks::process::QueryProcessCreationTimeByPid(
            targetPid,
            &processCreationTime100ns) ||
        processCreationTime100ns == 0U)
    {
        QMessageBox::warning(
            this,
            QStringLiteral("进程限速"),
            QStringLiteral("无法确认目标进程身份，规则未保存。"));
        return;
    }

    ks::network::ProcessRateLimitRule limitRule;
    limitRule.processId = targetPid;
    limitRule.processCreationTime100ns = processCreationTime100ns;
    limitRule.bytesPerSecond = static_cast<std::uint64_t>(m_rateLimitKBpsSpin->value()) * 1024ULL;
    limitRule.suspendDurationMs = static_cast<std::uint32_t>(m_rateLimitSuspendMsSpin->value());
    limitRule.enabled = true;

    m_trafficService->UpsertRateLimitRule(limitRule);
    refreshRateLimitTable();

    const QString formattedRateText = toQString(ks::network::FormatBytesPerSecond(limitRule.bytesPerSecond));
    appendRateLimitActionLogLine(QStringLiteral("更新限速规则：PID=%1, %2, suspend=%3 ms")
        .arg(targetPid)
        .arg(formattedRateText)
        .arg(m_rateLimitSuspendMsSpin->value()));

    kLogEvent limitEvent;
    info << limitEvent
        << "[NetworkDock] 设置限速规则, pid=" << targetPid
        << ", bytesPerSecond=" << limitRule.bytesPerSecond
        << ", rateText=" << formattedRateText.toStdString()
        << ", suspendMs=" << limitRule.suspendDurationMs
        << eol;
}

void NetworkDock::removeSelectedRateLimitRule()
{
    if (m_trafficService == nullptr || m_rateLimitTable == nullptr)
    {
        return;
    }

    const int selectedRow = m_rateLimitTable->currentRow();
    if (selectedRow < 0)
    {
        QMessageBox::information(this, QStringLiteral("进程限速"), QStringLiteral("请先选中一条规则。"));
        return;
    }

    QTableWidgetItem* pidItem = m_rateLimitTable->item(selectedRow, toRateLimitColumn(RateLimitTableColumn::Pid));
    if (pidItem == nullptr)
    {
        return;
    }

    std::uint32_t targetPid = 0;
    if (!tryParsePidText(pidItem->text(), targetPid))
    {
        return;
    }

    m_trafficService->RemoveRateLimitRule(targetPid);
    refreshRateLimitTable();
    appendRateLimitActionLogLine(QStringLiteral("删除限速规则：PID=%1").arg(targetPid));
}

void NetworkDock::clearAllRateLimitRules()
{
    if (m_trafficService == nullptr)
    {
        return;
    }

    const int userChoice = QMessageBox::question(
        this,
        QStringLiteral("进程限速"),
        QStringLiteral("确认清空全部限速规则吗？"),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (userChoice != QMessageBox::Yes)
    {
        return;
    }

    m_trafficService->ClearRateLimitRules();
    refreshRateLimitTable();
    appendRateLimitActionLogLine(QStringLiteral("已清空全部限速规则。"));
}

void NetworkDock::refreshRateLimitTable()
{
    if (m_rateLimitTable == nullptr || m_trafficService == nullptr)
    {
        return;
    }

    const std::vector<ks::network::ProcessRateLimitSnapshot> snapshots =
        m_trafficService->SnapshotRateLimitRules();

    // PID -> 进程名静态缓存：
    // - 降低定时刷新时重复 QueryProcessNameByPID 的调用成本；
    // - 规则通常跟随 PID 长时间存在，缓存命中率高。
    static std::unordered_map<std::uint32_t, std::string> s_processNameCacheByPid;

    m_rateLimitTable->setUpdatesEnabled(false);
    m_rateLimitTable->setRowCount(static_cast<int>(snapshots.size()));
    int rowIndex = 0;
    for (const ks::network::ProcessRateLimitSnapshot& snapshot : snapshots)
    {
        const std::uint32_t processId = snapshot.rule.processId;
        const auto cacheIterator = s_processNameCacheByPid.find(processId);
        std::string processName;
        if (cacheIterator != s_processNameCacheByPid.end())
        {
            processName = cacheIterator->second;
        }
        else
        {
            processName = ks::process::GetProcessNameByPID(processId);
            s_processNameCacheByPid.insert({ processId, processName });
        }
        const QString stateText = snapshot.currentlySuspended ? QStringLiteral("已挂起") : QStringLiteral("运行中");

        m_rateLimitTable->setItem(rowIndex, toRateLimitColumn(RateLimitTableColumn::Pid),
            createPacketCell(QString::number(processId)));
        m_rateLimitTable->setItem(rowIndex, toRateLimitColumn(RateLimitTableColumn::ProcessName),
            createPacketCell(toQString(processName)));
        m_rateLimitTable->setItem(rowIndex, toRateLimitColumn(RateLimitTableColumn::LimitKBps),
            createPacketCell(QString::number(snapshot.rule.bytesPerSecond / 1024ULL)));
        m_rateLimitTable->setItem(rowIndex, toRateLimitColumn(RateLimitTableColumn::SuspendMs),
            createPacketCell(QString::number(snapshot.rule.suspendDurationMs)));
        m_rateLimitTable->setItem(rowIndex, toRateLimitColumn(RateLimitTableColumn::TriggerCount),
            createPacketCell(QString::number(snapshot.triggerCount)));
        m_rateLimitTable->setItem(rowIndex, toRateLimitColumn(RateLimitTableColumn::CurrentWindowBytes),
            createPacketCell(toQString(ks::network::FormatByteCount(snapshot.currentWindowBytes))));
        m_rateLimitTable->setItem(rowIndex, toRateLimitColumn(RateLimitTableColumn::State),
            createPacketCell(stateText));
        ++rowIndex;
    }

    m_rateLimitTable->setUpdatesEnabled(true);
    m_rateLimitTable->viewport()->update();
}

void NetworkDock::appendRateLimitActionLogLine(const QString& logLine)
{
    if (m_rateLimitLogOutput == nullptr)
    {
        return;
    }

    const QString timePrefix = QDateTime::currentDateTime().toString("HH:mm:ss.zzz");
    m_rateLimitLogOutput->appendPlainText(QStringLiteral("[%1] %2").arg(timePrefix, logLine));
}

bool NetworkDock::openQosDraftForProgram(const QString& imagePath)
{
    // qosEvent：本次“为此程序限速”切页预填的日志事件，整个过程共用一个。
    kLogEvent qosEvent;
    // 进程详情里嵌入的网络页没有 QoS 页；路径为空时也没有可预填的内容。
    if (m_constructScope != ConstructScope::Full || imagePath.trimmed().isEmpty())
    {
        return false;
    }

    // 1) 切到 QoS 管理页；冷页会在这里先完成创建，返回页面外壳。
    QWidget* const qosShell = activateNavigationDescriptor(QStringLiteral("qos"));
    // qosPage：外壳里唯一的 QoS 页实例（页面类没有 Q_OBJECT，用 dynamic_cast 识别）。
    NetworkQosPage* qosPage = nullptr;
    if (qosShell != nullptr)
    {
        for (QObject* const child : qosShell->children())
        {
            qosPage = dynamic_cast<NetworkQosPage*>(child);
            if (qosPage != nullptr)
            {
                break;
            }
        }
    }
    if (qosPage == nullptr)
    {
        warn << qosEvent
            << "[NetworkDock] QoS 管理页无法打开，未填入程序路径, path="
            << imagePath
            << eol;
        ks::ui::OpenThemedTextMessage(
            this,
            QMessageBox::Warning,
            ks::i18n::sourceText(QStringLiteral("为此程序限速")),
            ks::i18n::sourceText(QStringLiteral("QoS 管理页没有打开，程序路径未填入。切到“QoS 管理”页后再试一次。")));
        return false;
    }

    // 2) 只把程序路径填进新建草稿；策略由用户在 QoS 页填好上限并点击“保存策略”后才写入系统。
    const bool filled = qosPage->prefillApplicationDraft(imagePath);
    info << qosEvent
        << "[NetworkDock] 为程序预填 QoS 限速草稿, path="
        << imagePath
        << ", filled="
        << (filled ? "true" : "false")
        << eol;
    return filled;
}



