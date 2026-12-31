#include "ServiceDock.Internal.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/AsyncOperation.h"
#include "../UI/AsyncCleanupRegistry.h"
#include "../UI/TableRowFilterSupport.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/InlineProgressStripHost.h"
#include "../UI/InlineProgressRun.h"
#include "../Internationalization/LanguageManager.h"
#include <QHideEvent>
#include <QVariant>

using namespace service_dock_detail;

namespace
{
    // kRefreshCancelRequestedProperty：ServiceDock 上记录“用户点了停止刷新”的动态属性名。
    // 说明：下划线命名不进入翻译审计；取消后的收尾据此显示“已停止”，不误报为异常。
    constexpr const char* kRefreshCancelRequestedProperty = "service_refresh_cancel_requested";

    // kServiceActionProgressKey：“服务动作”进度行的登记名（启停、删除、单条刷新、写配置、导出共用）。
    const QString kServiceActionProgressKey = QStringLiteral("service_action_progress");

    // findRefreshProgressStrip 作用：查找服务页根部的刷新进度行（每页只有一条）。
    // 调用方式：findRefreshProgressStrip(dock)；传入服务页，返回进度行，未创建时返回 nullptr。
    // 说明：服务动作进度行同为服务页的直接子控件，这里按登记名把它排除，只返回刷新进度行。
    ks::ui::InlineProgressStrip* findRefreshProgressStrip(QWidget* dock)
    {
        if (dock == nullptr)
        {
            return nullptr;
        }
        // actionStrip：服务动作进度行，不参与列表刷新。
        const ks::ui::InlineProgressStrip* const actionStrip = ks::ui::FindInlineProgressStrip(dock, kServiceActionProgressKey);
        const QList<ks::ui::InlineProgressStrip*> strips =
            dock->findChildren<ks::ui::InlineProgressStrip*>(QString(), Qt::FindDirectChildrenOnly);
        for (ks::ui::InlineProgressStrip* const strip : strips)
        {
            if (strip != actionStrip)
            {
                return strip;
            }
        }
        return nullptr;
    }

    // finishRefreshProgressStrip 作用：结束服务刷新进度行；可以重复调用。
    // 调用方式：结果应用、失败、取消或页面关闭时调用；传入服务页，无返回值。
    void finishRefreshProgressStrip(QWidget* dock)
    {
        if (ks::ui::InlineProgressStrip* strip = findRefreshProgressStrip(dock))
        {
            strip->finish();
        }
    }
}

namespace service_dock_detail
{
    ks::ui::InlineProgressStrip* serviceActionProgressStrip(const QWidget* dock)
    {
        // 只按登记名查服务页的直接子对象，未创建或已销毁时返回 nullptr。
        return ks::ui::FindInlineProgressStrip(dock, kServiceActionProgressKey);
    }
}

ServiceDock::ServiceDock(QWidget* parent)
    : QWidget(parent)
{
    m_refreshOperation = std::make_unique<ks::ui::AsyncOperation>(this);
    m_refreshOperation->setStateChangedCallback([this]() { reconcileRefreshState(); });
    m_exportOperation = std::make_unique<ks::ui::AsyncOperation>(this);
    m_exportOperation->setStateChangedCallback([this]() { reconcileExportReceipt(); });
    m_detailOperation = std::make_unique<ks::ui::AsyncOperation>(this);
    m_detailOperation->setStateChangedCallback([this]() { reconcileDetailReceipt(); });
    m_configOperation = std::make_unique<ks::ui::AsyncOperation>(this);
    m_configOperation->setStateChangedCallback([this]() { reconcileConfigReceipt(); });
    initializeUi();
    // 判定列、筛选标签、说明条与页底摘要行：依赖 initializeUi 创建的表格、工具栏与根布局。
    initializeServiceVerdictUi();

    // 刷新进度行：放在工具栏下方，默认隐藏不占位；跨多次刷新复用同一条。
    // 冷启动逐项校验签名与读取故障操作要数十秒，期间显示阶段、用时和停止按钮。
    auto* refreshProgressStrip = new ks::ui::InlineProgressStrip(this);
    if (m_rootLayout != nullptr)
    {
        m_rootLayout->insertWidget(1, refreshProgressStrip, 0);
    }
    refreshProgressStrip->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止刷新服务列表，保留上次列表")));
    refreshProgressStrip->setCancelHandler([this]()
        {
            // 记下用户主动停止，收尾时显示“已停止”；后台在下一项检查前退出。
            setProperty(kRefreshCancelRequestedProperty, true);
            m_refreshQueued = false;
            m_refreshOperation->cancel();
        });
    // worker 经令牌报告的阶段在 UI 线程合并投递，直接交给进度行翻译显示。
    m_refreshOperation->setProgressCallback([refreshProgressStrip](const ks::ui::AsyncProgress& progress)
        {
            refreshProgressStrip->setProgress(progress);
        });

    // 服务动作进度行：紧跟刷新进度行，启停（含等待状态稳定）、删除、单条刷新、写配置与导出共用；
    // 这些动作提交后无法安全撤回，不提供取消；默认隐藏不占位，各动作按轮次号结束自己的显示。
    if (m_rootLayout != nullptr)
    {
        ks::ui::InstallInlineProgressStrip(this, kServiceActionProgressKey, m_rootLayout, 2);
    }

    initializeConnections();
    syncToolbarStateWithSelection();

    kLogEvent initEvent;
    info << initEvent << "[ServiceDock] 服务管理页面初始化完成。" << eol;
}

ServiceDock::~ServiceDock()
{
    m_configOperation->close();
    m_detailOperation->close();
    m_exportOperation->close();
    m_refreshOperation->close();

    kLogEvent destroyEvent;
    info << destroyEvent << "[ServiceDock] 服务管理页面已析构。" << eol;
}

void ServiceDock::reconcileExportReceipt()
{
    if (m_exportPendingReceipt && !m_exportOperation->isInFlight())
    {
        m_exportPendingReceipt = false;
        // 导出未返回有效回执：按所有者收起导出进度行（其它服务动作正在显示时不受影响）。
        ks::ui::FinishInlineProgressOwner(serviceActionProgressStrip(this), QStringLiteral("service_export"));
        QMessageBox::warning(this, QStringLiteral("服务管理"), ks::i18n::sourceText(QStringLiteral("导出未返回有效回执，请检查目标文件后再重试。")));
    }
}

void ServiceDock::showEvent(QShowEvent* event)
{
    if (m_serviceRowsDirty) rebuildServiceTable();
    QWidget::showEvent(event);
    requestCurrentDetail();
    if (!m_pendingFocusServiceName.isEmpty())
    {
        const QString pending = m_pendingFocusServiceName;
        m_pendingFocusServiceName.clear();
        focusServiceByName(pending);
    }

    if (m_initialRefreshDone)
    {
        return;
    }

    m_initialRefreshDone = true;

    // 延后到事件循环再触发首轮刷新，保证页面先可见后加载；摘要行在刷新开始时切到“正在采集”。
    QTimer::singleShot(0, this, [this]()
        {
            requestAsyncRefresh(true);
        });
}

void ServiceDock::focusServiceByName(const QString& serviceNameText)
{
    const QString targetServiceName = serviceNameText.trimmed();
    if (targetServiceName.isEmpty())
    {
        return;
    }

    m_pendingFocusServiceName = targetServiceName;

    for (int rowIndex = 0; rowIndex < m_serviceTable->rowCount(); ++rowIndex)
    {
        QTableWidgetItem* nameItem = m_serviceTable->item(rowIndex, toServiceColumn(ServiceColumn::Name));
        if (ks::ui::IsTableRowExcludedByFilter(m_serviceTable, rowIndex) || nameItem == nullptr)
        {
            continue;
        }

        const QString rowServiceName = nameItem->data(service_dock_detail::kServiceNameRole).toString();
        if (QString::compare(rowServiceName, targetServiceName, Qt::CaseInsensitive) == 0)
        {
            m_serviceTable->selectRow(rowIndex);
            m_serviceTable->scrollToItem(nameItem, QAbstractItemView::PositionAtCenter);
            m_pendingFocusServiceName.clear();
            return;
        }
    }

    if (m_visibleServiceCount == 0 || m_refreshInProgress)
    {
        requestAsyncRefresh(true);
    }
}

void ServiceDock::reconcileRefreshState()
{
    if (m_refreshInProgress && !m_refreshOperation->isInFlight())
    {
        m_refreshInProgress = false;
        // 本轮已经结束（取消、丢弃或异常）：收起进度行。
        finishRefreshProgressStrip(this);
        // userCanceled：本轮是否由用户点停止结束；是则显示已停止，不当作异常提示重试。
        // 停止时已清空排队；停止后用户再点刷新产生的新排队仍照常执行。
        const bool userCanceled = property(kRefreshCancelRequestedProperty).toBool();
        setProperty(kRefreshCancelRequestedProperty, false);
        // 页底摘要：表中仍是上次结果，按停止或未返回结果分别说明。
        m_refreshOutcome = userCanceled ? ServiceRefreshOutcome::Stopped : ServiceRefreshOutcome::Dropped;
        updateSummaryText();
        if (m_refreshQueued) QTimer::singleShot(0, this, [this]() {
            if (!m_refreshInProgress && m_refreshQueued) requestAsyncRefresh(false);
        });
    }
}

void ServiceDock::requestAsyncRefresh(const bool forceRefresh)
{
    reconcileRefreshState();
    if (m_refreshInProgress)
    {
        if (forceRefresh) m_refreshQueued = true;
        // 摘要行仍显示“正在采集”，并附上已记录新请求的说明。
        updateSummaryText();
        return;
    }
    struct Request {
        int progressPid;
        std::shared_ptr<std::atomic_bool> stopping;
        std::shared_ptr<ks::ui::AsyncCleanupRegistry::Lease> lease;
        QString readProgress, sortProgress;
    } request;
    request.stopping = std::make_shared<std::atomic_bool>(false);
    request.lease = ks::ui::AsyncCleanupRegistry::global().acquire([flag = request.stopping]() { flag->store(true); });
    if (!request.lease)
    {
        m_refreshQueued = false;
        m_refreshOutcome = ServiceRefreshOutcome::HostClosing;
        updateSummaryText();
        return;
    }
    m_refreshInProgress = true;
    m_refreshQueued = false;
    // 新一轮采集：摘要行切到“正在采集”，并从这里开始计时。
    m_refreshOutcome = ServiceRefreshOutcome::Collecting;
    m_serviceRefreshTimer.start();
    // 上一次配置写入的回执已过时（列表即将重新读取）；仍在写入时保留“正在写入”的提示。
    if (!m_configPendingReceipt)
    {
        showConfigReceipt(QString(), ks::ui::StatusRole::None);
    }
    // 新一轮开始：清除上一轮的停止标记，并在工具栏下方显示阶段、用时与停止按钮。
    setProperty(kRefreshCancelRequestedProperty, false);
    if (ks::ui::InlineProgressStrip* refreshProgressStrip = findRefreshProgressStrip(this))
    {
        refreshProgressStrip->start(QStringLiteral("读取 Win32 服务列表"), 0);
    }
    m_progressPid = kPro.add(this, "服务管理", "枚举服务列表");
    // 逐项校验阶段没有可用的总数，任务卡片显示忙碌滑块，不再停在固定百分比。
    kPro.set(m_progressPid, "打开服务控制管理器", 0, kProgress::kIndeterminateProgress);
    updateSummaryText();
    request.progressPid = m_progressPid;
    request.readProgress = ks::i18n::sourceText(QStringLiteral("读取 Win32 服务列表"));
    request.sortProgress = ks::i18n::sourceText(QStringLiteral("整理服务列表数据"));
    const kLogEvent refreshEvent;
    info << refreshEvent << "[ServiceDock] 开始后台刷新服务列表。" << eol;
    const QString stoppedProgress = ks::i18n::sourceText(QStringLiteral("服务刷新已停止"));
    const QString droppedProgress = ks::i18n::sourceText(QStringLiteral("服务刷新未返回有效结果"));
    const auto ticket = m_refreshOperation->submit<Request, ServiceRefreshResult>(std::move(request),
        [](const Request& input, const ks::ui::AsyncOperationToken& token) {
            ServiceRefreshResult result;
            result.progressPid = input.progressPid;
            result.rows = std::make_shared<std::vector<ServiceEntry>>();
            const auto shouldStop = [&]() { return token.isCanceled() || input.stopping->load(); };
            if (shouldStop()) { result.stopped = true; return result; }
            // 枚举与逐项校验（签名、故障操作）是耗时主体，总数在枚举函数内部才知道，按未知总量显示。
            kPro.set(input.progressPid, input.readProgress.toUtf8().constData(), 0, kProgress::kIndeterminateProgress);
            token.reportProgress(0, 0, QStringLiteral("读取 Win32 服务列表"));
            enumerateServiceList(result.rows.get(), &result.errorText, shouldStop);
            if (shouldStop()) { result.stopped = true; return result; }
            result.success = result.errorText.trimmed().isEmpty();
            // 排序阶段没有可报告的总量：任务卡片保持忙碌滑块，不写固定百分比。
            kPro.set(input.progressPid, input.sortProgress.toUtf8().constData(), 0, kProgress::kIndeterminateProgress);
            token.reportProgress(0, 0, QStringLiteral("整理服务列表数据"));
            std::sort(result.rows->begin(), result.rows->end(), [](const ServiceEntry& left, const ServiceEntry& right) {
                const int display = QString::compare(left.displayNameText, right.displayNameText, Qt::CaseInsensitive);
                return display == 0 ? QString::compare(left.serviceNameText, right.serviceNameText, Qt::CaseInsensitive) < 0 : display < 0;
            });
            if (shouldStop()) result.stopped = true;
            return result;
        },
        [this, refreshEvent](const ServiceRefreshResult& result, const std::uint64_t generation) {
            const bool applied = applyRefreshResult(result, generation);
            if (result.stopped) return applied;
            if (result.success) info << refreshEvent << "[ServiceDock] 后台刷新服务列表成功。" << eol;
            else err << refreshEvent << "[ServiceDock] 后台刷新服务列表失败, error=" << result.errorText.toStdString() << eol;
            return applied;
        },
        [this](std::exception_ptr) {
            const bool queued = m_refreshQueued;
            m_refreshInProgress = false;
            m_refreshQueued = queued;
            // 后台异常：收起进度行并清除停止标记，保留上次列表。
            finishRefreshProgressStrip(this);
            setProperty(kRefreshCancelRequestedProperty, false);
            m_refreshOutcome = ServiceRefreshOutcome::Dropped;
            updateSummaryText();
            if (queued) QTimer::singleShot(0, this, [this]() { if (!m_refreshInProgress && m_refreshQueued) requestAsyncRefresh(false); });
        },
        [pid = m_progressPid, stoppedProgress, droppedProgress](const ks::ui::AsyncOperationOutcome outcome) {
            if (outcome != ks::ui::AsyncOperationOutcome::Applied)
                kPro.set(pid, (outcome == ks::ui::AsyncOperationOutcome::DeliveryDropped ? droppedProgress : stoppedProgress).toUtf8().constData(), 0, 100.0f);
        });
    if (!ticket) reconcileRefreshState();
}

bool ServiceDock::applyRefreshResult(const ServiceRefreshResult& result, const std::uint64_t ticket)
{
    if (!m_refreshOperation->isCurrent(ticket)) return true;
    if (result.stopped)
    {
        m_refreshInProgress = false;
        m_refreshQueued = false;
        // 后台在逐项检查之间收到停止请求：收起进度行。
        finishRefreshProgressStrip(this);
        setProperty(kRefreshCancelRequestedProperty, false);
        kPro.set(result.progressPid, ks::i18n::sourceText(QStringLiteral("服务刷新已停止")).toUtf8().constData(), 0, 100.0f);
        m_refreshOutcome = ServiceRefreshOutcome::Stopped;
        updateSummaryText();
        return true;
    }
    if (ks::ui::IsTableUiCommitBlockedByContextMenu({m_serviceTable}))
    {
        const QPointer<ServiceDock> safeThis(this);
        ks::ui::DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("service-table-refresh-apply"), {m_serviceTable},
            [safeThis, result, ticket]() {
                if (!safeThis || !safeThis->m_refreshOperation->isCurrent(ticket)) return;
                if (safeThis->applyRefreshResult(result, ticket) && safeThis) safeThis->m_refreshOperation->completeDeferred(ticket);
            });
        return false;
    }
    const QPointer<ServiceDock> guarded(this);
    const QString& errorText = result.errorText;
    const bool success = result.success;
    m_serviceList = std::move(*result.rows);
    m_detailServiceStates.clear();
    m_serviceIndexByName.clear();
    m_serviceIndexByName.reserve(static_cast<qsizetype>(m_serviceList.size()));
    for (int index = 0; index < static_cast<int>(m_serviceList.size()); ++index)
    {
        const QString key = m_serviceList[static_cast<std::size_t>(index)].serviceNameText.toCaseFolded();
        if (!m_serviceIndexByName.contains(key)) m_serviceIndexByName.insert(key, index);
        m_detailServiceStates.insert(key, m_serviceList[static_cast<std::size_t>(index)].currentState);
    }
    // 页底摘要的结局在落表前确定，落表末尾的筛选刷新就能直接显示本轮摘要：
    // - 成功：完成；
    // - 有服务行但带错误：只有注册表交叉检查失败，服务管理器的行有效，按不完整显示（不弹框）；
    // - 没有服务行：服务管理器枚举失败，摘要行显示失败并保留弹框。
    // listUsable：本轮列表是否可用（成功，或只有注册表交叉检查失败）。
    const bool listUsable = success || !m_serviceList.empty();
    m_refreshOutcome = listUsable ? ServiceRefreshOutcome::Completed : ServiceRefreshOutcome::Failed;
    m_refreshOutcomeText = success ? QString() : errorText;
    if (listUsable)
    {
        m_serviceListSampledAt = QDateTime::currentDateTime();
        m_serviceRefreshElapsedMs = m_serviceRefreshTimer.isValid() ? m_serviceRefreshTimer.elapsed() : -1;
    }
    rebuildServiceTable();
    // 新列表已落表：在可能弹出的失败提示之前收起进度行。
    finishRefreshProgressStrip(this);

    if (isVisible() && !m_pendingFocusServiceName.trimmed().isEmpty())
    {
        const QString pendingNameText = m_pendingFocusServiceName;
        m_pendingFocusServiceName.clear();
        focusServiceByName(pendingNameText);
    }

    if (listUsable)
    {
        if (m_progressPid != 0)
        {
            kPro.set(m_progressPid, "服务刷新完成", 0, 100.0f);
        }
    }
    else
    {
        // 摘要行已在落表时显示失败原因；服务管理器枚举失败时列表为空，仍弹框提示。
        updateSummaryText();
        if (m_progressPid != 0)
        {
            kPro.set(m_progressPid, "服务刷新失败", 0, 100.0f);
        }
        QMessageBox::warning(
            this,
            QStringLiteral("服务管理"),
            QStringLiteral("服务列表刷新失败：\n%1").arg(errorText));
        if (!guarded) return true;
    }

    m_refreshInProgress = false;
    // 页面隐藏时落表会推迟到下次显示，这里按本轮结局再刷新一次摘要与筛选计数。
    updateSummaryText();

    if (m_refreshQueued)
    {
        requestAsyncRefresh(false);
    }
    return true;
}

void ServiceDock::applyServiceUpdateToCache(const ServiceEntry& updatedEntry)
{
    const int entryIndex = findServiceIndexByName(updatedEntry.serviceNameText);
    if (entryIndex >= 0 && entryIndex < static_cast<int>(m_serviceList.size()))
    {
        m_serviceList[static_cast<std::size_t>(entryIndex)] = updatedEntry;
        m_detailServiceStates.insert(updatedEntry.serviceNameText.toCaseFolded(), updatedEntry.currentState);
    }
}

void ServiceDock::hideEvent(QHideEvent* event)
{
    m_detailPendingReceipt = false;
    m_detailOperation->cancel();
    QWidget::hideEvent(event);
}
