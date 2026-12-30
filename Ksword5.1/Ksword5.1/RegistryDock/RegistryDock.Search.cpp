#include "RegistryDock.h"
#include "RegistryWorkbenchAccess.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/AsyncOperation.h"
#include "../UI/AsyncCleanupRegistry.h"
#include "../UI/InlineProgressRun.h"
#include "../UI/InlineProgressStrip.h"

#include <QApplication>
#include <QBoxLayout>
#include <QCheckBox>
#include <QComboBox>
#include <QElapsedTimer>
#include <QLineEdit>
#include <QLabel>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QTabWidget>
#include <QTableWidget>
#include <QTimer>

namespace
{
    // kSearchProgressSlot：注册表搜索进度行的槽位标识；进度行位于搜索条件行与结果区之间。
    constexpr const char* kSearchProgressSlot = "registry_search";
    // kSearchProgressOwner：搜索进度行的所有者标签。
    const QString kSearchProgressOwner = QStringLiteral("registry_search");

    // ensureSearchProgressStrip 作用：取回（必要时创建）搜索进度行，插在冻结的搜索请求说明下方。
    // 调用方式：startSearchAsync 在提交搜索前调用。
    // 传入：requestLabel 为搜索请求说明标签，它和搜索条件行、结果分割器同属一个纵向布局。
    // 传出：进度行指针；说明标签或其布局缺失时返回 nullptr，调用方跳过进度显示。
    ks::ui::InlineProgressStrip* ensureSearchProgressStrip(QLabel* requestLabel)
    {
        QWidget* const host = requestLabel != nullptr ? requestLabel->parentWidget() : nullptr;
        QBoxLayout* const layout = host != nullptr ? qobject_cast<QBoxLayout*>(host->layout()) : nullptr;
        ks::ui::InlineProgressStrip* const strip =
            ks::ui::EnsureInlineProgressSlot(host, layout, requestLabel, kSearchProgressSlot);
        if (strip != nullptr)
        {
            // 左右留白与搜索条件行一致（6px / 3px），进度文字和输入框左边缘对齐。
            strip->setContentsMargins(6, 3, 6, 3);
        }
        return strip;
    }
}

void RegistryDock::startSearchAsync()
{
    if (m_searchRunning.load()) return;
    QString keyword = m_searchEdit->text();
    if (keyword.isEmpty()) return;
    SearchOptions options;
    options.searchKeyName = m_matchKeysCheck->isChecked();
    options.searchValueName = m_matchNamesCheck->isChecked();
    options.searchValueData = m_matchDataCheck->isChecked();
    options.caseSensitive = m_matchCaseCheck->isChecked();
    options.exactMatch = m_matchExactCheck->isChecked();
    options.recursive = m_searchScopeCombo->currentData().toInt() != 0;
    options.viewBits = m_viewBits;
    options.valueType = m_searchTypeCombo->currentData().toInt();
    if (!options.searchKeyName && !options.searchValueName && !options.searchValueData)
    { QMessageBox::information(this, QStringLiteral("搜索"), QStringLiteral("至少选择一种搜索范围。")); return; }
    if (keyword.startsWith(QStringLiteral("hex:"), Qt::CaseInsensitive))
    {
        QString pattern = keyword.mid(4);
        pattern.remove(QRegularExpression(QStringLiteral("\\s+")));
        if (pattern.isEmpty() || (pattern.size() % 2) != 0
            || !QRegularExpression(QStringLiteral("^[0-9a-fA-F]+$")).match(pattern).hasMatch())
        { QMessageBox::warning(this, QStringLiteral("搜索"), QStringLiteral("hex: 后请输入成对的十六进制字节。")); return; }
        options.binaryPattern = QByteArray::fromHex(pattern.toLatin1());
        options.searchKeyName = false;
        options.searchValueName = false;
        options.searchValueData = true;
    }
    QStringList roots;
    if (m_searchScopeCombo->currentData().toInt() == 2)
        roots = {QStringLiteral("HKEY_CLASSES_ROOT"), QStringLiteral("HKEY_CURRENT_USER"),
            QStringLiteral("HKEY_LOCAL_MACHINE"), QStringLiteral("HKEY_USERS"), QStringLiteral("HKEY_CURRENT_CONFIG")};
    else roots.append(m_currentPath);
    const bool r0 = shouldUseRegistryR0();
    options.generation = ++m_searchGeneration;
    auto session = std::make_shared<SearchSession>();
    session->generation = options.generation;
    session->keyword = keyword;
    session->roots = roots;
    session->inputIdentity = searchInputIdentity();
    session->options = options;
    session->requestedR0 = r0;
    session->scope = m_searchScopeCombo->currentData().toInt();
    session->startedAt = QDateTime::currentDateTime();
    auto lease = ks::ui::AsyncCleanupRegistry::global().acquire([session]() { session->stopping.store(true); });
    if (!lease) { updateStatusBar(QStringLiteral("宿主正在关闭，注册表搜索未提交。")); return; }
    auto retired = std::move(m_searchSession);
    if (retired) QThreadPool::globalInstance()->start([retired]() {});
    m_searchSession = session;
    m_searchRunning.store(true);
    m_searchSkipped.store(0);
    m_searchDropped.store(0);
    m_searchScannedKeys = 0;
    m_searchHitCount = 0;
    m_lastSearchStopped = false;
    m_lastSearchFailed = false;
    m_searchResultTable->setRowCount(0);
    m_rightTabWidget->setCurrentWidget(m_searchResultTable);
    updateSearchRequestSummary();
    m_searchButton->setEnabled(false);
    m_stopSearchButton->setEnabled(true);
    m_searchFlushTimer->start();
    m_progressPid = kPro.add(this, "注册表", "搜索");
    session->progressPid = m_progressPid;
    // 搜索总键数事先未知，任务卡片显示忙碌滑块，结束时由结果刷新逻辑置为 100%。
    kPro.set(m_progressPid, "搜索中", 0, kProgress::kIndeterminateProgress);

    // ===================== 页内搜索进度行 =====================
    // strip：搜索条件行下方的进度行；runId：本次搜索的进度轮次号，旧搜索的迟到更新据此丢弃。
    const QPointer<ks::ui::InlineProgressStrip> strip(ensureSearchProgressStrip(m_searchRequestLabel));
    const quint64 runId = ks::ui::BeginInlineProgressRun(strip.data(), kSearchProgressOwner,
        ks::i18n::sourceText(QStringLiteral("搜索中：扫描 %1 键，命中 %2 项。")).arg(0).arg(0), 0);
    if (!strip.isNull() && runId != 0)
    {
        // 取消按钮与“停止搜索”按钮走同一条停止路径，已列出的结果保留。
        const QPointer<RegistryDock> guardedDock(this);
        strip->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止搜索")));
        strip->setCancelHandler([guardedDock]() {
            if (!guardedDock.isNull()) guardedDock->stopSearch(false);
        });
    }
    // weakSession：只用于在进度回调里读取命中数，不延长会话寿命（旧会话仍在后台线程释放）。
    const std::weak_ptr<SearchSession> weakSession = session;
    m_searchOperation->setProgressCallback([strip, runId, weakSession](const ks::ui::AsyncProgress& progress) {
        // 进度行已被新搜索占用或已结束时丢弃本次更新。
        if (strip.isNull() || !ks::ui::IsInlineProgressRunCurrent(strip.data(), runId)) return;
        const std::shared_ptr<SearchSession> liveSession = weakSession.lock();
        const qulonglong hitCount = liveSession ? static_cast<qulonglong>(liveSession->hits.load()) : 0;
        // 阶段文字带已扫描键数与命中数；多根键搜索时附带“第几/共几个根键”。
        ks::ui::AsyncProgress shown = progress;
        shown.stageSource = ks::i18n::sourceText(QStringLiteral("搜索中：扫描 %1 键，命中 %2 项。"))
            .arg(static_cast<qulonglong>(progress.done)).arg(hitCount);
        strip->setProgress(shown);
    });

    struct Request {
        QStringList roots; QString keyword; SearchOptions options; bool r0;
        std::shared_ptr<SearchSession> session;
        std::shared_ptr<ks::ui::AsyncCleanupRegistry::Lease> lease;
    } request{roots, keyword, options, r0, session, std::move(lease)};
    struct Result {};
    const auto dispatcher = m_uiDispatcher; // dispatcher：页面投递门禁，供收尾回调回到 UI 线程收起进度行。
    const auto ticket = m_searchOperation->submit<Request, Result>(std::move(request),
        [](const Request& input, const ks::ui::AsyncOperationToken& token) {
            // rootCount / rootIndex：根键总数与当前根键序号；多根键时按根键分阶段报告进度。
            const int rootCount = static_cast<int>(input.roots.size());
            int rootIndex = 0;
            // lastReportedScanned：上次报告时的已扫描键数，只在键数变化时报告，避免逐个值加锁。
            std::size_t lastReportedScanned = static_cast<std::size_t>(-1);
            const auto reportScanned = [&]() {
                const std::size_t scannedNow = input.session->scanned.load();
                if (scannedNow == lastReportedScanned) return;
                lastReportedScanned = scannedNow;
                token.reportProgress(static_cast<qint64>(scannedNow), 0, QString(),
                    rootCount > 1 ? rootIndex : -1, rootCount > 1 ? rootCount : -1);
            };
            // shouldStop 在每个键、每个值之间被调用：顺带报告进度，停止条件保持不变。
            const auto shouldStop = [&]() {
                reportScanned();
                return token.isCanceled() || input.session->stopping.load();
            };
            std::size_t scanned = 0, hits = 0;
            auto terminal = SearchSession::State::Complete;
            try
            {
                for (rootIndex = 0; rootIndex < rootCount; ++rootIndex)
                {
                    const QString& root = input.roots.at(rootIndex);
                    if (shouldStop()) break;
                    const bool useR0 = input.r0 && root != QStringLiteral("HKEY_CLASSES_ROOT")
                        && !root.startsWith(QStringLiteral("HKEY_CLASSES_ROOT\\"), Qt::CaseInsensitive);
                    searchRegistryPath(root, useR0, input.keyword, input.options, input.session, shouldStop, &scanned, &hits);
                }
                terminal = shouldStop() ? SearchSession::State::Stopped : SearchSession::State::Complete;
            }
            catch (...) { terminal = SearchSession::State::Failed; }
            input.session->scanned.store(scanned);
            input.session->hits.store(hits);
            input.session->state.store(terminal);
            return Result{};
        },
        [this, strip, runId](const Result&, std::uint64_t) {
            // 后台扫描已结束：收起进度行，剩余结果行仍由刷新定时器分批写入。
            if (!strip.isNull()) ks::ui::FinishInlineProgressRun(strip.data(), runId);
            flushPendingSearchRows();
            return true;
        },
        [this, session, strip, runId](std::exception_ptr) {
            if (!strip.isNull()) ks::ui::FinishInlineProgressRun(strip.data(), runId);
            session->state.store(SearchSession::State::Failed);
            flushPendingSearchRows();
        },
        [pid = session->progressPid, dispatcher, strip, runId](const ks::ui::AsyncOperationOutcome outcome) {
            if (outcome == ks::ui::AsyncOperationOutcome::Canceled || outcome == ks::ui::AsyncOperationOutcome::OwnerClosed)
                kPro.set(pid, "搜索停止", 0, 100.0f);
            // 收尾可能在后台线程执行：只投递到 UI 线程，由轮次号确认后再收起进度行（切换视图等取消路径）。
            if (dispatcher)
            {
                dispatcher->post([strip, runId]() {
                    if (!strip.isNull()) ks::ui::FinishInlineProgressRun(strip.data(), runId);
                });
            }
        });
    if (!ticket)
    {
        // 搜索未被接受：没有后台任务，立即收起进度行并按失败收尾。
        if (!strip.isNull()) ks::ui::FinishInlineProgressRun(strip.data(), runId);
        session->state.store(SearchSession::State::Failed);
        flushPendingSearchRows();
    }
}

QStringList RegistryDock::searchInputIdentity() const
{
    if (!m_searchScopeCombo) return {};
    const int scope = m_searchScopeCombo->currentData().toInt();
    // Compare editable intent only. The actual R0/Win32 choice is frozen in
    // SearchSession when submitting; rendering/typing must not reopen a device.
    return {m_searchEdit->text(), QString::number(scope), scope == 2 ? QString() : m_currentPath.toCaseFolded(),
        QString::number(m_searchTypeCombo->currentData().toInt()), QString::number(m_viewBits),
        QString::number(m_matchKeysCheck->isChecked()),
        QString::number(m_matchNamesCheck->isChecked()), QString::number(m_matchDataCheck->isChecked()),
        QString::number(m_matchCaseCheck->isChecked()), QString::number(m_matchExactCheck->isChecked())};
}

void RegistryDock::updateSearchRequestSummary()
{
    if (!m_searchRequestLabel) return;
    const auto session = m_searchSession;
    const bool visible = session && session->generation == m_searchGeneration
        && m_rightTabWidget->currentWidget() == m_searchResultTable;
    m_searchRequestLabel->setVisible(visible);
    if (!visible) return;
    const auto tr = [](const char* source) { return ks::i18n::sourceText(QString::fromUtf8(source)); };
    const auto& options = session->options;
    QStringList fields;
    if (options.searchKeyName) fields.append(tr("键名"));
    if (options.searchValueName) fields.append(tr("值名"));
    if (options.searchValueData) fields.append(tr("数据"));
    const QString scope = tr(session->scope == 0 ? "当前键" : session->scope == 2 ? "全部根键" : "当前子树");
    const QString win32View = options.viewBits == 0 ? tr("Win32 / 本机视图")
        : tr("Win32 / %1 位视图").arg(QString::number(options.viewBits));
    const QString source = session->requestedR0
        ? tr("R0 / 本机视图；HKEY_CLASSES_ROOT 使用 %1").arg(win32View) : win32View;
    QString summary = tr("搜索请求：%1；范围：%2（%3）；类型：%4；来源：%5；开始：%6。")
        .arg(session->keyword, scope, session->roots.join(QStringLiteral("; ")),
            options.valueType < 0 ? tr("全部类型") : valueTypeToText(DWORD(options.valueType)),
            source, session->startedAt.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")));
    summary += QLatin1Char('\n') + tr("匹配字段：%1；%2；%3。")
        .arg(fields.join(QStringLiteral(" / ")), tr(options.caseSensitive ? "区分大小写" : "不区分大小写"),
            tr(options.exactMatch ? "完全匹配" : "包含匹配"));
    if (session->inputIdentity != searchInputIdentity())
        summary += QLatin1Char('\n') + tr(session->state.load() == SearchSession::State::Running
            ? "当前条件已改变，尚未执行；正在运行的任务继续使用上述请求。"
            : "当前条件已改变，尚未执行；点击“搜索”后生效。");
    m_searchRequestLabel->setText(summary);
}

void RegistryDock::searchRegistryPath(const QString& start, bool useR0, const QString& keyword,
    const SearchOptions& options, const std::shared_ptr<SearchSession>& session,
    const std::function<bool()>& shouldStop, std::size_t* scanned, std::size_t* hits)
{
    struct Location { QString path; int depth; };
    QVector<Location> stack{{start, 0}};
    const auto sensitivity = options.caseSensitive ? Qt::CaseSensitive : Qt::CaseInsensitive;
    const auto matches = [&](const QString& text) {
        return options.exactMatch ? text.compare(keyword, sensitivity) == 0 : text.contains(keyword, sensitivity);
    };
    const RegistryAccessContext context{options.viewBits, useR0};
    while (!stack.isEmpty() && !shouldStop())
    {
        const Location location = stack.takeLast();
        if (location.depth > options.maximumDepth) { ++session->skipped; continue; }
        RegistryKeyListing listing;
        QString error;
        if (!RegistryWorkbenchAccess::enumerate(location.path, context, &listing, &error, options.recursive))
        { ++session->skipped; continue; }
        if (shouldStop()) break;
        ++*scanned;
        session->scanned.store(*scanned);
        if (!listing.complete) ++session->skipped;
        const QString keyName = location.path.mid(location.path.lastIndexOf(QLatin1Char('\\')) + 1);
        if (options.searchKeyName && options.valueType < 0 && matches(keyName))
        {
            PendingSearchRow row;
            row.viewBits = context.viewBits;
            row.useR0 = context.useR0;
            row.keyPathText = location.path; row.valueNameText = QStringLiteral("<Key>");
            row.valueTypeText = QStringLiteral("<Key>"); row.hitSourceText = QStringLiteral("KeyName");
            row.isKeyResult = true; enqueuePendingSearchRow(session, std::move(row)); ++*hits; session->hits.store(*hits);
        }
        for (auto value : listing.values)
        {
            if (shouldStop()) break;
            if (options.valueType >= 0 && value.type != static_cast<quint32>(options.valueType)) continue;
            bool matched = options.searchValueName && matches(value.name);
            QString source = matched ? QStringLiteral("ValueName") : QString();
            if (!matched && options.searchValueData)
            {
                if (!value.complete)
                {
                    RegistryValueState full;
                    if (!RegistryWorkbenchAccess::read(location.path, value.name, context, &full, &error) || !full.exists || !full.complete)
                    { ++session->skipped; continue; }
                    if (shouldStop()) break;
                    value = std::move(full);
                }
                if (!options.binaryPattern.isEmpty())
                    matched = options.exactMatch ? value.data == options.binaryPattern : value.data.contains(options.binaryPattern);
                else if (value.type == REG_SZ || value.type == REG_EXPAND_SZ || value.type == REG_MULTI_SZ)
                {
                    if ((value.data.size() % 2) != 0) { ++session->skipped; continue; }
                    const QString dataText = QString::fromUtf16(reinterpret_cast<const char16_t*>(value.data.constData()), value.data.size() / 2);
                    if (options.exactMatch)
                    {
                        for (const auto& part : dataText.split(QChar::Null)) if (matches(part)) { matched = true; break; }
                    }
                    else matched = matches(dataText);
                }
                else if (value.type == REG_DWORD || value.type == REG_QWORD) matched = matches(formatValueData(value.type, value.data));
                else matched = options.exactMatch ? value.data == keyword.toUtf8() : value.data.contains(keyword.toUtf8());
                if (matched) source = QStringLiteral("ValueData");
            }
            if (!matched) continue;
            PendingSearchRow row;
            row.viewBits = context.viewBits;
            row.useR0 = context.useR0;
            row.keyPathText = location.path; row.rawValueName = value.name;
            row.valueNameText = value.name.isEmpty() ? QStringLiteral("(默认)") : value.name;
            row.valueTypeText = valueTypeToText(value.type);
            row.valueDataPreviewText = formatValueData(value.type, value.data);
            if (!value.complete) row.valueDataPreviewText += QStringLiteral(" <数据摘要不完整>");
            row.hitSourceText = source + (useR0 ? QStringLiteral(" / R0") : QStringLiteral(" / Win32"));
            enqueuePendingSearchRow(session, std::move(row)); ++*hits; session->hits.store(*hits);
        }
        if (options.recursive)
            for (auto it = listing.subKeys.crbegin(); it != listing.subKeys.crend(); ++it)
            {
                if (stack.size() >= 100000) { ++session->skipped; break; }
                stack.push_back({location.path + QLatin1Char('\\') + *it, location.depth + 1});
            }
    }
}
