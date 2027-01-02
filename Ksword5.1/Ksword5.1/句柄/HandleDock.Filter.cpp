#include "../UI/KeyboardItemActivation.h"
#include "HandleDock.h"
#include "../UI/TableContextMenu.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/ProcessSelector.h"
#include "../UI/PageTour.h" // ks::ui::InstallPageTourHost：规则管理与规则编辑窗口的首次引导
#include "../UI/ParameterForm.h" // ks::ui::ParameterForm：规则编辑窗口的字段行与一行说明
#include "../UI/ParameterWorkspace.h" // ks::ui::SetParameterSectionDescription：规则编辑分区的用途说明
#include "../UI/EnumValueCombo.h" // ks::ui::EnumValueCombo：差异状态的命名取值与选项说明

// ============================================================
// HandleDock.Filter.cpp
// 作用：
// - 承载句柄模块的本地过滤、状态文本与右键菜单逻辑；
// - 避免主 UI 文件过长；
// - 让“枚举”和“本地交互”职责分离。
// ============================================================

#include "../theme.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/InlineProgressRun.h" // ks::ui::BeginInlineProgressRun：导出命中结果借用句柄列表进度行
#include "../UI/InlineProgressStrip.h" // ks::ui::InlineProgressStrip：句柄列表页的共享页内进度行
#include "HandleDockProgress.h" // ks::handle::progress::kListSlot：句柄列表进度行槽位与所有者标签
#include "../KernelDock/KernelAlpcQueryRequest.h" // ksword::kernel_ipc::RequestOpenAlpcQuery：右键“在 ALPC 查询中打开”

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFile>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMenu>
#include <QMessageBox>
#include <QPushButton>
#include <QPointer>
#include <QSaveFile>
#include <QSet>
#include <QSettings>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QTreeWidget>
#include <QTreeWidgetItem>
#include <QVBoxLayout>

#include <algorithm>
#include <functional>
#include <limits>
#include <utility>
#include <QThreadPool>
#include <QTabWidget>
#include <set>

namespace
{
    constexpr std::size_t kHandleRulePageSize = 300;

    QString sanitizeTsvField(QString value)
    {
        value.replace('\t', QStringLiteral("\\t"));
        value.replace('\r', QStringLiteral("\\r"));
        value.replace('\n', QStringLiteral("\\n"));
        value.replace(QChar::Null, QStringLiteral("\\0"));
        qsizetype firstMeaningfulIndex = 0;
        while (firstMeaningfulIndex < value.size()
            && value.at(firstMeaningfulIndex).isSpace())
        {
            ++firstMeaningfulIndex;
        }
        if (firstMeaningfulIndex < value.size()
            && (value.at(firstMeaningfulIndex) == QLatin1Char('=')
                || value.at(firstMeaningfulIndex) == QLatin1Char('+')
                || value.at(firstMeaningfulIndex) == QLatin1Char('-')
                || value.at(firstMeaningfulIndex) == QLatin1Char('@')))
        {
            // 防止进程名、对象名或规则名在电子表格中被解释成公式。
            value.prepend(QLatin1Char('\''));
        }
        return value;
    }

    QString processIdsToText(const QVector<std::uint32_t>& processIds)
    {
        QStringList textList;
        textList.reserve(processIds.size());
        for (const std::uint32_t processId : processIds)
        {
            textList.push_back(QString::number(processId));
        }
        return textList.join(QStringLiteral(", "));
    }

    // appendProcessIdText：
    // - 作用：把一个 PID 追加到规则编辑框“PID 列表”文字的末尾；列表里已有同值 PID 时原样返回；
    // - 调用：规则编辑框里“加入”按钮或进程选择器回车时调用，结果再写回 PID 列表输入框；
    // - 入参 currentText：PID 列表输入框当前文字，可能含用户手敲的任意内容；
    // - 入参 processId：要加入的 PID，调用方保证非 0；
    // - 返回：追加后的文字。拆分方式与保存时的校验一致（逗号、分号、换行、制表符、空格都算分隔），
    //   追加用的分隔符与 processIdsToText 一致（“, ”）；用户已写的其它内容不改写，
    //   无效片段仍交给“保存”时的原有校验提示。
    QString appendProcessIdText(const QString& currentText, const std::uint32_t processId)
    {
        // normalizedText：把各种分隔符统一成空格后的副本，只用于查重，不写回输入框。
        QString normalizedText = currentText;
        normalizedText.replace(',', ' ');
        normalizedText.replace(';', ' ');
        normalizedText.replace('\n', ' ');
        normalizedText.replace('\t', ' ');

        // 逐段按十进制解析，与保存校验同一写法；已有同值 PID 时不重复追加。
        for (const QString& token : normalizedText.split(' ', Qt::SkipEmptyParts))
        {
            // parseOk：当前片段能否按十进制解析成数字。
            bool parseOk = false;
            // tokenValue：当前片段解析出的数值，仅在 parseOk 为真时有意义。
            const quint64 tokenValue = token.toULongLong(&parseOk, 10);
            if (parseOk && tokenValue == processId)
            {
                return currentText;
            }
        }

        // baseText：去掉末尾空白和多余分隔符后的原文，避免拼出 "1, , 2" 这样的空段。
        QString baseText = currentText;
        while (!baseText.isEmpty())
        {
            // lastChar：当前末尾字符，是空白或分隔符时才去掉。
            const QChar lastChar = baseText.back();
            if (!lastChar.isSpace()
                && lastChar != QLatin1Char(',')
                && lastChar != QLatin1Char(';'))
            {
                break;
            }
            baseText.chop(1);
        }

        // 原来为空时直接写这个 PID，否则沿用 processIdsToText 的 “, ” 分隔追加到末尾。
        const QString processIdText = QString::number(processId);
        if (baseText.isEmpty())
        {
            return processIdText;
        }
        return baseText + QStringLiteral(", ") + processIdText;
    }

    bool sameGlobalSettings(
        const ks::handle::HandleFilterGlobalSettings& left,
        const ks::handle::HandleFilterGlobalSettings& right)
    {
        return left.enumMode == right.enumMode
            && left.resolveObjectName == right.resolveObjectName
            && left.nameResolveBudget == right.nameResolveBudget;
    }
}

void HandleDock::applyLocalHandleFilters()
{
    applyLocalHandleFilters(true);
}

HandleDock::HandleFilterResult HandleDock::prepareHandleFilter(
    const HandleFilterRequest& request, const ks::ui::AsyncOperationToken& token)
{
    HandleFilterResult result;
    result.rows = request.rows;
    result.revision = request.revision;
    result.rebuild = request.rebuild;
    result.searchKeyword = request.searchKeyword;
    result.searchOnly = request.searchOnly;
    if (request.searchOnly)
    {
        // 只改了搜索框：规则命中直接沿用请求携带的快照，不重映射类型名、不重跑规则，
        // 只把每条启用规则的命中下标按新关键字再筛一次。
        result.states = request.baseStates;
        for (HandleRuleMatchState& state : result.states)
        {
            if (token.isCanceled()) return result;
            state.summaryItem = nullptr;
            state.loadedCount = 0;
            if (!state.enabled)
            {
                state.visibleRowIndices.clear();
                continue;
            }
            state.visibleRowIndices = filterRowIndicesBySearch(
                result.rows, state.rowIndices, request.searchKeyword, token);
            if (token.isCanceled()) return result;
            result.totalMatches += static_cast<std::size_t>(state.rowIndices.size());
            result.totalVisibleMatches += static_cast<std::size_t>(state.visibleRowIndices.size());
        }
        return result;
    }
    if (!request.typeNames.empty())
    {
        // Any detach/remapping of the complete snapshot happens on the worker.
        for (HandleRow& row : result.rows)
        {
            if (token.isCanceled()) return result;
            const auto found = request.typeNames.find(row.typeIndex);
            if (found != request.typeNames.end() && !found->second.empty())
                row.typeName = QString::fromStdString(found->second);
        }
    }
    std::set<QString> typeNames;
    for (const HandleRow& row : std::as_const(result.rows))
        if (!row.typeName.trimmed().isEmpty()) typeNames.insert(row.typeName);
    result.availableTypes.assign(typeNames.begin(), typeNames.end());
    result.states.reserve(static_cast<std::size_t>(request.rules.size()));
    for (const auto& rule : request.rules)
    {
        if (token.isCanceled()) return result;
        HandleRuleMatchState state;
        state.ruleId = rule.id;
        state.ruleName = rule.name;
        state.enabled = rule.enabled;
        if (rule.enabled)
        {
            for (qsizetype index = 0; index < result.rows.size(); ++index)
            {
                if ((index & 255) == 0 && token.isCanceled()) return result;
                if (handleRowMatchesRule(result.rows.at(index), rule))
                    state.rowIndices.push_back(static_cast<std::size_t>(index));
            }
            result.totalMatches += static_cast<std::size_t>(state.rowIndices.size());
            // 规则命中算完后再叠加搜索框关键字；关键字为空时与 rowIndices 共享同一份数据。
            state.visibleRowIndices = filterRowIndicesBySearch(
                result.rows, state.rowIndices, request.searchKeyword, token);
            if (token.isCanceled()) return result;
            result.totalVisibleMatches += static_cast<std::size_t>(state.visibleRowIndices.size());
        }
        result.states.push_back(std::move(state));
    }
    return result;
}

QVector<std::size_t> HandleDock::filterRowIndicesBySearch(
    const QVector<HandleRow>& rows,
    const QVector<std::size_t>& rowIndices,
    const QString& keyword,
    const ks::ui::AsyncOperationToken& token)
{
    // 没有关键字：直接共享规则命中数组，不做任何复制。
    if (keyword.isEmpty())
    {
        return rowIndices;
    }

    // 预先判断关键字形态：纯数字才比对 PID，0x 开头才比对句柄值，避免逐行格式化字符串。
    bool keywordIsDecimal = true;
    for (const QChar character : keyword)
    {
        if (!character.isDigit())
        {
            keywordIsDecimal = false;
            break;
        }
    }
    const bool keywordHasHexPrefix = keyword.size() > 2
        && keyword.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive);

    // 逐个检查规则命中行；每 256 行看一次取消令牌，新请求到来时尽快退出。
    QVector<std::size_t> matchedIndices;
    for (qsizetype position = 0; position < rowIndices.size(); ++position)
    {
        if ((position & 255) == 0 && token.isCanceled())
        {
            return matchedIndices;
        }
        const std::size_t sourceRowIndex = rowIndices.at(position);
        if (sourceRowIndex >= static_cast<std::size_t>(rows.size()))
        {
            continue;
        }
        if (handleRowMatchesSearch(
            rows.at(static_cast<qsizetype>(sourceRowIndex)),
            keyword,
            keywordIsDecimal,
            keywordHasHexPrefix))
        {
            matchedIndices.push_back(sourceRowIndex);
        }
    }
    return matchedIndices;
}

bool HandleDock::handleRowMatchesSearch(
    const HandleRow& row,
    const QString& keyword,
    const bool keywordIsDecimal,
    const bool keywordHasHexPrefix)
{
    // 对象名（文件、注册表等对象的路径）、对象类型、进程名都按大小写不敏感的子串匹配。
    if (row.objectName.contains(keyword, Qt::CaseInsensitive)
        || row.typeName.contains(keyword, Qt::CaseInsensitive)
        || row.processName.contains(keyword, Qt::CaseInsensitive))
    {
        return true;
    }
    // 纯数字关键字：按十进制 PID 子串匹配，与规则编辑器的 PID 显示一致。
    if (keywordIsDecimal
        && QString::number(row.processId).contains(keyword))
    {
        return true;
    }
    // 0x 开头关键字：按列表中显示的十六进制句柄值匹配。
    if (keywordHasHexPrefix
        && formatHex(row.handleValue, 0).contains(keyword, Qt::CaseInsensitive))
    {
        return true;
    }
    return false;
}

QString HandleDock::currentHandleSearchKeyword() const
{
    // 搜索框尚未创建（构造早期）时视为没有关键字。
    if (m_handleSearchEdit == nullptr)
    {
        return QString();
    }
    return m_handleSearchEdit->text().trimmed();
}

void HandleDock::applyHandleSearchText()
{
    const QString keyword = currentHandleSearchKeyword();
    // 与最近一次提交的关键字相同：对应结果已在准备或已经显示，不重复提交。
    if (keyword == m_requestedHandleSearchKeyword)
    {
        return;
    }
    // 规则结果已作废并正在等待新快照（例如切回已保存规则后需要补采完整快照）：
    // 快照返回后会按搜索框当前文本重新筛选，这里不提交，避免先用旧快照算出一版错误结果。
    if (m_handleFilterPreparationPending && m_refreshInProgress)
    {
        return;
    }
    // 规则结果已就绪时只重算搜索；规则结果仍在准备或上次准备失败时，整轮重算并带上新关键字，
    // 避免用旧的规则命中覆盖排队中的规则变更。对象类型映射未到时沿用“只更新缓存不重建树”的约定。
    const bool canReuseRuleMatches = !m_handleFilterPreparationPending;
    submitHandleFilterRequest(!m_handleRenderDeferredUntilTypeMap, canReuseRuleMatches);
}

void HandleDock::applyLocalHandleFilters(const bool rebuildTable)
{
    submitHandleFilterRequest(rebuildTable, false);
}

void HandleDock::submitHandleFilterRequest(const bool rebuildTable, const bool searchOnly)
{
    if (!m_handleFilterOperation)
    {
        m_handleFilterOperation = std::make_unique<ks::ui::AsyncOperation>(this);
        m_handleFilterOperation->setStateChangedCallback([this]() {
            if (m_handleFilterPreparationPending && !m_handleFilterOperation->isInFlight())
                updateHandleStatusLabel(ks::i18n::sourceText(QStringLiteral("● 句柄筛选失败，请重试应用规则或刷新。")), false);
        });
    }
    const quint64 revision = ++m_handleFilterRevision;
    m_handleFilterPreparationPending = true;
    m_tableWidget->setEnabled(false);
    if (m_exportResultsButton) m_exportResultsButton->setEnabled(false);
    updateHandleStatusLabel(ks::i18n::sourceText(QStringLiteral("● 正在准备句柄筛选结果...")), true);
    HandleFilterRequest request;
    request.rows = m_allRows; // Shared values; no full GUI copy or mutable detach.
    request.rules = m_temporaryFilterActive
        ? QVector<ks::handle::HandleFilterRule>{m_temporaryFilterRule} : m_filterDocument.rules;
    request.typeNames = m_typeNameMapByIndexFromObjectTab;
    request.revision = revision;
    request.rebuild = rebuildTable;
    // 每轮都带上搜索框当前关键字：规则或快照变化后，搜索结果随之按新数据重算。
    request.searchKeyword = currentHandleSearchKeyword();
    request.searchOnly = searchOnly;
    if (searchOnly)
    {
        // 只重算搜索时携带当前规则命中快照；摘要项指针属于界面对象，交给后台前清空。
        request.baseStates = m_ruleMatchStates;
        for (HandleRuleMatchState& baseState : request.baseStates)
        {
            baseState.summaryItem = nullptr;
        }
    }
    // 记录本次提交的关键字，搜索框停顿后若关键字未变就不再重复提交。
    m_requestedHandleSearchKeyword = request.searchKeyword;
    m_handleFilterOperation->submit<HandleFilterRequest, HandleFilterResult>(std::move(request),
        [](const HandleFilterRequest& input, const ks::ui::AsyncOperationToken& token) {
            return prepareHandleFilter(input, token);
        }, [this](const HandleFilterResult& result, std::uint64_t ticket) {
            return applyHandleFilterResult(result, ticket);
        }, [this, revision](std::exception_ptr) {
            if (revision == m_handleFilterRevision)
                updateHandleStatusLabel(ks::i18n::sourceText(QStringLiteral("● 句柄筛选失败，请重试应用规则或刷新。")), false);
        });
}

bool HandleDock::applyHandleFilterResult(const HandleFilterResult& result, const std::uint64_t ticket)
{
    if (result.revision != m_handleFilterRevision) return true;
    const QPointer<HandleDock> guarded(this);
    if (ks::ui::DeferItemViewUiCommitIfContextMenuOpen(this,
        QStringLiteral("handle-rule-prepared-result"), {m_tableWidget},
        [guarded, snapshot = std::make_shared<HandleFilterResult>(result), ticket]() {
            if (!guarded || !guarded->m_handleFilterOperation->isCurrent(ticket)) return;
            if (guarded->applyHandleFilterResult(*snapshot, ticket) && guarded)
                guarded->m_handleFilterOperation->completeDeferred(ticket);
        })) return false;
    auto retiredRows = std::move(m_allRows);
    auto retiredStates = std::move(m_ruleMatchStates);
    m_allRows = result.rows;
    m_ruleMatchStates = result.states; // O(rule count); each complete match vector stays shared.
    // 只重算搜索的结果没有统计类型列表，保留上一轮规则筛选得到的类型列表。
    if (!result.searchOnly)
    {
        m_availableHandleTypeList = result.availableTypes;
    }
    m_totalRuleMatchCount = result.totalMatches;
    // 搜索后的可见条数与本轮实际使用的关键字一起写回，状态栏与规则摘要据此显示“显示/总数”。
    m_totalSearchVisibleCount = result.totalVisibleMatches;
    m_handleSearchKeyword = result.searchKeyword;
    QThreadPool::globalInstance()->start([rows = std::move(retiredRows), states = std::move(retiredStates)]() {});
    m_handleFilterProjectionDirty = true;
    if (result.rebuild && isVisible() && m_tabWidget->currentWidget() == m_handleListPage)
    {
        rebuildHandleTable();
        if (!guarded) return true;
        m_handleFilterProjectionDirty = false;
    }
    m_handleFilterPreparationPending = false;
    m_tableWidget->setEnabled(!m_handleFilterProjectionDirty);
    if (m_exportResultsButton)
        m_exportResultsButton->setEnabled(!m_handleFilterProjectionDirty
            && (!m_exportOperation || !m_exportOperation->isInFlight()));
    updateHandleSummaryStatus();
    return true;
}

void HandleDock::ensureHandleFilterProjection()
{
    if (m_handleFilterPreparationPending || m_handleRenderDeferredUntilTypeMap || !m_handleFilterProjectionDirty
        || !isVisible() || m_tabWidget->currentWidget() != m_handleListPage) return;
    const QPointer<HandleDock> guarded(this);
    rebuildHandleTable();
    if (!guarded) return;
    m_handleFilterProjectionDirty = false;
    m_tableWidget->setEnabled(true);
    if (m_exportResultsButton)
        m_exportResultsButton->setEnabled(!m_exportOperation || !m_exportOperation->isInFlight());
}

bool HandleDock::handleRowMatchesRule(
    const HandleRow& row,
    const ks::handle::HandleFilterRule& rule)
{
    if (!rule.processIds.isEmpty() && !rule.processIds.contains(row.processId))
    {
        return false;
    }
    if (!rule.typeName.trimmed().isEmpty() &&
        row.typeName.compare(rule.typeName.trimmed(), Qt::CaseInsensitive) != 0)
    {
        return false;
    }
    switch (rule.diffStatus)
    {
    case ks::handle::FilterDiffStatus::UserOnly:
        if (row.diffStatus != HandleDiffStatus::UserOnly) return false;
        break;
    case ks::handle::FilterDiffStatus::KernelOnly:
        if (row.diffStatus != HandleDiffStatus::KernelOnly) return false;
        break;
    case ks::handle::FilterDiffStatus::Both:
        if (row.diffStatus != HandleDiffStatus::Both) return false;
        break;
    case ks::handle::FilterDiffStatus::Any:
    default:
        break;
    }
    if (rule.onlyNamed && row.objectName.trimmed().isEmpty())
    {
        return false;
    }

    const QString keyword = rule.keyword.trimmed().toLower();
    if (keyword.isEmpty())
    {
        return true;
    }
    const QString pidValueText = QString::number(row.processId);
    const QString typeIndexText = QString::number(row.typeIndex);
    const QString handleText = QStringLiteral("0x%1")
        .arg(static_cast<qulonglong>(row.handleValue), 0, 16).toLower();
    const QString addressText = QStringLiteral("0x%1")
        .arg(static_cast<qulonglong>(row.objectAddress), 0, 16).toLower();
    const QString accessText = QStringLiteral("0x%1")
        .arg(row.grantedAccess, 8, 16, QChar('0')).toLower();
    return row.processName.toLower().contains(keyword)
        || row.typeName.toLower().contains(keyword)
        || row.objectName.toLower().contains(keyword)
        || pidValueText.contains(keyword)
        || typeIndexText.contains(keyword)
        || handleText.contains(keyword)
        || addressText.contains(keyword)
        || accessText.contains(keyword)
        || decodeGrantedAccessText(row.typeName, row.grantedAccess).toLower().contains(keyword)
        || formatHandleSourceText(row.sourceMode).toLower().contains(keyword)
        || formatHandleDecodeStatusText(row.decodeStatus).toLower().contains(keyword)
        || formatHandleDiffStatusText(row.diffStatus).toLower().contains(keyword);
}

HandleDock::HandleRuleMatchState* HandleDock::findRuleMatchState(const QString& ruleId)
{
    for (HandleRuleMatchState& state : m_ruleMatchStates)
    {
        if (state.ruleId == ruleId)
        {
            return &state;
        }
    }
    return nullptr;
}

const HandleDock::HandleRuleMatchState* HandleDock::findRuleMatchState(const QString& ruleId) const
{
    for (const HandleRuleMatchState& state : m_ruleMatchStates)
    {
        if (state.ruleId == ruleId)
        {
            return &state;
        }
    }
    return nullptr;
}

const ks::handle::HandleFilterRule* HandleDock::findActiveRule(const QString& ruleId) const
{
    if (m_temporaryFilterActive)
    {
        return m_temporaryFilterRule.id == ruleId ? &m_temporaryFilterRule : nullptr;
    }
    for (const ks::handle::HandleFilterRule& rule : m_filterDocument.rules)
    {
        if (rule.id == ruleId)
        {
            return &rule;
        }
    }
    return nullptr;
}

void HandleDock::rebuildRuleSummaryTree()
{
    if (m_tableWidget == nullptr)
    {
        return;
    }
    ++m_processIconResolveGeneration;
    if (m_processIconResolveCancelFlag != nullptr)
    {
        m_processIconResolveCancelFlag->store(true);
    }
    m_processIconResolveCancelFlag = std::make_shared<std::atomic_bool>(false);
    m_tableWidget->clear();

    for (std::size_t ruleIndex = 0; ruleIndex < m_ruleMatchStates.size(); ++ruleIndex)
    {
        HandleRuleMatchState& state = m_ruleMatchStates[ruleIndex];
        auto* summaryItem = new QTreeWidgetItem();
        summaryItem->setData(0, ks::handle::HandleTreeItemKindRole,
            static_cast<int>(ks::handle::HandleTreeItemKind::RuleSummary));
        summaryItem->setData(0, ks::handle::HandleTreeRuleIdRole, state.ruleId);
        summaryItem->setData(0, ks::handle::HandleTreeRuleOrderRole,
            static_cast<qulonglong>(ruleIndex));
        // 摘要文字：停用规则只标停用；搜索框有关键字时显示“搜索后显示数 / 规则命中数”。
        QString summaryText;
        if (!state.enabled)
        {
            summaryText = ks::i18n::sourceText(QStringLiteral("%1 已停用"))
                .arg(state.ruleName);
        }
        else if (m_handleSearchKeyword.isEmpty())
        {
            summaryText = ks::i18n::sourceText(QStringLiteral("%1 命中 %2 条"))
                .arg(state.ruleName).arg(state.rowIndices.size());
        }
        else
        {
            summaryText = ks::i18n::sourceText(QStringLiteral("%1 显示 %2 / %3 条"))
                .arg(state.ruleName)
                .arg(state.visibleRowIndices.size())
                .arg(state.rowIndices.size());
        }
        summaryItem->setText(static_cast<int>(HandleTableColumn::ProcessId), summaryText);
        const ks::handle::HandleFilterRule* rule = findActiveRule(state.ruleId);
        if (rule != nullptr)
        {
            summaryItem->setToolTip(0, buildRuleConditionSummary(*rule));
        }
        for (int column = 0; column < static_cast<int>(HandleTableColumn::Count); ++column)
        {
            summaryItem->setForeground(column, KswordTheme::PrimaryBlueColor);
        }
        // 只有搜索后仍有结果的启用规则才挂占位子项，展开时按批加载可见结果。
        if (state.enabled && !state.visibleRowIndices.empty())
        {
            auto* placeholderItem = new QTreeWidgetItem(summaryItem);
            placeholderItem->setData(0, ks::handle::HandleTreeItemKindRole,
                static_cast<int>(ks::handle::HandleTreeItemKind::LazyPlaceholder));
            placeholderItem->setData(0, ks::handle::HandleTreeRuleIdRole, state.ruleId);
        }
        m_tableWidget->addTopLevelItem(summaryItem);
        state.summaryItem = summaryItem;
        state.loadedCount = 0;
    }

    // 搜索框有关键字时自动展开有结果的规则，输入后直接看到匹配行；
    // 展开会经 itemExpanded 加载第一批（每批 300 条），不会一次创建全部行。
    if (!m_handleSearchKeyword.isEmpty())
    {
        for (const HandleRuleMatchState& state : m_ruleMatchStates)
        {
            if (state.summaryItem != nullptr && state.enabled && !state.visibleRowIndices.empty())
            {
                state.summaryItem->setExpanded(true);
            }
        }
    }

    if (m_tableWidget->topLevelItemCount() > 0)
    {
        m_tableWidget->setCurrentItem(m_tableWidget->topLevelItem(0));
    }
    else
    {
        showHandleDetailPlaceholder(QStringLiteral("没有可用的句柄筛选规则。"));
    }
}

void HandleDock::appendNextRuleResultBatch(const QString& ruleId)
{
    HandleRuleMatchState* state = findRuleMatchState(ruleId);
    if (state == nullptr || state->summaryItem == nullptr || !state->enabled)
    {
        return;
    }
    QTreeWidgetItem* const summaryItem = state->summaryItem;
    for (int childIndex = summaryItem->childCount() - 1; childIndex >= 0; --childIndex)
    {
        QTreeWidgetItem* childItem = summaryItem->child(childIndex);
        const int kind = childItem->data(0, ks::handle::HandleTreeItemKindRole).toInt();
        if (kind == static_cast<int>(ks::handle::HandleTreeItemKind::LazyPlaceholder)
            || kind == static_cast<int>(ks::handle::HandleTreeItemKind::LoadMore))
        {
            delete summaryItem->takeChild(childIndex);
        }
    }
    // 树中只加载搜索后仍可见的行；没有搜索关键字时 visibleRowIndices 与 rowIndices 相同。
    const QVector<std::size_t>& visibleIndices = state->visibleRowIndices;
    if (state->loadedCount >= static_cast<std::size_t>(visibleIndices.size()))
    {
        return;
    }

    const std::size_t batchEnd = std::min(
        state->loadedCount + kHandleRulePageSize,
        static_cast<std::size_t>(visibleIndices.size()));
    QVector<qulonglong> sourceRowIndices;
    QVector<QTreeWidgetItem*> newItems;
    sourceRowIndices.reserve(static_cast<qsizetype>(batchEnd - state->loadedCount));
    newItems.reserve(static_cast<qsizetype>(batchEnd - state->loadedCount));
    for (std::size_t matchIndex = state->loadedCount; matchIndex < batchEnd; ++matchIndex)
    {
        const std::size_t sourceRowIndex = visibleIndices.at(static_cast<qsizetype>(matchIndex));
        QTreeWidgetItem* item = createHandleTreeRow(sourceRowIndex);
        if (item == nullptr)
        {
            continue;
        }
        item->setData(0, ks::handle::HandleTreeRuleIdRole, ruleId);
        if (m_handleSortColumn >= 0 && m_handleSortColumn < static_cast<int>(HandleTableColumn::Count))
        {
            int first = 0;
            int last = summaryItem->childCount();
            while (first < last)
            {
                const int middle = first + (last - first) / 2;
                if (handleTreeRowLessThan(item, summaryItem->child(middle), m_handleSortColumn, m_handleSortOrder))
                    last = middle;
                else first = middle + 1;
            }
            summaryItem->insertChild(first, item);
        }
        else summaryItem->addChild(item);
        sourceRowIndices.push_back(static_cast<qulonglong>(sourceRowIndex));
        newItems.push_back(item);
    }
    state->loadedCount = batchEnd;
    if (state->loadedCount < static_cast<std::size_t>(visibleIndices.size()))
    {
        auto* loadMoreItem = new QTreeWidgetItem(summaryItem);
        loadMoreItem->setData(0, ks::handle::HandleTreeItemKindRole,
            static_cast<int>(ks::handle::HandleTreeItemKind::LoadMore));
        loadMoreItem->setData(0, ks::handle::HandleTreeRuleIdRole, ruleId);
        loadMoreItem->setText(
            0,
            ks::i18n::sourceText(QStringLiteral("继续加载（已显示 %1 / %2）"))
                .arg(state->loadedCount)
                .arg(visibleIndices.size()));
        loadMoreItem->setForeground(0, KswordTheme::PrimaryBlueColor);
    }
    scheduleProcessIconResolution(sourceRowIndices, newItems);
}

bool HandleDock::handleTreeRowLessThan(QTreeWidgetItem* left, QTreeWidgetItem* right,
    const int column, const Qt::SortOrder order) const
{
    const std::size_t leftIndex = static_cast<std::size_t>(
        left->data(0, ks::handle::HandleTreeSourceRowIndexRole).toULongLong());
    const std::size_t rightIndex = static_cast<std::size_t>(
        right->data(0, ks::handle::HandleTreeSourceRowIndexRole).toULongLong());
    if (leftIndex >= static_cast<std::size_t>(m_allRows.size())
        || rightIndex >= static_cast<std::size_t>(m_allRows.size()))
    {
        return false;
    }
    const HandleRow& leftRow = m_allRows.at(leftIndex);
    const HandleRow& rightRow = m_allRows.at(rightIndex);
    int comparison = 0;
    switch (static_cast<HandleTableColumn>(column))
    {
    case HandleTableColumn::ProcessId:
        comparison = leftRow.processId < rightRow.processId ? -1 : leftRow.processId > rightRow.processId ? 1 : 0;
        break;
    case HandleTableColumn::HandleValue:
        comparison = leftRow.handleValue < rightRow.handleValue ? -1 : leftRow.handleValue > rightRow.handleValue ? 1 : 0;
        break;
    case HandleTableColumn::TypeIndex:
        comparison = leftRow.typeIndex < rightRow.typeIndex ? -1 : leftRow.typeIndex > rightRow.typeIndex ? 1 : 0;
        break;
    case HandleTableColumn::ObjectAddress:
        comparison = leftRow.objectAddress < rightRow.objectAddress ? -1 : leftRow.objectAddress > rightRow.objectAddress ? 1 : 0;
        break;
    case HandleTableColumn::GrantedAccess:
        comparison = leftRow.grantedAccess < rightRow.grantedAccess ? -1 : leftRow.grantedAccess > rightRow.grantedAccess ? 1 : 0;
        break;
    case HandleTableColumn::HandleCount:
        comparison = leftRow.handleCount < rightRow.handleCount ? -1 : leftRow.handleCount > rightRow.handleCount ? 1 : 0;
        break;
    case HandleTableColumn::PointerCount:
        comparison = leftRow.pointerCount < rightRow.pointerCount ? -1 : leftRow.pointerCount > rightRow.pointerCount ? 1 : 0;
        break;
    default:
        comparison = QString::localeAwareCompare(left->text(column), right->text(column));
        break;
    }
    return order == Qt::AscendingOrder ? comparison < 0 : comparison > 0;
}

void HandleDock::sortLoadedRuleRows(const int column, const Qt::SortOrder order)
{
    if (column < 0 || column >= static_cast<int>(HandleTableColumn::Count))
    {
        return;
    }
    for (HandleRuleMatchState& state : m_ruleMatchStates)
    {
        QTreeWidgetItem* summaryItem = state.summaryItem;
        if (summaryItem == nullptr || summaryItem->childCount() < 2)
        {
            continue;
        }
        QList<QTreeWidgetItem*> handleItems;
        QList<QTreeWidgetItem*> trailingItems;
        while (summaryItem->childCount() > 0)
        {
            QTreeWidgetItem* childItem = summaryItem->takeChild(0);
            if (childItem->data(0, ks::handle::HandleTreeItemKindRole).toInt() ==
                static_cast<int>(ks::handle::HandleTreeItemKind::HandleRow))
            {
                handleItems.push_back(childItem);
            }
            else
            {
                trailingItems.push_back(childItem);
            }
        }
        const auto compareItems = [this, column, order](QTreeWidgetItem* left, QTreeWidgetItem* right)
        { return handleTreeRowLessThan(left, right, column, order); };
        std::stable_sort(handleItems.begin(), handleItems.end(), compareItems);
        summaryItem->addChildren(handleItems);
        summaryItem->addChildren(trailingItems);
    }
}

QString HandleDock::kernelTableTargetHintText()
{
    return ks::i18n::sourceText(QStringLiteral(
        "内核句柄表一次只能查一个进程。请先换其它枚举来源，右键一行选“只看此进程”，再切回内核句柄表。"));
}

void HandleDock::updateHandleSummaryStatus()
{
    // 内核句柄表没有唯一目标进程时结果必为空：状态行直接写原因和做法，并使用警告色。
    if (m_lastKernelTableTargetMissing)
    {
        updateHandleStatusLabel(
            QStringLiteral("● ") + kernelTableTargetHintText(),
            false,
            true);
        return;
    }

    QString statusText = ks::i18n::sourceText(
        QStringLiteral("● 已匹配 %1 条结果 | 规则:%2 | 快照:%3"))
        .arg(m_totalRuleMatchCount)
        .arg(m_ruleMatchStates.size())
        .arg(m_allRows.size());
    // 搜索框有关键字时追加“搜索后显示数 / 规则命中总数”，与规则摘要的计数一致。
    if (!m_handleSearchKeyword.isEmpty())
    {
        statusText += ks::i18n::sourceText(QStringLiteral(" | 搜索后显示 %1 / %2 条"))
            .arg(m_totalSearchVisibleCount)
            .arg(m_totalRuleMatchCount);
    }
    if (m_temporaryFilterActive)
    {
        statusText += ks::i18n::sourceText(QStringLiteral(" | 临时筛选"));
        // 临时筛选同时写出正在只看的 PID，退出入口是工具栏的“返回已保存筛选器”。
        if (!m_temporaryFilterRule.processIds.isEmpty())
        {
            statusText += QLatin1Char(' ');
            statusText += ks::i18n::sourceText(QStringLiteral("PID：%1"))
                .arg(processIdsToText(m_temporaryFilterRule.processIds));
        }
    }
    if (!m_lastRefreshDiagnosticText.trimmed().isEmpty())
    {
        statusText += QStringLiteral(" | 有诊断");
    }
    updateHandleStatusLabel(statusText, false);
}

void HandleDock::loadFilterConfiguration()
{
    QSettings settings;
    const QByteArray storedJson = settings.value(
        QStringLiteral("HandleDock/FilterConfigurationV1")).toByteArray();
    if (storedJson.isEmpty())
    {
        m_filterDocument = ks::handle::CreateDefaultHandleFilterDocument();
        if (!m_filterDocument.rules.isEmpty())
        {
            m_filterDocument.rules.front().name =
                ks::i18n::sourceText(QStringLiteral("全部句柄"));
        }
        saveFilterConfiguration();
        return;
    }

    ks::handle::HandleFilterDocument loadedDocument;
    QStringList warningList;
    QString errorText;
    if (!ks::handle::DeserializeHandleFilterDocument(
        storedJson,
        &loadedDocument,
        &warningList,
        &errorText))
    {
        m_filterDocument = ks::handle::CreateDefaultHandleFilterDocument();
        if (!m_filterDocument.rules.isEmpty())
        {
            m_filterDocument.rules.front().name =
                ks::i18n::sourceText(QStringLiteral("全部句柄"));
        }
        kLogEvent loadFilterEvent;
        warn << loadFilterEvent
            << "[HandleDock] loadFilterConfiguration: invalid saved configuration, reset to default: "
            << errorText.toStdString()
            << eol;
        saveFilterConfiguration();
        return;
    }
    m_filterDocument = std::move(loadedDocument);
}

void HandleDock::saveFilterConfiguration() const
{
    ks::handle::HandleFilterDocument storedDocument = m_filterDocument;
    storedDocument.exportedAtUtc = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    QString errorText;
    const QByteArray jsonBytes =
        ks::handle::SerializeHandleFilterDocument(storedDocument, &errorText);
    if (jsonBytes.isEmpty())
    {
        kLogEvent saveFilterEvent;
        err << saveFilterEvent
            << "[HandleDock] saveFilterConfiguration: "
            << errorText.toStdString()
            << eol;
        return;
    }
    QSettings settings;
    settings.setValue(QStringLiteral("HandleDock/FilterConfigurationV1"), jsonBytes);
}

void HandleDock::applyFilterGlobalSettingsToControls()
{
    if (m_enumModeCombo == nullptr || m_resolveNameCheckBox == nullptr || m_nameBudgetSpinBox == nullptr)
    {
        return;
    }
    const QSignalBlocker enumBlocker(m_enumModeCombo);
    const QSignalBlocker resolveBlocker(m_resolveNameCheckBox);
    const QSignalBlocker budgetBlocker(m_nameBudgetSpinBox);
    const int enumValue = static_cast<int>(m_filterDocument.globalSettings.enumMode);
    const int enumIndex = m_enumModeCombo->findData(enumValue);
    m_enumModeCombo->setCurrentIndex(enumIndex >= 0 ? enumIndex : 1);
    m_resolveNameCheckBox->setChecked(m_filterDocument.globalSettings.resolveObjectName);
    m_nameBudgetSpinBox->setValue(m_filterDocument.globalSettings.nameResolveBudget);
    // 下拉信号在上方被屏蔽，这里手动按恢复/导入后的枚举来源同步“差异”列显隐。
    applyDiffColumnVisibilityForEnumMode();
}

void HandleDock::collectFilterGlobalSettingsFromControls()
{
    if (m_enumModeCombo == nullptr || m_resolveNameCheckBox == nullptr || m_nameBudgetSpinBox == nullptr)
    {
        return;
    }
    const int enumValue = m_enumModeCombo->currentData().toInt();
    switch (static_cast<ks::handle::FilterEnumMode>(enumValue))
    {
    case ks::handle::FilterEnumMode::UserSnapshot:
    case ks::handle::FilterEnumMode::KernelHandleTable:
    case ks::handle::FilterEnumMode::DuplicateHandle:
        m_filterDocument.globalSettings.enumMode =
            static_cast<ks::handle::FilterEnumMode>(enumValue);
        break;
    default:
        m_filterDocument.globalSettings.enumMode = ks::handle::FilterEnumMode::DuplicateHandle;
        break;
    }
    m_filterDocument.globalSettings.resolveObjectName = m_resolveNameCheckBox->isChecked();
    m_filterDocument.globalSettings.nameResolveBudget = m_nameBudgetSpinBox->value();
}

QString HandleDock::buildRuleConditionSummary(
    const ks::handle::HandleFilterRule& rule) const
{
    QStringList conditionList;
    if (!rule.processIds.isEmpty())
    {
        conditionList.push_back(
            ks::i18n::sourceText(QStringLiteral("PID：%1"))
                .arg(processIdsToText(rule.processIds)));
    }
    if (!rule.keyword.trimmed().isEmpty())
    {
        conditionList.push_back(
            ks::i18n::sourceText(QStringLiteral("关键字：%1"))
                .arg(rule.keyword.trimmed()));
    }
    if (!rule.typeName.trimmed().isEmpty())
    {
        conditionList.push_back(
            ks::i18n::sourceText(QStringLiteral("对象类型：%1"))
                .arg(rule.typeName.trimmed()));
    }
    switch (rule.diffStatus)
    {
    case ks::handle::FilterDiffStatus::UserOnly:
        conditionList.push_back(ks::i18n::sourceText(QStringLiteral("差异：仅用户态可见")));
        break;
    case ks::handle::FilterDiffStatus::KernelOnly:
        conditionList.push_back(ks::i18n::sourceText(QStringLiteral("差异：仅内核可见")));
        break;
    case ks::handle::FilterDiffStatus::Both:
        conditionList.push_back(ks::i18n::sourceText(QStringLiteral("差异：两者均可见")));
        break;
    case ks::handle::FilterDiffStatus::Any:
    default:
        break;
    }
    if (rule.onlyNamed)
    {
        conditionList.push_back(ks::i18n::sourceText(QStringLiteral("仅命名对象")));
    }
    return conditionList.isEmpty()
        ? ks::i18n::sourceText(QStringLiteral("全部句柄"))
        : conditionList.join(QStringLiteral("；"));
}

bool HandleDock::showRuleEditorDialog(
    ks::handle::HandleFilterRule* ruleInOut,
    const QVector<ks::handle::HandleFilterRule>& existingRules)
{
    if (ruleInOut == nullptr)
    {
        return false;
    }

    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("编辑句柄筛选规则"));
    // PID 列表一行同时放输入框、进程选择器和“加入”按钮，初始宽度与规则管理窗一致，避免挤压。
    dialog.resize(760, 520);
    auto* layout = new QVBoxLayout(&dialog);
    ks::ui::StyleSecondaryWindow(&dialog);
    ks::ui::StyleSecondaryContentLayout(layout);

    // content：对话框正文容器，分区之间留 24px，区内行距由 ParameterForm 负责；随后交给滚动容器承担窄窗滚动。
    auto* content = new QWidget(&dialog);
    auto* contentLayout = new QVBoxLayout(content);
    contentLayout->setContentsMargins(0, 0, 0, 0);
    contentLayout->setSpacing(24);

    // createRuleSection：
    // - 作用：创建一个二级窗口分区（标题 + 一行用途说明 + 字段表单）并加入正文；
    // - 调用：本对话框依次创建“规则”“匹配条件”两个分区；
    // - 入参：title 分区标题中文源文；description 分区说明中文源文；
    // - 返回：分区内的字段表单。
    const auto createRuleSection = [content, contentLayout](const QString& title, const QString& description)
    {
        auto* section = new QGroupBox(title, content);
        auto* sectionLayout = new QVBoxLayout(section);
        ks::ui::StyleSecondarySection(section);
        ks::ui::SetParameterSectionDescription(section, description);
        auto* form = new ks::ui::ParameterForm(section);
        sectionLayout->addWidget(form);
        contentLayout->addWidget(section);
        return form;
    };

    // ruleForm：规则自身的名称与启用状态。
    ks::ui::ParameterForm* ruleForm = createRuleSection(
        QStringLiteral("规则"),
        QStringLiteral("规则名称显示在规则列表中，停用后保留但不参与筛选"));
    auto* nameEdit = new QLineEdit(ruleInOut->name, ruleForm);
    ruleForm->addField(
        QStringLiteral("规则名称"),
        nameEdit,
        QStringLiteral("不能为空，与其它规则重名时自动加编号"));
    auto* enabledCheck = new QCheckBox(QStringLiteral("启用此规则"), ruleForm);
    enabledCheck->setChecked(ruleInOut->enabled);
    ruleForm->addWideField(enabledCheck, QStringLiteral("取消勾选可暂时停用，规则内容保持不变"));

    // conditionForm：匹配条件；同一规则内的有效条件同时满足才算命中。
    ks::ui::ParameterForm* conditionForm = createRuleSection(
        QStringLiteral("匹配条件"),
        QStringLiteral("同一规则内的有效条件按 AND 匹配；启用规则之间按 OR 分组展示。"));
    auto* pidEdit = new QLineEdit(processIdsToText(ruleInOut->processIds), conditionForm);
    pidEdit->setPlaceholderText(QStringLiteral("多个 PID 使用逗号或空格分隔，留空表示不限"));

    // pidRowWidget：“PID 列表”这一表单行的横向容器；左侧仍是可手敲的 PID 列表，
    // 右侧是进程选择器和“加入”按钮。紧跟 pidEdit 创建，保证 Tab 键顺序是 PID 列表 → 选择器 → 加入 → 关键字。
    auto* pidRowWidget = new QWidget(conditionForm);
    // 首次引导目标：PID 列表这一行。
    pidRowWidget->setProperty("ks_tour_target", QStringLiteral("ks_handle_rule_pid_row"));
    // pidRowLayout：pidRowWidget 的横向布局；四边留白由外层表单负责，这里只排同一行。
    auto* pidRowLayout = new QHBoxLayout(pidRowWidget);
    pidRowLayout->setContentsMargins(0, 0, 0, 0);

    // pidProcessSelector：从当前进程里挑一个（也可直接输入 PID），点“加入”才写进 PID 列表；本身不改规则。
    auto* pidProcessSelector = new ks::ui::ProcessSelector(pidRowWidget);
    // pidSelectorCombo：选择器内部的可编辑下拉框，用来设置占位提示。
    QComboBox* const pidSelectorCombo = pidProcessSelector->comboBox();
    if (pidSelectorCombo != nullptr && pidSelectorCombo->lineEdit() != nullptr)
    {
        pidSelectorCombo->lineEdit()->setPlaceholderText(
            ks::i18n::sourceText(QStringLiteral("选择进程或输入 PID")));
    }

    // pidAddButton：纯图标“加入”按钮，把选择器解析出的单个 PID 去重追加到 PID 列表末尾。
    auto* pidAddButton = new QPushButton(
        QIcon(QStringLiteral(":/Icon/plus.svg")),
        QString(),
        pidRowWidget);
    pidAddButton->setToolTip(ks::i18n::sourceText(QStringLiteral("把选中的进程 PID 加入列表")));
    KswordTheme::ApplyCompactIconButtonMetrics(pidAddButton);
    ks::ui::ApplyFlatButtonTheme(
        pidAddButton,
        ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid);

    // 输入框与选择器平分剩余宽度，“加入”按钮固定在最右；同排控件统一高度。
    pidRowLayout->addWidget(pidEdit, 1);
    pidRowLayout->addWidget(pidProcessSelector, 1);
    pidRowLayout->addWidget(pidAddButton);
    ks::ui::NormalizeToolbarRow(pidRowLayout);

    // appendSelectedPid：
    // - 作用：读取选择器此刻解析出的单个 PID，去重后追加到 PID 列表输入框；
    // - 调用：点“加入”按钮时触发；
    // - 入参/返回：无。只改对话框里的草稿文字，规则仍要点“保存”才会写回。
    const auto appendSelectedPid = [&dialog, pidEdit, pidProcessSelector]()
    {
        // selectedPid：选择器解析出的 PID；0 表示没选候选、输入不是单个 PID 或同名进程不止一个。
        const std::uint32_t selectedPid = pidProcessSelector->resolvedSinglePid();
        if (selectedPid == 0)
        {
            QMessageBox::warning(
                &dialog,
                ks::i18n::sourceText(QStringLiteral("PID 列表")),
                ks::i18n::sourceText(QStringLiteral("没有选中进程。请先选择一个进程，或输入一个 PID。")));
            return;
        }

        // currentText / appendedText：追加前后的 PID 列表文字；已在列表里时两者相同，不改写输入框。
        const QString currentText = pidEdit->text();
        const QString appendedText = appendProcessIdText(currentText, selectedPid);
        if (appendedText != currentText)
        {
            pidEdit->setText(appendedText);
        }
    };
    // 只由“加入”按钮触发：选择器输入框的回车不接到这里。补全弹层里按回车挑候选时，
    // 输入框先收到的仍是没打完的文字；回车还会传给对话框默认按钮，触发“保存”。
    connect(pidAddButton, &QPushButton::clicked, &dialog, appendSelectedPid);

    // PID 列表行：十进制 PID，保存时逐个校验（0 与超过 32 位的值都视为无效）。
    conditionForm->addField(
        QStringLiteral("PID 列表"),
        pidRowWidget,
        QStringLiteral("十进制 PID，逗号或空格分隔；留空表示不限进程"));

    auto* keywordEdit = new QLineEdit(ruleInOut->keyword, conditionForm);
    keywordEdit->setPlaceholderText(QStringLiteral("不区分大小写，匹配现有句柄搜索字段"));
    conditionForm->addField(
        QStringLiteral("关键字"),
        keywordEdit,
        QStringLiteral("匹配进程名、类型、对象名、句柄值等列；留空不限"));
    auto* typeCombo = new QComboBox(conditionForm);
    typeCombo->setEditable(true);
    typeCombo->addItem(QStringLiteral("全部类型"), QString());
    for (const QString& typeName : m_availableHandleTypeList)
    {
        typeCombo->addItem(typeName, typeName);
    }
    if (ruleInOut->typeName.trimmed().isEmpty())
    {
        typeCombo->setCurrentIndex(0);
    }
    else
    {
        typeCombo->setEditText(ruleInOut->typeName);
    }
    conditionForm->addField(
        QStringLiteral("对象类型"),
        typeCombo,
        QStringLiteral("从列表选择或直接输入类型名；“全部类型”表示不限"));

    // diffCombo：差异状态（R0 句柄表与用户态枚举的比对结果），选项说明在下拉列表悬停时显示。
    auto* diffCombo = new ks::ui::EnumValueCombo(conditionForm);
    // 首次引导目标：差异状态下拉框。
    diffCombo->setProperty("ks_tour_target", QStringLiteral("ks_handle_rule_diff"));
    diffCombo->setRawInputAllowed(false);
    diffCombo->setValueDisplayRadix(0);
    diffCombo->addOption(
        static_cast<int>(ks::handle::FilterDiffStatus::Any),
        QStringLiteral("全部差异"),
        QStringLiteral("不按比对结果筛选"));
    diffCombo->addOption(
        static_cast<int>(ks::handle::FilterDiffStatus::UserOnly),
        QStringLiteral("仅用户态可见"),
        QStringLiteral("只有用户态枚举看到的句柄"));
    diffCombo->addOption(
        static_cast<int>(ks::handle::FilterDiffStatus::KernelOnly),
        QStringLiteral("仅内核可见"),
        QStringLiteral("只有内核句柄表看到的句柄，可能被隐藏"));
    diffCombo->addOption(
        static_cast<int>(ks::handle::FilterDiffStatus::Both),
        QStringLiteral("两者均可见"),
        QStringLiteral("用户态与内核都能看到的句柄"));
    if (!diffCombo->setValue(static_cast<int>(ruleInOut->diffStatus)))
    {
        // 配置里的取值不在列表中时回到“全部差异”，与旧版 findData 失败时取第 0 项一致。
        diffCombo->setValue(static_cast<int>(ks::handle::FilterDiffStatus::Any));
    }
    conditionForm->addField(
        QStringLiteral("差异状态"),
        diffCombo,
        QStringLiteral("仅 Kernel HandleTable 来源会比对；其它来源请选“全部差异”"));

    auto* onlyNamedCheck = new QCheckBox(QStringLiteral("仅匹配对象名非空的句柄"), conditionForm);
    onlyNamedCheck->setChecked(ruleInOut->onlyNamed);
    conditionForm->addWideField(
        onlyNamedCheck,
        QStringLiteral("跳过对象名为空的句柄；未解析对象名时名称均为空"));

    // 两个分区共用同一标签列宽；正文放入共享滚动容器，窄窗口时内部滚动而不挤压字段。
    ks::ui::ParameterForm::alignLabelColumns({ ruleForm, conditionForm });
    contentLayout->addStretch(1);
    layout->addWidget(ks::ui::CreateSecondaryFormScroll(content, &dialog), 1);

    auto* buttonBox = new QDialogButtonBox(
        QDialogButtonBox::Ok | QDialogButtonBox::Cancel,
        &dialog);
    buttonBox->button(QDialogButtonBox::Ok)->setText(QStringLiteral("保存"));
    buttonBox->button(QDialogButtonBox::Cancel)->setText(QStringLiteral("取消"));
    connect(buttonBox, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttonBox, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttonBox);
    ks::ui::StyleSecondaryButtonBox(buttonBox);
    ks::ui::StyleSecondaryFooter(buttonBox);
    // 首次引导：规则编辑窗口没有标签页，页 id 为空串；校验失败重新弹出时沿用同一宿主。
    ks::ui::InstallPageTourHost(&dialog, QStringLiteral("handle_rule_editor"), {});

    while (dialog.exec() == QDialog::Accepted)
    {
        const QString requestedName = nameEdit->text().trimmed();
        if (requestedName.isEmpty())
        {
            QMessageBox::warning(&dialog, QStringLiteral("规则名称"), QStringLiteral("规则名称不能为空。"));
            continue;
        }

        QString normalizedPidText = pidEdit->text();
        normalizedPidText.replace(',', ' ');
        normalizedPidText.replace(';', ' ');
        normalizedPidText.replace('\n', ' ');
        normalizedPidText.replace('\t', ' ');
        QVector<std::uint32_t> processIds;
        QSet<std::uint32_t> seenProcessIds;
        bool invalidPid = false;
        for (const QString& token : normalizedPidText.split(' ', Qt::SkipEmptyParts))
        {
            bool parseOk = false;
            const quint64 value = token.toULongLong(&parseOk, 10);
            if (!parseOk || value == 0 || value > std::numeric_limits<std::uint32_t>::max())
            {
                invalidPid = true;
                break;
            }
            const std::uint32_t processId = static_cast<std::uint32_t>(value);
            if (!seenProcessIds.contains(processId))
            {
                seenProcessIds.insert(processId);
                processIds.push_back(processId);
            }
        }
        if (invalidPid)
        {
            QMessageBox::warning(&dialog, QStringLiteral("PID 列表"), QStringLiteral("PID 列表包含无效值。"));
            continue;
        }

        ruleInOut->name = ks::handle::MakeUniqueHandleFilterRuleName(
            requestedName,
            existingRules,
            ruleInOut->id);
        ruleInOut->enabled = enabledCheck->isChecked();
        ruleInOut->processIds = processIds;
        ruleInOut->keyword = keywordEdit->text().trimmed();
        const QString selectedType = typeCombo->currentText().trimmed();
        const bool allTypesSelected = typeCombo->currentIndex() == 0
            && selectedType == typeCombo->itemText(0).trimmed();
        ruleInOut->typeName = allTypesSelected
            ? QString()
            : selectedType;
        ruleInOut->diffStatus = static_cast<ks::handle::FilterDiffStatus>(
            static_cast<int>(diffCombo->value()));
        ruleInOut->onlyNamed = onlyNamedCheck->isChecked();
        return true;
    }
    return false;
}

void HandleDock::showRuleManagerDialog(const QString& initiallySelectedRuleId)
{
    QDialog dialog(this);
    dialog.setWindowTitle(QStringLiteral("句柄筛选规则管理"));
    dialog.resize(760, 460);
    auto* rootLayout = new QVBoxLayout(&dialog);
    ks::ui::StyleSecondaryWindow(&dialog);
    ks::ui::StyleSecondaryContentLayout(rootLayout);
    auto* contentLayout = new QVBoxLayout();
    auto* ruleList = new QListWidget(&dialog);
    // 首次引导目标：规则列表。
    ruleList->setProperty("ks_tour_target", QStringLiteral("ks_handle_rule_list"));
    ruleList->setContextMenuPolicy(Qt::CustomContextMenu);

    // 管理动作收为紧凑顶部工具行，把原先右侧整列空间交还给规则条件。
    auto* actionLayout = new QHBoxLayout();
    auto* newButton = new QPushButton(QStringLiteral("新建"), &dialog);
    // 首次引导目标：新建规则按钮。
    newButton->setProperty("ks_tour_target", QStringLiteral("ks_handle_rule_new"));
    auto* editButton = new QPushButton(QStringLiteral("编辑"), &dialog);
    auto* copyButton = new QPushButton(QStringLiteral("复制"), &dialog);
    auto* deleteButton = new QPushButton(QStringLiteral("删除"), &dialog);
    auto* toggleButton = new QPushButton(QStringLiteral("启用/停用"), &dialog);
    auto* moveUpButton = new QPushButton(QStringLiteral("上移"), &dialog);
    auto* moveDownButton = new QPushButton(QStringLiteral("下移"), &dialog);
    for (QPushButton* button : {
        newButton, editButton, copyButton, deleteButton,
        toggleButton, moveUpButton, moveDownButton })
    {
        actionLayout->addWidget(button);
        ks::ui::NormalizeToolbarControl(button);
    }
    actionLayout->setSpacing(8);
    actionLayout->addStretch(1);
    contentLayout->addLayout(actionLayout);
    contentLayout->addWidget(ruleList, 1);
    ks::ui::NormalizeToolbarRow(actionLayout);
    rootLayout->addLayout(contentLayout, 1);

    QVector<ks::handle::HandleFilterRule> workingRules = m_filterDocument.rules;
    std::function<void(int)> refreshRuleList =
        [this, ruleList, &workingRules, &refreshRuleList](const int selectedIndex)
        {
            const QSignalBlocker listBlocker(ruleList);
            ruleList->clear();
            for (const ks::handle::HandleFilterRule& rule : workingRules)
            {
                auto* item = new QListWidgetItem(
                    ks::i18n::sourceText(QStringLiteral("%1  [%2]\n%3"))
                        .arg(rule.name)
                        .arg(rule.enabled
                            ? ks::i18n::sourceText(QStringLiteral("启用"))
                            : ks::i18n::sourceText(QStringLiteral("停用")))
                        .arg(buildRuleConditionSummary(rule)),
                    ruleList);
                item->setData(Qt::UserRole, rule.id);
            }
            if (!workingRules.isEmpty())
            {
                ruleList->setCurrentRow(std::clamp(
                    selectedIndex,
                    0,
                    static_cast<int>(workingRules.size()) - 1));
            }
        };

    int initialIndex = 0;
    for (qsizetype ruleIndex = 0; ruleIndex < workingRules.size(); ++ruleIndex)
    {
        if (workingRules.at(ruleIndex).id == initiallySelectedRuleId)
        {
            initialIndex = static_cast<int>(ruleIndex);
            break;
        }
    }
    refreshRuleList(initialIndex);

    connect(ruleList, &QListWidget::customContextMenuRequested, &dialog,
        [ruleList](const QPoint& point)
        {
            QListWidgetItem* item = ruleList->itemAt(point);
            if (item == nullptr)
            {
                return;
            }
            QMenu menu(ruleList);
            menu.setStyleSheet(KswordTheme::ContextMenuStyle());
            QAction* copyAction = menu.addAction(QStringLiteral("复制"));
            if (menu.exec(ruleList->viewport()->mapToGlobal(point)) == copyAction)
            {
                QApplication::clipboard()->setText(item->text());
            }
        });

    connect(newButton, &QPushButton::clicked, &dialog,
        [this, ruleList, &workingRules, &refreshRuleList]()
        {
            ks::handle::HandleFilterRule rule;
            rule.id = ks::handle::CreateHandleFilterRuleId();
            rule.name = ks::handle::MakeUniqueHandleFilterRuleName(
                ks::i18n::sourceText(QStringLiteral("规则 %1"))
                    .arg(workingRules.size() + 1),
                workingRules);
            if (showRuleEditorDialog(&rule, workingRules))
            {
                workingRules.push_back(std::move(rule));
                refreshRuleList(workingRules.size() - 1);
            }
        });
    const auto editCurrentRule =
        [this, ruleList, &workingRules, &refreshRuleList]()
        {
            const int row = ruleList->currentRow();
            if (row < 0 || row >= workingRules.size())
            {
                return;
            }
            ks::handle::HandleFilterRule editedRule = workingRules.at(row);
            if (showRuleEditorDialog(&editedRule, workingRules))
            {
                workingRules[row] = std::move(editedRule);
                refreshRuleList(row);
            }
        };
    connect(editButton, &QPushButton::clicked, &dialog, editCurrentRule);
    ks::ui::InstallKeyboardItemActivation(ruleList);
    connect(ruleList, &QListWidget::itemDoubleClicked, &dialog,
        [editCurrentRule](QListWidgetItem*) { editCurrentRule(); });
    connect(copyButton, &QPushButton::clicked, &dialog,
        [this, ruleList, &workingRules, &refreshRuleList]()
        {
            const int row = ruleList->currentRow();
            if (row < 0 || row >= workingRules.size())
            {
                return;
            }
            ks::handle::HandleFilterRule copiedRule = workingRules.at(row);
            copiedRule.id = ks::handle::CreateHandleFilterRuleId();
            copiedRule.name = ks::handle::MakeUniqueHandleFilterRuleName(
                copiedRule.name + ks::i18n::sourceText(QStringLiteral(" 副本")),
                workingRules);
            workingRules.insert(row + 1, std::move(copiedRule));
            refreshRuleList(row + 1);
        });
    connect(deleteButton, &QPushButton::clicked, &dialog,
        [ruleList, &workingRules, &refreshRuleList]()
        {
            const int row = ruleList->currentRow();
            if (row < 0 || row >= workingRules.size())
            {
                return;
            }
            workingRules.removeAt(row);
            refreshRuleList(std::min(
                row,
                static_cast<int>(workingRules.size()) - 1));
        });
    connect(toggleButton, &QPushButton::clicked, &dialog,
        [ruleList, &workingRules, &refreshRuleList]()
        {
            const int row = ruleList->currentRow();
            if (row < 0 || row >= workingRules.size())
            {
                return;
            }
            workingRules[row].enabled = !workingRules[row].enabled;
            refreshRuleList(row);
        });
    connect(moveUpButton, &QPushButton::clicked, &dialog,
        [ruleList, &workingRules, &refreshRuleList]()
        {
            const int row = ruleList->currentRow();
            if (row <= 0 || row >= workingRules.size())
            {
                return;
            }
            workingRules.swapItemsAt(row, row - 1);
            refreshRuleList(row - 1);
        });
    connect(moveDownButton, &QPushButton::clicked, &dialog,
        [ruleList, &workingRules, &refreshRuleList]()
        {
            const int row = ruleList->currentRow();
            if (row < 0 || row + 1 >= workingRules.size())
            {
                return;
            }
            workingRules.swapItemsAt(row, row + 1);
            refreshRuleList(row + 1);
        });

    auto* buttonBox = new QDialogButtonBox(
        QDialogButtonBox::Ok | QDialogButtonBox::Cancel,
        &dialog);
    buttonBox->button(QDialogButtonBox::Ok)->setText(QStringLiteral("应用"));
    buttonBox->button(QDialogButtonBox::Cancel)->setText(QStringLiteral("取消"));
    connect(buttonBox, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(buttonBox, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    rootLayout->addWidget(buttonBox);
    ks::ui::StyleSecondaryButtonBox(buttonBox);
    // 首次引导：规则管理窗口没有标签页，页 id 为空串。
    ks::ui::InstallPageTourHost(&dialog, QStringLiteral("handle_rule_manager"), {});

    if (dialog.exec() != QDialog::Accepted)
    {
        return;
    }
    m_filterDocument.rules = std::move(workingRules);
    m_temporaryFilterActive = false;
    if (m_returnSavedFilterButton != nullptr)
    {
        m_returnSavedFilterButton->setVisible(false);
    }
    saveFilterConfiguration();
    if (m_snapshotScopedToTemporarySinglePid)
    {
        ++m_handleFilterRevision;
        if (m_handleFilterOperation) m_handleFilterOperation->cancel();
        m_handleFilterPreparationPending = true;
        m_tableWidget->setEnabled(false);
        requestAsyncRefresh(true);
    }
    else
    {
        applyLocalHandleFilters(true);
    }
}

void HandleDock::importFilterConfiguration()
{
    const QString filePath = QFileDialog::getOpenFileName(
        this,
        ks::i18n::sourceText(QStringLiteral("导入句柄筛选配置")),
        QString(),
        ks::i18n::sourceText(QStringLiteral("JSON 配置 (*.json);;所有文件 (*)")));
    if (filePath.isEmpty())
    {
        return;
    }
    QFile sourceFile(filePath);
    if (!sourceFile.open(QIODevice::ReadOnly))
    {
        QMessageBox::warning(
            this,
            ks::i18n::sourceText(QStringLiteral("导入句柄筛选配置")),
            ks::i18n::sourceText(QStringLiteral("无法读取配置文件：%1"))
                .arg(sourceFile.errorString()));
        return;
    }

    ks::handle::HandleFilterDocument importedDocument;
    QStringList warningList;
    QString errorText;
    if (!ks::handle::DeserializeHandleFilterDocument(
        sourceFile.readAll(),
        &importedDocument,
        &warningList,
        &errorText))
    {
        QMessageBox::warning(
            this,
            ks::i18n::sourceText(QStringLiteral("导入句柄筛选配置")),
            ks::i18n::sourceText(QStringLiteral("配置文件无效：%1"))
                .arg(ks::i18n::displayText(errorText)));
        return;
    }

    QMessageBox choiceBox(this);
    choiceBox.setWindowTitle(ks::i18n::sourceText(QStringLiteral("导入句柄筛选配置")));
    choiceBox.setText(ks::i18n::sourceText(QStringLiteral("选择配置导入方式。")));
    QPushButton* replaceButton = choiceBox.addButton(
        ks::i18n::sourceText(QStringLiteral("替换全部")), QMessageBox::AcceptRole);
    QPushButton* appendButton = choiceBox.addButton(
        ks::i18n::sourceText(QStringLiteral("追加导入")), QMessageBox::ActionRole);
    QPushButton* cancelButton = choiceBox.addButton(
        ks::i18n::sourceText(QStringLiteral("取消")), QMessageBox::RejectRole);
    choiceBox.setDefaultButton(replaceButton);
    choiceBox.setEscapeButton(cancelButton);
    choiceBox.exec();
    if (choiceBox.clickedButton() == cancelButton || choiceBox.clickedButton() == nullptr)
    {
        return;
    }

    const ks::handle::HandleFilterGlobalSettings previousGlobalSettings =
        m_filterDocument.globalSettings;
    if (choiceBox.clickedButton() == replaceButton)
    {
        m_filterDocument = std::move(importedDocument);
    }
    else if (choiceBox.clickedButton() == appendButton)
    {
        for (ks::handle::HandleFilterRule importedRule : importedDocument.rules)
        {
            importedRule.id = ks::handle::CreateHandleFilterRuleId();
            importedRule.name = ks::handle::MakeUniqueHandleFilterRuleName(
                importedRule.name,
                m_filterDocument.rules);
            m_filterDocument.rules.push_back(std::move(importedRule));
        }
    }

    m_temporaryFilterActive = false;
    if (m_returnSavedFilterButton != nullptr)
    {
        m_returnSavedFilterButton->setVisible(false);
    }
    applyFilterGlobalSettingsToControls();
    saveFilterConfiguration();
    const bool globalSettingsChanged = !sameGlobalSettings(
        previousGlobalSettings,
        m_filterDocument.globalSettings);
    if (globalSettingsChanged || m_snapshotScopedToTemporarySinglePid)
    {
        requestAsyncRefresh(true);
    }
    else
    {
        applyLocalHandleFilters(true);
    }
    QStringList displayWarningList;
    displayWarningList.reserve(warningList.size());
    for (const QString& warningText : warningList)
    {
        displayWarningList.push_back(ks::i18n::displayText(warningText));
    }
    QMessageBox::information(
        this,
        ks::i18n::sourceText(QStringLiteral("导入句柄筛选配置")),
        displayWarningList.isEmpty()
            ? ks::i18n::sourceText(QStringLiteral("筛选配置已导入。"))
            : ks::i18n::sourceText(QStringLiteral("筛选配置已导入。\n%1"))
                .arg(displayWarningList.join('\n')));
}

void HandleDock::exportFilterConfiguration() const
{
    const QString filePath = QFileDialog::getSaveFileName(
        const_cast<HandleDock*>(this),
        ks::i18n::sourceText(QStringLiteral("导出句柄筛选配置")),
        ks::i18n::sourceText(QStringLiteral("句柄筛选配置.json")),
        ks::i18n::sourceText(QStringLiteral("JSON 配置 (*.json);;所有文件 (*)")));
    if (filePath.isEmpty())
    {
        return;
    }
    ks::handle::HandleFilterDocument exportDocument = m_filterDocument;
    exportDocument.exportedAtUtc = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
    QString errorText;
    const QByteArray jsonBytes =
        ks::handle::SerializeHandleFilterDocument(exportDocument, &errorText);
    if (jsonBytes.isEmpty())
    {
        QMessageBox::warning(
            const_cast<HandleDock*>(this),
            ks::i18n::sourceText(QStringLiteral("导出句柄筛选配置")),
            ks::i18n::displayText(errorText));
        return;
    }
    QSaveFile targetFile(filePath);
    if (!targetFile.open(QIODevice::WriteOnly)
        || targetFile.write(jsonBytes) != jsonBytes.size()
        || !targetFile.commit())
    {
        QMessageBox::warning(
            const_cast<HandleDock*>(this),
            ks::i18n::sourceText(QStringLiteral("导出句柄筛选配置")),
            ks::i18n::sourceText(QStringLiteral("配置文件写入失败：%1"))
                .arg(targetFile.errorString()));
        return;
    }
    QMessageBox::information(
        const_cast<HandleDock*>(this),
        ks::i18n::sourceText(QStringLiteral("导出句柄筛选配置")),
        ks::i18n::sourceText(QStringLiteral("筛选配置已导出。")));
}

void HandleDock::settleExportReceipt(const QString& message, const bool success)
{
    // 导出的每个出口（成功、失败、未取得回执、未提交）都经过这里：先收起导出占用的列表进度行，
    // 随后的结果提示框弹出时不再显示忙碌状态。
    ks::ui::FinishInlineProgressOwner(
        ks::ui::FindInlineProgressSlot(m_handleListPage, ks::handle::progress::kListSlot),
        ks::handle::progress::exportOwner());
    m_exportPendingReceipt = false;
    m_exportReceiptPath.clear();
    if (m_exportResultsButton) m_exportResultsButton->setEnabled(!m_handleFilterPreparationPending && !m_handleFilterProjectionDirty && !m_exportOperation->isInFlight());
    const QString title = ks::i18n::sourceText(QStringLiteral("导出句柄筛选结果"));
    if (success) QMessageBox::information(this, title, message);
    else QMessageBox::warning(this, title, message);
}

void HandleDock::reconcileExportReceipt()
{
    if (m_exportResultsButton) m_exportResultsButton->setEnabled(!m_handleFilterPreparationPending && !m_handleFilterProjectionDirty && !m_exportOperation->isInFlight());
    if (m_exportPendingReceipt && !m_exportOperation->isInFlight())
        settleExportReceipt(ks::i18n::sourceText(QStringLiteral("导出未返回有效回执，请检查目标文件后再重试。"))
            + QLatin1Char('\n') + m_exportReceiptPath);
}

void HandleDock::exportRuleResults(const QString& ruleId)
{
    if (!m_exportOperation)
    {
        m_exportOperation = std::make_unique<ks::ui::AsyncOperation>(this);
        m_exportOperation->setStateChangedCallback([this]() { reconcileExportReceipt(); });
    }
    const QPointer<HandleDock> guarded(this);
    reconcileExportReceipt();
    if (!guarded || m_handleFilterPreparationPending || m_handleFilterProjectionDirty || m_exportOperation->isInFlight()) return;
    const QString filePath = QFileDialog::getSaveFileName(this,
        ks::i18n::sourceText(QStringLiteral("导出句柄筛选结果")), ks::i18n::sourceText(QStringLiteral("句柄筛选结果.tsv")),
        ks::i18n::sourceText(QStringLiteral("TSV 文件 (*.tsv);;所有文件 (*)")));
    if (!guarded || filePath.isEmpty() || m_handleFilterPreparationPending || m_handleFilterProjectionDirty) return;
    reconcileExportReceipt();
    if (!guarded) return;
    if (m_exportOperation->isInFlight())
    {
        QMessageBox::warning(this, ks::i18n::sourceText(QStringLiteral("导出句柄筛选结果")),
            ks::i18n::sourceText(QStringLiteral("本次导出请求未提交，请稍后重试。")));
        return;
    }
    struct Group { QString name; QVector<std::size_t> indices; };
    struct Request {
        QString path; QStringList headers;
        QVector<HandleRow> rows;
        std::vector<Group> groups;
        ks::i18n::SourceTextSnapshot language;
    } request;
    request.path = filePath;
    request.rows = m_allRows; // Complete implicitly shared value snapshot, no GUI row copy.
    request.language = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
    for (const auto& state : m_ruleMatchStates)
        if (state.enabled && (ruleId.isEmpty() || state.ruleId == ruleId))
            request.groups.push_back({state.ruleName, state.rowIndices});
    request.headers = {
        ks::i18n::sourceText(QStringLiteral("规则名")),
        ks::i18n::sourceText(QStringLiteral("PID")),
        ks::i18n::sourceText(QStringLiteral("进程名")),
        ks::i18n::sourceText(QStringLiteral("句柄")),
        ks::i18n::sourceText(QStringLiteral("TypeIndex/类型")),
        ks::i18n::sourceText(QStringLiteral("对象名")),
        ks::i18n::sourceText(QStringLiteral("对象地址")),
        ks::i18n::sourceText(QStringLiteral("访问掩码")),
        ks::i18n::sourceText(QStringLiteral("属性")),
        ks::i18n::sourceText(QStringLiteral("HandleCount")),
        ks::i18n::sourceText(QStringLiteral("PointerCount")),
        ks::i18n::sourceText(QStringLiteral("来源")),
        ks::i18n::sourceText(QStringLiteral("解码状态")),
        ks::i18n::sourceText(QStringLiteral("差异"))
    };
    struct Result { bool committed = false; bool commitAttempted = false; QString error; std::size_t count = 0; };
    m_exportPendingReceipt = true;
    m_exportReceiptPath = filePath;
    // 列表进度行：句柄刷新或批量关闭未占用时显示导出忙碌状态；写文件事务一经提交不提供取消，
    // 收尾统一在 settleExportReceipt 完成。
    if (ks::ui::InlineProgressStrip* const exportStrip =
        ks::ui::FindInlineProgressSlot(m_handleListPage, ks::handle::progress::kListSlot);
        exportStrip != nullptr && !exportStrip->isActive())
    {
        ks::ui::BeginInlineProgressRun(exportStrip, ks::handle::progress::exportOwner(),
            QStringLiteral("正在导出命中结果"), 0);
    }
    const auto ticket = m_exportOperation->submitTransaction<Request, Result>(std::move(request),
        [](const Request& input) {
            Result result;
            QSaveFile targetFile(input.path);
            if (!targetFile.open(QIODevice::WriteOnly)) { result.error = targetFile.errorString(); return result; }
            if (targetFile.write("\xEF\xBB\xBF", 3) != 3) { result.error = targetFile.errorString(); targetFile.cancelWriting(); return result; }
            const QByteArray headerBytes = (input.headers.join('\t') + '\n').toUtf8();
            if (targetFile.write(headerBytes) != headerBytes.size()) { result.error = targetFile.errorString(); targetFile.cancelWriting(); return result; }
            for (const auto& group : input.groups)
            {
                for (const auto sourceRowIndex : group.indices)
                {
                    if (sourceRowIndex >= static_cast<std::size_t>(input.rows.size())) continue;
                    const HandleRow& row = input.rows[sourceRowIndex];
                    QStringList fieldList{
                        group.name,
                        QString::number(row.processId),
                        row.processName,
                        formatHex(row.handleValue, 0),
                        input.language.displayText(formatTypeIndexDisplayText(row.typeIndex, row.typeName)),
                        input.language.displayText(formatObjectNameDisplayText(row)),
                        formatHex(row.objectAddress, 0),
                        formatHex(row.grantedAccess, 8),
                        input.language.displayText(formatHandleAttributes(row.attributes)),
                        input.language.displayText(formatOptionalObjectCount(row.handleCount, row.basicInfoAvailable)),
                        input.language.displayText(formatOptionalObjectCount(row.pointerCount, row.basicInfoAvailable)),
                        input.language.displayText(formatHandleSourceText(row.sourceMode)),
                        input.language.displayText(formatHandleDecodeStatusText(row.decodeStatus)),
                        input.language.displayText(formatHandleDiffStatusText(row.diffStatus))
                    };
                    for (QString& field : fieldList)
                    {
                        field = sanitizeTsvField(field);
                    }
                    const QByteArray lineBytes = (fieldList.join('\t') + '\n').toUtf8();
                    if (targetFile.write(lineBytes) != lineBytes.size()) { result.error = targetFile.errorString(); targetFile.cancelWriting(); return result; }
                    ++result.count;
                }
            }
            result.commitAttempted = true;
            result.committed = targetFile.commit();
            if (!result.committed) result.error = targetFile.errorString();
            return result;
        },
        [this](const Result& result, std::uint64_t) {
            if (result.committed)
                settleExportReceipt(ks::i18n::sourceText(QStringLiteral("已导出 %1 条命中结果。")).arg(result.count), true);
            else
                settleExportReceipt(ks::i18n::sourceText(result.commitAttempted ? QStringLiteral("结果文件提交失败：%1") : QStringLiteral("结果文件写入失败：%1")).arg(result.error));
            return true;
        },
        [this, filePath](std::exception_ptr) {
            settleExportReceipt(ks::i18n::sourceText(QStringLiteral("导出未返回有效回执，请检查目标文件后再重试。")) + QLatin1Char('\n') + filePath);
        });
    if (!ticket && guarded && m_exportPendingReceipt)
        settleExportReceipt(ks::i18n::sourceText(QStringLiteral("本次导出请求未提交，请稍后重试。")));
}

void HandleDock::returnToSavedFilters()
{
    if (!m_temporaryFilterActive)
    {
        return;
    }
    m_temporaryFilterActive = false;
    m_temporaryFilterRule = ks::handle::HandleFilterRule{};
    if (m_returnSavedFilterButton != nullptr)
    {
        m_returnSavedFilterButton->setVisible(false);
    }
    if (m_snapshotScopedToTemporarySinglePid)
    {
        requestAsyncRefresh(true);
    }
    else
    {
        applyLocalHandleFilters(true);
    }
}

void HandleDock::updateTypeFilterItems(const std::vector<QString>& availableTypeList)
{
    m_availableHandleTypeList = availableTypeList;
}

void HandleDock::refreshTypeFilterItemsFromAllRows()
{
    applyLocalHandleFilters(!m_handleRenderDeferredUntilTypeMap);
}

void HandleDock::syncHandleTypeNamesFromObjectTypeMap()
{
    m_handleRenderDeferredUntilTypeMap = false;
    applyLocalHandleFilters(true);
}

void HandleDock::updateHandleStatusLabel(
    const QString& statusText,
    const bool refreshing,
    const bool needsAttention)
{
    if (m_statusLabel == nullptr)
    {
        return;
    }
    m_statusLabel->setText(statusText);
    if (refreshing)
    {
        m_statusLabel->setStyleSheet(
            QStringLiteral("color:%1;font-weight:700;")
            .arg(KswordTheme::PrimaryBlueHex));
        return;
    }

    const bool hasDiagnostic =
        needsAttention ||
        statusText.contains(QStringLiteral("失败")) ||
        statusText.contains(QStringLiteral("预算")) ||
        statusText.contains(QStringLiteral("异常")) ||
        statusText.contains(QStringLiteral("截断"));
    const QString textColor = hasDiagnostic
        ? KswordTheme::WarningColor().name(QColor::HexRgb)
        : KswordTheme::SuccessColor().name(QColor::HexRgb);
    m_statusLabel->setStyleSheet(
        QStringLiteral("color:%1;font-weight:600;")
        .arg(textColor));
}

void HandleDock::updateObjectTypeStatusLabel(const QString& statusText, const bool refreshing)
{
    if (m_objectTypeStatusLabel == nullptr)
    {
        return;
    }
    m_objectTypeStatusLabel->setText(statusText);
    if (refreshing)
    {
        m_objectTypeStatusLabel->setStyleSheet(
            QStringLiteral("color:%1;font-weight:700;")
            .arg(KswordTheme::PrimaryBlueHex));
        return;
    }

    const bool hasDiagnostic = statusText.contains(QStringLiteral("失败"));
    const QString textColor = hasDiagnostic
        ? KswordTheme::WarningColor().name(QColor::HexRgb)
        : KswordTheme::SuccessColor().name(QColor::HexRgb);
    m_objectTypeStatusLabel->setStyleSheet(
        QStringLiteral("color:%1;font-weight:600;")
        .arg(textColor));
}

void HandleDock::focusObjectTypeByIndex(const std::uint16_t typeIndex)
{
    if (m_tabWidget != nullptr && m_objectTypePage != nullptr)
    {
        m_tabWidget->setCurrentWidget(m_objectTypePage);
    }

    if (m_objectTypeRows.empty() && !m_objectTypeRefreshInProgress)
    {
        requestObjectTypeRefreshAsync(true);
        return;
    }

    if (m_objectTypeFilterEdit != nullptr)
    {
        m_objectTypeFilterEdit->setText(QString::number(typeIndex));
    }

    for (int row = 0; row < m_objectTypeTable->topLevelItemCount(); ++row)
    {
        QTreeWidgetItem* item = m_objectTypeTable->topLevelItem(row);
        if (item == nullptr)
        {
            continue;
        }
        if (item->text(static_cast<int>(ObjectTypeTableColumn::TypeIndex)).toUInt() == typeIndex)
        {
            m_objectTypeTable->setCurrentItem(item);
            break;
        }
    }
}

void HandleDock::showHandleTableContextMenu(const QPoint& localPosition)
{
    QTreeWidgetItem* clickedItem = m_tableWidget->itemAt(localPosition);
    if (clickedItem == nullptr)
    {
        return;
    }
    m_tableWidget->setCurrentItem(clickedItem);

    QMenu menu(this);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* copyCellAction = menu.addAction(QIcon(":/Icon/handle_copy.svg"), QStringLiteral("复制单元格"));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyCellAction, ks::ui::TableContextActionRole::CopyCell);
    QAction* copyRowAction = menu.addAction(QIcon(":/Icon/handle_copy_row.svg"), QStringLiteral("复制整行"));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
    const auto itemKind = static_cast<ks::handle::HandleTreeItemKind>(
        clickedItem->data(0, ks::handle::HandleTreeItemKindRole).toInt());
    const QString ruleId = clickedItem->data(0, ks::handle::HandleTreeRuleIdRole).toString();

    QAction* loadMoreAction = nullptr;
    QAction* editRuleAction = nullptr;
    QAction* toggleRuleAction = nullptr;
    QAction* exportRuleAction = nullptr;
    QAction* openProcessAction = nullptr;
    QAction* gotoTypeAction = nullptr;
    QAction* refreshAction = nullptr;
    QAction* closeR3Action = nullptr;
    QAction* closeR0Action = nullptr;
    QAction* onlyThisProcessAction = nullptr;   // onlyThisProcessAction：“只看此进程”，复用临时 PID 筛选。
    QAction* returnSavedFilterAction = nullptr; // returnSavedFilterAction：临时筛选生效时退出并恢复已保存规则。
    QAction* viewObjectHeaderAction = nullptr;  // viewObjectHeaderAction：“查看对象头”，选中本行并切到 Object Header 页。
    std::uint32_t focusProcessIdSnapshot = 0;         // focusProcessIdSnapshot：弹菜单前冻结的本行 PID。
    std::uint64_t focusProcessCreationTimeSnapshot = 0; // focusProcessCreationTimeSnapshot：弹菜单前冻结的进程创建时间，点击时核对身份。
    HandleRow objectHeaderTarget{};             // objectHeaderTarget：弹菜单前冻结的本行句柄身份，点击“查看对象头”时按它找回行。
    bool objectHeaderTargetReady = false;       // objectHeaderTargetReady：是否成功冻结了本行句柄身份。
    QAction* openAlpcQueryAction = nullptr;     // openAlpcQueryAction：“在 ALPC 查询中打开”，只对 ALPC 端口句柄出现。
    std::uint32_t alpcQueryProcessId = 0;       // alpcQueryProcessId：弹菜单前冻结的本行 PID。
    std::uint64_t alpcQueryProcessCreationTime = 0; // alpcQueryProcessCreationTime：弹菜单前冻结的进程创建时间，点击时核对 PID 是否被复用。
    std::uint64_t alpcQueryHandleValue = 0;     // alpcQueryHandleValue：弹菜单前冻结的本行句柄值。
    HandleRow closeTarget{};
    if (itemKind == ks::handle::HandleTreeItemKind::LoadMore)
    {
        menu.addSeparator();
        loadMoreAction = menu.addAction(QStringLiteral("加载下一批"));
    }
    else if (itemKind == ks::handle::HandleTreeItemKind::RuleSummary)
    {
        menu.addSeparator();
        editRuleAction = menu.addAction(QStringLiteral("编辑规则"));
        const ks::handle::HandleFilterRule* rule = findActiveRule(ruleId);
        toggleRuleAction = menu.addAction(
            rule != nullptr && rule->enabled
                ? QStringLiteral("停用规则")
                : QStringLiteral("启用规则"));
        exportRuleAction = menu.addAction(QStringLiteral("导出该规则结果"));
        exportRuleAction->setEnabled(!m_exportOperation || !m_exportOperation->isInFlight());
    }
    else if (itemKind == ks::handle::HandleTreeItemKind::HandleRow)
    {
        menu.addSeparator();
        const HandleRow* selectedRow = selectedHandleRow();
        if (selectedRow != nullptr)
        {
            closeTarget = *selectedRow;
        }
        closeR3Action = menu.addAction(QStringLiteral("R3关闭句柄"));
        closeR0Action = menu.addAction(QStringLiteral("R0关闭句柄"));
        const bool hasCloseIdentity = selectedRow != nullptr && closeTarget.processId > 4U &&
            closeTarget.processId != ::GetCurrentProcessId() && closeTarget.handleValue != 0U &&
            closeTarget.handleValue < 0x80000000ULL && closeTarget.processCreationTime != 0U &&
            closeTarget.objectAddress != 0U;
        closeR3Action->setEnabled(hasCloseIdentity);
        closeR0Action->setEnabled(hasCloseIdentity);
        if (!hasCloseIdentity)
        {
            const QString reason = QStringLiteral("系统/自身进程或缺少进程创建时间、句柄对象身份，无法关闭。");
            closeR3Action->setToolTip(reason);
            closeR0Action->setToolTip(reason);
            menu.setToolTipsVisible(true);
        }
        menu.addSeparator();
        openProcessAction = menu.addAction(
            QIcon(QStringLiteral(":/Icon/process_details.svg")),
            QStringLiteral("转到进程详细信息"));
        openProcessAction->setEnabled(selectedRow != nullptr && selectedRow->processId != 0U);

        // “只看此进程”：弹菜单前冻结本行 PID 与进程创建时间，点击后只按这份身份生效，
        // 不再回读当前选中行。已经只看这个 PID 时隐藏该项，菜单末尾会给出“返回已保存筛选器”。
        if (selectedRow != nullptr)
        {
            focusProcessIdSnapshot = selectedRow->processId;
            focusProcessCreationTimeSnapshot = selectedRow->processCreationTime;
        }
        const bool alreadyFocusedOnProcess = m_temporaryFilterActive
            && m_temporaryFilterRule.processIds.size() == 1
            && m_temporaryFilterRule.processIds.front() == focusProcessIdSnapshot;
        onlyThisProcessAction = menu.addAction(
            QIcon(QStringLiteral(":/Icon/filter_funnel.svg")),
            QStringLiteral("只看此进程"));
        onlyThisProcessAction->setEnabled(focusProcessIdSnapshot != 0U);
        onlyThisProcessAction->setVisible(!alreadyFocusedOnProcess);

        // “查看对象头”：Object Header 页由当前选中句柄驱动。弹菜单前冻结本行的
        // PID、进程创建时间、句柄值、对象地址和类型编号，点击后按这份身份找回行再切页。
        // 图标与 Object Header 页签一致；拿不到本行信息时灰显并说明。
        if (selectedRow != nullptr)
        {
            objectHeaderTarget = *selectedRow;
            objectHeaderTargetReady = true;
        }
        viewObjectHeaderAction = menu.addAction(
            QIcon(QStringLiteral(":/Icon/process_critical.svg")),
            ks::i18n::sourceText(QStringLiteral("查看对象头")));
        viewObjectHeaderAction->setEnabled(objectHeaderTargetReady);
        viewObjectHeaderAction->setToolTip(objectHeaderTargetReady
            ? ks::i18n::sourceText(QStringLiteral("切到 Object Header 页，查看这个句柄的对象头。"))
            : ks::i18n::sourceText(QStringLiteral("结果正在更新，暂时读不到这一行。请稍后再试。")));
        menu.setToolTipsVisible(true);

        // “在 ALPC 查询中打开”：只对 ALPC 端口句柄出现（与详情页自动做 ALPC 查询同一判定）。
        // 弹菜单前冻结 PID、进程创建时间与句柄值，点击后按这份身份跳到内核 › IPC › ALPC 页预填并查询。
        if (selectedRow != nullptr
            && selectedRow->processId != 0U
            && selectedRow->handleValue != 0U
            && ksword::kernel_ipc::IsAlpcPortTypeName(selectedRow->typeName))
        {
            alpcQueryProcessId = selectedRow->processId;
            alpcQueryProcessCreationTime = selectedRow->processCreationTime;
            alpcQueryHandleValue = selectedRow->handleValue;
            openAlpcQueryAction = menu.addAction(
                QIcon(QStringLiteral(":/Icon/file_nav_forward.svg")),
                ks::i18n::sourceText(QStringLiteral("在 ALPC 查询中打开")));
            openAlpcQueryAction->setToolTip(
                ks::i18n::sourceText(QStringLiteral("切到内核 › IPC › ALPC 页，填入这个句柄的进程和句柄值并查询")));
        }

        gotoTypeAction = menu.addAction(QIcon(":/Icon/process_tree.svg"), QStringLiteral("转到对象类型"));
        refreshAction = menu.addAction(QIcon(":/Icon/handle_refresh.svg"), QStringLiteral("刷新"));
    }

    // 临时筛选生效时，任意行的菜单都提供退出入口，与工具栏“返回已保存筛选器”按钮同一动作。
    if (m_temporaryFilterActive)
    {
        menu.addSeparator();
        returnSavedFilterAction = menu.addAction(
            QIcon(QStringLiteral(":/Icon/log_cancel_track.svg")),
            QStringLiteral("返回已保存筛选器"));
    }

    QAction* selectedAction = menu.exec(m_tableWidget->viewport()->mapToGlobal(localPosition));
    if (selectedAction == nullptr)
    {
        return;
    }
    if (selectedAction == copyCellAction)
    {
        copyCurrentHandleCell();
        return;
    }
    if (selectedAction == closeR3Action || selectedAction == closeR0Action)
    {
        closeHandleRow(closeTarget, selectedAction == closeR0Action);
        return;
    }
    if (selectedAction == onlyThisProcessAction)
    {
        // 菜单关闭期间可能已提交新快照：核对冻结的 PID + 创建时间仍在当前快照中，
        // 避免把筛选套到复用同一 PID 的另一个进程上。任一侧创建时间缺失时只按 PID 核对。
        bool processIdentityStillPresent = false;
        for (const HandleRow& row : std::as_const(m_allRows))
        {
            if (row.processId != focusProcessIdSnapshot)
            {
                continue;
            }
            if (focusProcessCreationTimeSnapshot == 0U
                || row.processCreationTime == 0U
                || row.processCreationTime == focusProcessCreationTimeSnapshot)
            {
                processIdentityStillPresent = true;
                break;
            }
        }
        if (!processIdentityStillPresent)
        {
            // 状态文字含“失败”时 updateHandleStatusLabel 会改用警告色，提示用户本次没有生效。
            updateHandleStatusLabel(
                ks::i18n::sourceText(QStringLiteral("● 只看此进程失败：PID %1 的进程已不在当前结果中，请刷新后再选择。"))
                    .arg(focusProcessIdSnapshot),
                false);
            return;
        }
        // 复用临时 PID 筛选：只在内存快照上重新匹配，不触发重新枚举（快照已限定到其它 PID 时由原逻辑补采）。
        focusProcessId(focusProcessIdSnapshot, false);
        return;
    }
    if (selectedAction == returnSavedFilterAction)
    {
        returnToSavedFilters();
        return;
    }
    if (selectedAction == copyRowAction)
    {
        copyCurrentHandleRow();
        return;
    }
    if (selectedAction == loadMoreAction)
    {
        appendNextRuleResultBatch(ruleId);
        return;
    }
    if (selectedAction == editRuleAction)
    {
        if (m_temporaryFilterActive && m_temporaryFilterRule.id == ruleId)
        {
            ks::handle::HandleFilterRule editedRule = m_temporaryFilterRule;
            if (showRuleEditorDialog(
                &editedRule,
                QVector<ks::handle::HandleFilterRule>{ m_temporaryFilterRule }))
            {
                m_temporaryFilterRule = std::move(editedRule);
                const bool cachedSnapshotCannotServeEditedRule =
                    m_snapshotScopedToTemporarySinglePid
                    && (m_temporaryFilterRule.processIds.size() != 1
                        || m_temporaryFilterRule.processIds.front() !=
                            m_snapshotScopedProcessId);
                if (cachedSnapshotCannotServeEditedRule)
                {
                    requestAsyncRefresh(true);
                }
                else
                {
                    applyLocalHandleFilters(true);
                }
            }
        }
        else
        {
            for (qsizetype ruleIndex = 0; ruleIndex < m_filterDocument.rules.size(); ++ruleIndex)
            {
                if (m_filterDocument.rules.at(ruleIndex).id != ruleId)
                {
                    continue;
                }
                ks::handle::HandleFilterRule editedRule =
                    m_filterDocument.rules.at(ruleIndex);
                if (showRuleEditorDialog(&editedRule, m_filterDocument.rules))
                {
                    m_filterDocument.rules[ruleIndex] = std::move(editedRule);
                    saveFilterConfiguration();
                    applyLocalHandleFilters(true);
                }
                break;
            }
        }
        return;
    }
    if (selectedAction == toggleRuleAction)
    {
        if (m_temporaryFilterActive && m_temporaryFilterRule.id == ruleId)
        {
            m_temporaryFilterRule.enabled = !m_temporaryFilterRule.enabled;
        }
        else
        {
            for (ks::handle::HandleFilterRule& rule : m_filterDocument.rules)
            {
                if (rule.id == ruleId)
                {
                    rule.enabled = !rule.enabled;
                    break;
                }
            }
            saveFilterConfiguration();
        }
        applyLocalHandleFilters(true);
        return;
    }
    if (selectedAction == exportRuleAction)
    {
        exportRuleResults(ruleId);
        return;
    }
    if (selectedAction == openProcessAction)
    {
        const HandleRow* selectedRow = selectedHandleRow();
        if (selectedRow != nullptr)
        {
            ks::ui::OpenProcessDetailByPid(selectedRow->processId);
        }
        return;
    }
    if (selectedAction == viewObjectHeaderAction)
    {
        // rowMatchesObjectHeaderTarget：判断一条句柄快照是否就是弹菜单时冻结的那一行。
        // 核对字段与对象头查询结果回填时一致：PID、进程创建时间、句柄值、对象地址、类型编号全部相同。
        const auto rowMatchesObjectHeaderTarget = [&objectHeaderTarget](const HandleRow& row) -> bool
        {
            return row.processId == objectHeaderTarget.processId
                && row.processCreationTime == objectHeaderTarget.processCreationTime
                && row.handleValue == objectHeaderTarget.handleValue
                && row.objectAddress == objectHeaderTarget.objectAddress
                && row.typeIndex == objectHeaderTarget.typeIndex;
        };

        // 弹菜单时已经选中了这一行；菜单期间结果没变时它仍是当前行，对象头查询已在进行或已完成。
        const HandleRow* currentRow = selectedHandleRow(); // currentRow：点击时的当前选中句柄，只用来核对身份。
        bool targetIsCurrent = currentRow != nullptr && rowMatchesObjectHeaderTarget(*currentRow); // targetIsCurrent：冻结的句柄是否已是当前选中行。

        // tryActivateMatchingItem：输入一个结果树条目；它是句柄行且身份与冻结目标一致时，
        // 设为当前项（会自动触发对象头查询）并滚动到可见位置，返回 true；否则返回 false。
        const auto tryActivateMatchingItem = [this, &rowMatchesObjectHeaderTarget](QTreeWidgetItem* candidateItem) -> bool
        {
            if (candidateItem == nullptr
                || candidateItem->data(0, ks::handle::HandleTreeItemKindRole).toInt() !=
                    static_cast<int>(ks::handle::HandleTreeItemKind::HandleRow))
            {
                return false;
            }
            const QVariant rowIndexValue = candidateItem->data(0, ks::handle::HandleTreeSourceRowIndexRole); // rowIndexValue：条目对应的源快照下标。
            if (!rowIndexValue.isValid())
            {
                return false;
            }
            const qulonglong rowIndex = rowIndexValue.toULongLong(); // rowIndex：m_allRows 中的下标。
            if (rowIndex >= static_cast<qulonglong>(m_allRows.size())
                || !rowMatchesObjectHeaderTarget(m_allRows.at(static_cast<qsizetype>(rowIndex))))
            {
                return false;
            }
            m_tableWidget->setCurrentItem(candidateItem);
            m_tableWidget->scrollToItem(candidateItem);
            return true;
        };

        // 菜单打开期间结果树可能已重建：在已加载的结果里按冻结身份找回这一行。
        // 句柄行通常挂在规则汇总行下面，顶层条目本身也一并核对。结果仍在更新时不对照，交给下面的失败提示。
        if (!targetIsCurrent && !m_handleFilterPreparationPending && !m_handleFilterProjectionDirty)
        {
            for (int topIndex = 0; topIndex < m_tableWidget->topLevelItemCount() && !targetIsCurrent; ++topIndex)
            {
                QTreeWidgetItem* topItem = m_tableWidget->topLevelItem(topIndex); // topItem：顶层条目，一般是规则汇总行。
                if (topItem == nullptr)
                {
                    continue;
                }
                if (tryActivateMatchingItem(topItem))
                {
                    targetIsCurrent = true;
                    break;
                }
                for (int childIndex = 0; childIndex < topItem->childCount(); ++childIndex)
                {
                    if (tryActivateMatchingItem(topItem->child(childIndex)))
                    {
                        targetIsCurrent = true;
                        break;
                    }
                }
            }
        }

        // 找不到这一行：不切页，在状态栏说明原因和出路（含“失败”时状态栏会改用警告色）。
        if (!targetIsCurrent)
        {
            updateHandleStatusLabel(
                ks::i18n::sourceText(QStringLiteral("● 查看对象头失败：这个句柄已不在当前结果中，请刷新后再选择。")),
                false);
            return;
        }

        // 切到 Object Header 页；页面内容由当前选中句柄驱动，无需另外传参。
        if (m_tabWidget != nullptr && m_objectHeaderPage != nullptr)
        {
            m_tabWidget->setCurrentWidget(m_objectHeaderPage);
        }
        return;
    }
    if (selectedAction == openAlpcQueryAction)
    {
        // 进程身份核对：能读到该 PID 当前的创建时间且与弹菜单时冻结的不同，说明 PID 已被另一个进程复用，拒绝跳转。
        // 读不到（受保护进程或进程已退出）时照常跳转，由 ALPC 查询自己报告结果。
        if (alpcQueryProcessCreationTime != 0U)
        {
            std::uint64_t liveCreationTime = 0U; // liveCreationTime：点击时该 PID 当前进程实例的创建时间。
            if (ks::process::QueryProcessCreationTimeByPid(alpcQueryProcessId, &liveCreationTime)
                && liveCreationTime != alpcQueryProcessCreationTime)
            {
                // 状态文字含“失败”时 updateHandleStatusLabel 会改用警告色，提示用户本次没有生效。
                updateHandleStatusLabel(
                    ks::i18n::sourceText(QStringLiteral("● 打开 ALPC 查询失败：PID %1 已换成另一个进程，请刷新后再选择。"))
                        .arg(alpcQueryProcessId),
                    false);
                return;
            }
        }
        // 跳转与预填都是排队完成的，菜单关闭后才切到内核页。
        if (!ksword::kernel_ipc::RequestOpenAlpcQuery(alpcQueryProcessId, alpcQueryHandleValue))
        {
            updateHandleStatusLabel(
                ks::i18n::sourceText(QStringLiteral("● 打开 ALPC 查询失败：没能切到内核页，请稍后重试。")),
                false);
        }
        return;
    }
    if (selectedAction == gotoTypeAction)
    {
        const HandleRow* row = selectedHandleRow();
        if (row != nullptr)
        {
            focusObjectTypeByIndex(row->typeIndex);
        }
        return;
    }
    if (selectedAction == refreshAction)
    {
        requestAsyncRefresh(true);
    }
}
