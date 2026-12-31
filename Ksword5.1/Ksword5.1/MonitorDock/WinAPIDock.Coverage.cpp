#include "WinAPIDock.h"
#include "MonitorDockFilterPanelLease.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/FlowLayout.h"
#include "../UI/SegmentedControl.h"
#include "../UI/PageControlStyle.h"
#include "WinAPIEventTableModel.h"
#include "WinAPIParameterEditor.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/MainWindowNavigation.h" // 覆盖表右键跳到进程详情和内存工作台。
#include "../UI/InlineProgressStrip.h"     // 首次载入 API 定义时的页内进度行。
#include "../UI/InlineProgressStripHost.h" // 进度行登记在页面名下。
#include "../theme.h"                   // KswordTheme::ContextMenuStyle：右键菜单的不透明主题样式。
#include <QAction>
#include <QIcon>
#include <QMenu>
#include <QAbstractTableModel>
#include <QFileSystemWatcher>
#include <QDir>
#include <QRunnable>
#include <QThreadPool>
#include <QTimer>
#include <QApplication>
#include <algorithm>
#include <functional>
#include <QComboBox>
#include <QCollator>
#include <QHeaderView>
#include <QElapsedTimer>
#include <QHBoxLayout>
#include <QCryptographicHash>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QSignalBlocker>
#include <QTableView>
#include <QTabWidget>
#include <QCheckBox>
#include <QFileDialog>
#include <QPushButton>
#include <QStyle>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace {
QString filterCategoryLabel(const QString& category)
{
    if (category == QStringLiteral("File")) return QStringLiteral("文件");
    if (category == QStringLiteral("Registry")) return QStringLiteral("注册表");
    if (category == QStringLiteral("Network")) return QStringLiteral("网络");
    if (category == QStringLiteral("Process")) return QStringLiteral("进程");
    if (category == QStringLiteral("Memory")) return QStringLiteral("内存");
    if (category == QStringLiteral("Thread")) return QStringLiteral("线程");
    if (category == QStringLiteral("Service")) return QStringLiteral("服务");
    if (category == QStringLiteral("Security")) return QStringLiteral("权限");
    if (category == QStringLiteral("Crypto")) return QStringLiteral("加密");
    if (category == QStringLiteral("Com")) return QStringLiteral("COM");
    if (category == QStringLiteral("Window")) return QStringLiteral("窗口");
    if (category == QStringLiteral("Loader")) return QStringLiteral("加载器");
    if (category == QStringLiteral("Clipboard")) return QStringLiteral("剪贴板");
    if (category.startsWith(QStringLiteral("Raw/"))) return QStringLiteral("Raw / %1").arg(category.mid(4));
    return QStringLiteral("其他 / Raw");
}
}

QWidget* WinAPIDock::createEventRulesPanel(QWidget* parent)
{
    auto* panel = new QWidget(parent);
    m_eventRulesPanel = panel; // 保存唯一规则UI，不为行为分析重建第二棵树。
    auto* layout = new QVBoxLayout(panel); layout->setContentsMargins(0, 0, 0, 0); layout->setSpacing(6);
    auto* row = new ks::ui::FlowLayout(nullptr, 0, 8, 8);
    const auto help = [panel, row](const QString& tip) {
        auto* button = new QToolButton(panel); button->setIcon(panel->style()->standardIcon(QStyle::SP_MessageBoxQuestion));
        button->setIconSize(QSize(16, 16)); button->setToolTip(tip); button->setAccessibleName(tip); row->addWidget(button);
    };
    row->addWidget(new QLabel(QStringLiteral("前置"), panel)); help(QStringLiteral("前置筛选：主程序收到事件后丢弃，不写入采集档案，不能恢复；不会阻止目标进程中的 Hook。"));
    auto* preAll = new QPushButton(QStringLiteral("全选显示"), panel); auto* preInvert = new QPushButton(QStringLiteral("反选显示"), panel);
    row->addWidget(preAll); row->addWidget(preInvert);
    row->addWidget(new QLabel(QStringLiteral("后置"), panel)); help(QStringLiteral("后置筛选：事件仍会采集和存档，只从列表隐藏；移除规则后可恢复内存中保留的事件。"));
    auto* postAll = new QPushButton(QStringLiteral("全选显示"), panel); auto* postInvert = new QPushButton(QStringLiteral("反选显示"), panel);
    row->addWidget(postAll); row->addWidget(postInvert);
    auto* importButton = new QPushButton(QStringLiteral("导入配置"), panel);
    auto* exportButton = new QPushButton(QStringLiteral("导出配置"), panel);
    m_ruleSearchEdit = new QLineEdit(panel); m_ruleSearchEdit->setPlaceholderText(QStringLiteral("搜索模块或函数"));
    ks::ui::StyleSearchField(m_ruleSearchEdit); row->addWidget(m_ruleSearchEdit);
    for (auto* button : {importButton, exportButton}) row->addWidget(button);
    ks::ui::NormalizeToolbarLayout(row); layout->addLayout(row);
    m_eventRulesTree = new QTreeWidget(panel); m_eventRulesTree->setColumnCount(2);
    // 逐页引导目标：事件规则树（前置/后置筛选）
    m_eventRulesTree->setProperty("ks_tour_target", QStringLiteral("ks_winapi_event_rules"));
    m_eventRulesTree->setHeaderLabels({QStringLiteral("前置"), QStringLiteral("后置")});
    m_eventRulesTree->header()->setSectionResizeMode(0, QHeaderView::Stretch);
    m_eventRulesTree->header()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_eventRulesTree->setUniformRowHeights(true); m_eventRulesTree->setSortingEnabled(true);
    layout->addWidget(m_eventRulesTree, 1);
    m_eventRulesStatus = new QLabel(panel); m_eventRulesStatus->setWordWrap(true); layout->addWidget(m_eventRulesStatus);
    connect(preAll, &QPushButton::clicked, panel, [this]() { applyVisibleEventRules(true, false); });
    connect(preInvert, &QPushButton::clicked, panel, [this]() { applyVisibleEventRules(true, true); });
    connect(postAll, &QPushButton::clicked, panel, [this]() { applyVisibleEventRules(false, false); });
    connect(postInvert, &QPushButton::clicked, panel, [this]() { applyVisibleEventRules(false, true); });
    connect(m_ruleSearchEdit, &QLineEdit::textChanged, panel, [this]() {
        const auto ticket = ++m_ruleSearchTicket;
        QTimer::singleShot(120, this, [this, ticket]() { if (ticket == m_ruleSearchTicket) scheduleEventRuleSearch(); });
    });
    connect(m_eventRulesTree, &QTreeWidget::itemChanged, panel, [this](QTreeWidgetItem* item, int column) {
        if (column < 0 || column > 1 || item->data(0, Qt::UserRole + 2).isValid()) return;
        const auto module = item->data(0, Qt::UserRole).toString(); const auto function = item->data(0, Qt::UserRole + 1).toString();
        const bool pre = column == 0, enabled = item->checkState(column) != Qt::Checked;
        QTimer::singleShot(0, this, [this, module, function, pre, enabled]() { applyEventRule(module, function, pre, enabled); });
    });
    connect(importButton, &QPushButton::clicked, panel, [this]() {
        const auto path = QFileDialog::getOpenFileName(this, QStringLiteral("导入筛选配置"), {}, QStringLiteral("Config (*.cfg *.json)"));
        if (path.isEmpty()) return;
        ks::monitor::WinAPIFilterRules imported(path);
        if (!QFileInfo::exists(path) || !imported.load() || !m_eventRules->save(*imported.snapshot())) {
            m_eventRulesStatus->setText(QStringLiteral("导入失败：配置无效或无法保存。")); return;
        }
        m_eventRulesValid = true; eventRulesChanged();
    });
    connect(exportButton, &QPushButton::clicked, panel, [this]() {
        const auto path = QFileDialog::getSaveFileName(this, QStringLiteral("导出筛选配置"), QStringLiteral("winapi-filter.cfg"), QStringLiteral("Config (*.cfg *.json)"));
        if (!path.isEmpty() && (!m_eventRulesValid || !m_eventRules->exportFile(path))) m_eventRulesStatus->setText(QStringLiteral("导出失败：配置无效或无法写入。"));
    });
    refreshEventRulesPanel(); loadEventRuleDefinitions(); return panel;
}

// 输入弹窗生命周期及Tab宿主，成功返回仅含原筛选UI的临时外壳。
QWidget* WinAPIDock::borrowEventFilterPanel(QDialog* dialog, QWidget* parent)
{
    if (!dialog || !m_eventRulesPanel || m_eventRulesPanel->property("ksword_filter_borrowed").toBool())
    {
        return nullptr;
    }
    auto* lease = new ks::monitor::FilterPanelLease(this, dialog, parent); // 原业务仍由本Dock持有。
    if (!lease->borrow(m_eventRulesPanel))
    {
        delete lease;
        return nullptr;
    }
    return lease;
}

// 不查询控件；调用方在GUI线程冻结后可让同一快照参与AA的前置及后置判断。
std::shared_ptr<const ks::monitor::WinAPIFilterSnapshot> WinAPIDock::eventFilterSnapshot() const
{
    return m_eventRulesValid && m_eventRules ? m_eventRules->snapshot() : nullptr;
}

void WinAPIDock::applyEventRule(const QString& rawModule, const QString& rawFunction, bool pre, bool enabled)
{
    const auto module = rawModule.trimmed(); const auto function = rawFunction.trimmed();
    if (!m_eventRulesValid || module.isEmpty() || module.size() > 260 || function.size() > 1024
        || module.contains(QChar(0x1f)) || function.contains(QChar(0x1f))) { refreshEventRulesPanel(); return; }
    auto next = *m_eventRules->snapshot();
    const auto key = function.isEmpty() ? ks::monitor::WinAPIFilterSnapshot::moduleKey(module) : ks::monitor::WinAPIFilterSnapshot::functionKey(module, function);
    auto& set = function.isEmpty() ? (pre ? next.preModules : next.postModules) : (pre ? next.preFunctions : next.postFunctions);
    if (enabled) set.insert(key); else set.remove(key);
    if (!function.isEmpty()) {
        auto& allowed = pre ? next.preAllowed : next.postAllowed;
        const auto& modules = pre ? next.preModules : next.postModules;
        if (!enabled && modules.contains(ks::monitor::WinAPIFilterSnapshot::moduleKey(module))) allowed.insert(key); else allowed.remove(key);
    } else {
        const QString prefix = key + QChar(0x1f);
        auto& denied = pre ? next.preFunctions : next.postFunctions;
        auto& allowed = pre ? next.preAllowed : next.postAllowed;
        for (auto it = denied.begin(); it != denied.end();) { if (it->startsWith(prefix)) it = denied.erase(it); else ++it; }
        for (auto it = allowed.begin(); it != allowed.end();) { if (it->startsWith(prefix)) it = allowed.erase(it); else ++it; }
    }
    if (!m_eventRules->save(next)) { refreshEventRulesPanel(); m_eventRulesStatus->setText(QStringLiteral("筛选规则保存失败，请检查 config 目录权限。")); return; }
    refreshEventRuleItem(module, function);
    if (function.isEmpty()) refreshEventRulesPanel();
    if (m_eventModel) m_eventModel->setEventRules(m_eventRules->snapshot());
}

void WinAPIDock::applyVisibleEventRules(bool pre, bool invert)
{
    if (!m_eventRulesValid || !m_eventRulesTree) return;
    if (m_ruleSearchScheduled || m_ruleCatalogPumpScheduled || (m_ruleSearchEdit && m_ruleSearchText != m_ruleSearchEdit->text().trimmed())) {
        m_eventRulesStatus->setText(QStringLiteral("筛选结果正在更新，请稍后重试。")); return;
    }
    auto next = *m_eventRules->snapshot();
    auto& denied = pre ? next.preFunctions : next.postFunctions;
    auto& allowed = pre ? next.preAllowed : next.postAllowed;
    const auto& modules = pre ? next.preModules : next.postModules;
    if (!invert && m_ruleSearchText.isEmpty()) {
        (pre ? next.preModules : next.postModules).clear(); denied.clear(); allowed.clear();
        if (!m_eventRules->save(next)) { m_eventRulesStatus->setText(QStringLiteral("筛选规则保存失败，请检查 config 目录权限。")); return; }
        eventRulesChanged(); return;
    }
    for (auto it = m_ruleFunctions.cbegin(); it != m_ruleFunctions.cend(); ++it) {
        auto* item = it.value(); auto* category = item->parent(); auto* moduleItem = category->parent();
        if (item->isHidden() || category->isHidden() || moduleItem->isHidden()) continue;
        const auto module = item->data(0, Qt::UserRole).toString();
        const auto function = item->data(0, Qt::UserRole + 1).toString();
        const bool blocked = next.rejects(module, function, pre);
        const bool newBlocked = invert ? !blocked : false;
        if (newBlocked) { denied.insert(it.key()); allowed.remove(it.key()); }
        else { denied.remove(it.key()); if (modules.contains(ks::monitor::WinAPIFilterSnapshot::moduleKey(module))) allowed.insert(it.key()); else allowed.remove(it.key()); }
    }
    if (!m_eventRules->save(next)) { m_eventRulesStatus->setText(QStringLiteral("筛选规则保存失败，请检查 config 目录权限。")); return; }
    eventRulesChanged();
}

void WinAPIDock::eventRulesChanged()
{
    refreshEventRulesPanel();
    if (m_eventModel) m_eventModel->setEventRules(m_eventRules->snapshot());
}

void WinAPIDock::refreshEventRulesPanel()
{
    if (!m_eventRulesTree) return;
    const QSignalBlocker blocker(m_eventRulesTree);
    const auto rules = m_eventRules->snapshot();
    QSet<QString> keys = rules->preModules; keys.unite(rules->postModules); keys.unite(rules->preFunctions); keys.unite(rules->postFunctions);
    keys.unite(rules->preAllowed); keys.unite(rules->postAllowed);
    auto entries = std::make_shared<ks::monitor::WinAPIFilterCatalog>(); entries->reserve(static_cast<std::size_t>(keys.size()));
    for (const auto& key : keys) { const int split = key.indexOf(QChar(0x1f));
        entries->push_back({split < 0 ? key : key.left(split), split < 0 ? QString() : key.mid(split + 1), {}}); }
    queueEventRuleCatalog(entries);
    for (auto it = m_ruleModules.cbegin(); it != m_ruleModules.cend(); ++it) {
        const auto* item = it.value(); refreshEventRuleItem(item->data(0, Qt::UserRole).toString(), {});
    }
    m_ruleStateItems = m_ruleFunctions.values(); m_ruleStateCursor = 0;
    if (!m_ruleStateScheduled) { m_ruleStateScheduled = true; QTimer::singleShot(0, this, [this]() { pumpEventRuleStates(); }); }
    m_eventRulesTree->setEnabled(m_eventRulesValid);
    m_eventRulesStatus->setText(!m_eventRulesValid ? QStringLiteral("筛选配置无法读取，已停用编辑；可导入有效配置恢复。")
        : m_ruleDefinitionsUnavailable ? QStringLiteral("API 定义文件不可用；仅显示已发现和已保存的函数。")
        : QStringLiteral("勾选表示接收或显示；批量操作只影响当前搜索结果。规则自动保存。"));
}

void WinAPIDock::refreshEventRuleItem(const QString& module, const QString& function, const QString& category)
{
    if (!m_eventRulesTree || module.isEmpty()) return;
    const QSignalBlocker blocker(m_eventRulesTree);
    const auto moduleKey = ks::monitor::WinAPIFilterSnapshot::moduleKey(module);
    auto* group = m_ruleModules.value(moduleKey, nullptr);
    if (!group) {
        group = new QTreeWidgetItem(m_eventRulesTree, {module});
        group->setText(1, module);
        group->setData(0, Qt::UserRole, module); group->setData(0, Qt::UserRole + 1, QString());
        m_ruleModules.insert(moduleKey, group);
    }
    const auto rules = m_eventRules->snapshot();
    const auto stateFor = [&](bool pre) {
        const bool blocked = (pre ? rules->preModules : rules->postModules).contains(moduleKey);
        const auto& exceptions = blocked ? (pre ? rules->preAllowed : rules->postAllowed) : (pre ? rules->preFunctions : rules->postFunctions);
        const QString prefix = moduleKey + QChar(0x1f);
        for (const auto& key : exceptions) if (key.startsWith(prefix)) return Qt::PartiallyChecked;
        return blocked ? Qt::Unchecked : Qt::Checked;
    };
    group->setCheckState(0, stateFor(true)); group->setCheckState(1, stateFor(false));
    const auto updateChild = [&](QTreeWidgetItem* child) {
        const auto name = child->data(0, Qt::UserRole + 1).toString();
        child->setCheckState(0, rules->rejects(module, name, true) ? Qt::Unchecked : Qt::Checked);
        child->setCheckState(1, rules->rejects(module, name, false) ? Qt::Unchecked : Qt::Checked);
    };
    if (function.isEmpty()) {
        return;
    }
    const auto key = ks::monitor::WinAPIFilterSnapshot::functionKey(module, function);
    auto* child = m_ruleFunctions.value(key, nullptr);
    if (!child || !category.isEmpty()) {
        const QChar initial = function.isEmpty() ? QChar('#') : function.front().toUpper();
        const QString categoryKey = category.isEmpty()
            ? QStringLiteral("Raw/") + (initial.isLetterOrNumber() ? QString(initial) : QStringLiteral("#")) : category;
        const QString groupKey = moduleKey + QChar(0x1f) + categoryKey;
        auto* section = m_ruleCategories.value(groupKey, nullptr);
        if (!section) {
            section = new QTreeWidgetItem(group, {filterCategoryLabel(categoryKey)});
            section->setText(1, filterCategoryLabel(categoryKey));
            section->setData(0, Qt::UserRole, module); section->setData(0, Qt::UserRole + 2, categoryKey);
            m_ruleCategories.insert(groupKey, section);
        }
        if (child && child->parent() != section) {
            auto* previous = child->parent(); previous->removeChild(child); section->addChild(child);
            if (previous->childCount() == 0) {
                m_ruleCategories.remove(moduleKey + QChar(0x1f) + previous->data(0, Qt::UserRole + 2).toString());
                delete previous;
            }
        }
        if (!child) child = new QTreeWidgetItem(section, {function});
        child->setText(1, function);
        child->setData(0, Qt::UserRole, module); child->setData(0, Qt::UserRole + 1, function);
        m_ruleFunctions.insert(key, child);
    }
    updateChild(child);
}

void WinAPIDock::pumpEventRuleStates()
{
    m_ruleStateScheduled = false;
    if (!m_eventRulesTree) return;
    const QSignalBlocker blocker(m_eventRulesTree); const auto rules = m_eventRules->snapshot();
    QElapsedTimer budget; budget.start(); int count = 0;
    while (m_ruleStateCursor < m_ruleStateItems.size() && count++ < 300 && budget.elapsed() < 4) {
        auto* item = m_ruleStateItems[m_ruleStateCursor++];
        const auto module = item->data(0, Qt::UserRole).toString(); const auto function = item->data(0, Qt::UserRole + 1).toString();
        item->setCheckState(0, rules->rejects(module, function, true) ? Qt::Unchecked : Qt::Checked);
        item->setCheckState(1, rules->rejects(module, function, false) ? Qt::Unchecked : Qt::Checked);
    }
    if (m_ruleStateCursor < m_ruleStateItems.size()) {
        m_ruleStateScheduled = true; QTimer::singleShot(0, this, [this]() { pumpEventRuleStates(); });
    } else m_ruleStateItems.clear();
}

void WinAPIDock::queueEventRuleCatalog(std::shared_ptr<const ks::monitor::WinAPIFilterCatalog> entries)
{
    if (!entries || entries->empty()) return;
    m_ruleCatalogBatches.emplace_back(std::move(entries), 0);
    if (!m_ruleCatalogPumpScheduled) {
        m_ruleCatalogPumpScheduled = true;
        QTimer::singleShot(0, this, [this]() { pumpEventRuleCatalog(); });
    }
}

void WinAPIDock::pumpEventRuleCatalog()
{
    m_ruleCatalogPumpScheduled = false;
    if (!m_eventRulesTree) { m_ruleCatalogBatches.clear(); return; }
    QElapsedTimer budget; budget.start(); int count = 0;
    while (!m_ruleCatalogBatches.empty() && count++ < 200 && budget.elapsed() < 4) {
        auto& batch = m_ruleCatalogBatches.front();
        const auto& [module, function, category] = (*batch.first)[batch.second++];
        const auto key = ks::monitor::WinAPIFilterSnapshot::functionKey(module, function);
        if ((function.isEmpty() && !m_ruleModules.contains(ks::monitor::WinAPIFilterSnapshot::moduleKey(module)))
            || (!function.isEmpty() && (!m_ruleFunctions.contains(key) || !category.isEmpty()))) refreshEventRuleItem(module, function, category);
        if (batch.second == batch.first->size()) m_ruleCatalogBatches.pop_front();
    }
    if (!m_ruleCatalogBatches.empty()) {
        m_ruleCatalogPumpScheduled = true; QTimer::singleShot(0, this, [this]() { pumpEventRuleCatalog(); });
    }
    else if (m_ruleSearchEdit && !m_ruleSearchEdit->text().trimmed().isEmpty()) scheduleEventRuleSearch();
}

void WinAPIDock::loadEventRuleDefinitions()
{
    if (!m_coverageDispatcher) return;
    // firstLoad：页面构造时的首次载入才显示进度行；定义文件变化触发的后台重载静默进行。
    const bool firstLoad = m_ruleDefinitionsTicket == 0;
    const auto ticket = ++m_ruleDefinitionsTicket;
    const auto dispatcher = m_coverageDispatcher;
    const QString path = QApplication::applicationDirPath() + QStringLiteral("/profiles/api_monitor_definitions.json");
    // 进度行插在规则状态文字之后，覆盖读取与解析定义文件（最大 16 MiB）；解析是整体调用，不提供取消。
    if (firstLoad && m_eventRulesStatus != nullptr)
    {
        if (ks::ui::InlineProgressStrip* const strip = ks::ui::InsertInlineProgressStripAfter(
                this, QStringLiteral("winapi_rules_progress"), m_eventRulesStatus))
        {
            strip->start(QStringLiteral("正在读取 API 定义与签名目录"), 0);
        }
    }
    QThreadPool::globalInstance()->start(QRunnable::create([this, dispatcher, path, ticket, firstLoad]() {
        auto entries = std::make_shared<ks::monitor::WinAPIFilterCatalog>();
        auto signatures = std::make_shared<ks::monitor::WinAPISignatureCatalog>(); QFile file(path);
        const bool opened = file.open(QIODevice::ReadOnly) && file.size() <= 16 * 1024 * 1024;
        const QByteArray contents = opened ? file.readAll() : QByteArray();
        const bool ok = opened && ks::monitor::ParseWinAPIFilterCatalog(contents, entries.get());
        const bool signatureOk = opened && signatures->load(contents);
        dispatcher->post([this, entries, signatures, signatureOk, ok, ticket, firstLoad]() {
            // 首次载入结束（即使已被后续重载替代）：进度行收起，规则树随后分片填充。
            if (firstLoad)
            {
                if (ks::ui::InlineProgressStrip* const strip =
                        ks::ui::FindInlineProgressStrip(this, QStringLiteral("winapi_rules_progress")))
                {
                    strip->finish();
                }
            }
            if (ticket != m_ruleDefinitionsTicket) return;
            m_ruleDefinitionsUnavailable = !ok;
            if (ok) queueEventRuleCatalog(entries);
            if (signatureOk && m_parameterEditor) m_parameterEditor->setSignatureCatalog(signatures);
            refreshEventRulesPanel();
        });
    }));
}

void WinAPIDock::scheduleEventRuleSearch()
{
    if (!m_eventRulesTree || !m_ruleSearchEdit) return;
    const QString next = m_ruleSearchEdit->text().trimmed();
    if (!m_ruleSearchActive && !next.isEmpty()) {
        m_ruleExpandedBeforeSearch.clear();
        for (auto it = m_ruleModules.cbegin(); it != m_ruleModules.cend(); ++it)
            if (it.value()->isExpanded()) m_ruleExpandedBeforeSearch.insert(QStringLiteral("M") + it.key());
        for (auto it = m_ruleCategories.cbegin(); it != m_ruleCategories.cend(); ++it)
            if (it.value()->isExpanded()) m_ruleExpandedBeforeSearch.insert(QStringLiteral("C") + it.key());
    }
    m_ruleSearchActive = !next.isEmpty(); m_ruleSearchText = next;
    for (auto it = m_ruleModules.cbegin(); it != m_ruleModules.cend(); ++it)
        it.value()->setHidden(!next.isEmpty() && !it.value()->text(0).contains(next, Qt::CaseInsensitive));
    for (auto it = m_ruleCategories.cbegin(); it != m_ruleCategories.cend(); ++it)
        it.value()->setHidden(!next.isEmpty() && !it.value()->text(0).contains(next, Qt::CaseInsensitive)
            && !it.value()->parent()->text(0).contains(next, Qt::CaseInsensitive));
    m_ruleSearchItems = m_ruleFunctions.values(); m_ruleSearchCursor = 0;
    if (!m_ruleSearchScheduled) {
        m_ruleSearchScheduled = true; QTimer::singleShot(0, this, [this]() { pumpEventRuleSearch(); });
    }
}

void WinAPIDock::pumpEventRuleSearch()
{
    m_ruleSearchScheduled = false;
    if (!m_eventRulesTree) return;
    QElapsedTimer budget; budget.start(); int count = 0;
    while (m_ruleSearchCursor < m_ruleSearchItems.size() && count++ < 300 && budget.elapsed() < 4) {
        auto* function = m_ruleSearchItems[m_ruleSearchCursor++];
        auto* section = function->parent(); auto* module = section->parent();
        const bool match = m_ruleSearchText.isEmpty() || function->text(0).contains(m_ruleSearchText, Qt::CaseInsensitive)
            || section->text(0).contains(m_ruleSearchText, Qt::CaseInsensitive)
            || module->text(0).contains(m_ruleSearchText, Qt::CaseInsensitive);
        function->setHidden(!match);
        if (match) {
            section->setHidden(false); module->setHidden(false);
            if (m_ruleSearchActive) { module->setExpanded(true); section->setExpanded(true); }
        }
    }
    if (m_ruleSearchCursor < m_ruleSearchItems.size()) {
        m_ruleSearchScheduled = true; QTimer::singleShot(0, this, [this]() { pumpEventRuleSearch(); });
    } else {
        m_ruleSearchItems.clear();
        if (!m_ruleSearchActive) {
            for (auto it = m_ruleModules.cbegin(); it != m_ruleModules.cend(); ++it)
                it.value()->setExpanded(m_ruleExpandedBeforeSearch.contains(QStringLiteral("M") + it.key()));
            for (auto it = m_ruleCategories.cbegin(); it != m_ruleCategories.cend(); ++it)
                it.value()->setExpanded(m_ruleExpandedBeforeSearch.contains(QStringLiteral("C") + it.key()));
            m_ruleExpandedBeforeSearch.clear();
        }
    }
}

namespace
{
    // The source packet snapshot remains canonical; search only replaces these row identities.
    std::vector<std::size_t> coverageMatchingRows(
        const std::vector<WinAPIDock::CoverageDisplayRow>& rows, const QString& filter,
        int sortColumn, Qt::SortOrder sortOrder, const ks::i18n::SourceTextSnapshot& language)
    {
        std::vector<std::size_t> matching;
        matching.reserve(rows.size());
        for (std::size_t i = 0; i < rows.size(); ++i)
            if (filter.isEmpty() || rows[i].searchText.contains(filter, Qt::CaseInsensitive)) matching.push_back(i);
        if (sortColumn >= 0 && sortColumn < 7)
        {
            std::vector<std::pair<std::size_t, QString>> keys;
            keys.reserve(matching.size());
            for (const auto row : matching) keys.emplace_back(row, language.displayText(rows[row].columns.value(sortColumn)));
            const QCollator collator;
            std::stable_sort(keys.begin(), keys.end(), [&](const auto& left, const auto& right) {
                const int order = collator.compare(left.second, right.second);
                return sortOrder == Qt::AscendingOrder ? order < 0 : order > 0;
            });
            matching.clear();
            for (const auto& key : keys) matching.push_back(key.first);
        }
        return matching;
    }

    class CoverageTableModel final : public QAbstractTableModel
    {
    public:
        explicit CoverageTableModel(QObject* parent, std::function<void()> request)
            : QAbstractTableModel(parent), m_request(std::move(request)) {}
        void sort(int column, Qt::SortOrder order) override
        { m_requestedSortColumn = column; m_requestedSortOrder = order; m_request(); }
        int requestedSortColumn() const { return m_requestedSortColumn; }
        Qt::SortOrder requestedSortOrder() const { return m_requestedSortOrder; }
        int rowCount(const QModelIndex& parent = {}) const override
        { return parent.isValid() || !m_indexes ? 0 : static_cast<int>(m_indexes->size()); }
        int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : 7; }
        QVariant data(const QModelIndex& index, const int role) const override
        {
            if (!index.isValid() || index.row() < 0 || index.row() >= rowCount()
                || index.column() < 0 || index.column() >= columnCount() || !m_rows) return {};
            const auto source = (*m_indexes)[static_cast<std::size_t>(index.row())];
            if (source >= m_rows->size()) return {};
            if (role == Qt::DisplayRole || role == Qt::ToolTipRole)
                return ks::i18n::sourceText((*m_rows)[source].columns[index.column()]);
            if (role == Qt::TextAlignmentRole) return int(Qt::AlignLeft | Qt::AlignVCenter);
            return {};
        }
        QVariant headerData(int section, Qt::Orientation orientation, int role) const override
        {
            if (role != Qt::DisplayRole) return {};
            if (orientation == Qt::Vertical) return section + 1;
            static const QStringList headers{QStringLiteral("PID"), QStringLiteral("API ID"), QStringLiteral("Hook 类型"),
                QStringLiteral("API"), QStringLiteral("覆盖状态"), QStringLiteral("入口地址"), QStringLiteral("原因")};
            return section >= 0 && section < headers.size() ? QVariant(ks::i18n::sourceText(headers[section])) : QVariant();
        }
        bool matches(const std::shared_ptr<const std::vector<WinAPIDock::CoverageDisplayRow>>& rows, const QString& filter, int column, Qt::SortOrder order) const
        { return m_rows == rows && m_filter == filter && m_appliedSortColumn == column && m_appliedSortOrder == order; }

        // sourceRowAt：
        // - 作用：按模型行号取出该行对应的原始覆盖行；排序和筛选后的行号先经 m_indexes 映射回源行；
        // - 调用方式：覆盖表右键菜单弹出前调用，把整行复制一份冻结下来；
        // - 入参 row：模型行号（本表没有代理模型，与视图行号相同）；
        // - 入参 rowOut：输出的源行副本，不能为空；
        // - 返回：行号有效且取到源行时为 true，否则为 false 且不改 rowOut。
        bool sourceRowAt(const int row, WinAPIDock::CoverageDisplayRow* rowOut) const
        {
            // 行号越界、输出为空或还没有快照时直接返回。
            if (rowOut == nullptr || row < 0 || row >= rowCount() || !m_rows || !m_indexes)
            {
                return false;
            }

            // source：模型行对应的源快照下标。
            const std::size_t source = (*m_indexes)[static_cast<std::size_t>(row)];
            if (source >= m_rows->size())
            {
                return false;
            }
            *rowOut = (*m_rows)[source];
            return true;
        }
        void replace(std::shared_ptr<const std::vector<WinAPIDock::CoverageDisplayRow>> rows,
            std::shared_ptr<const std::vector<std::size_t>> indexes, QString filter = {},
            int sortColumn = -1, Qt::SortOrder sortOrder = Qt::AscendingOrder)
        {
            const bool sameRows = m_rows == rows && m_filter == filter && m_indexes && indexes;
            if (sameRows) emit layoutAboutToBeChanged({}, QAbstractItemModel::VerticalSortHint);
            else beginResetModel();
            // Selection models create their persistent indexes in the signal.
            const auto previousPersistent = sameRows ? persistentIndexList() : QModelIndexList{};
            auto previousRows = std::move(m_rows);
            auto previousIndexes = std::move(m_indexes);
            m_rows = std::move(rows); m_indexes = std::move(indexes); m_filter = std::move(filter);
            m_appliedSortColumn = sortColumn; m_appliedSortOrder = sortOrder;
            if (sameRows) {
                std::vector<int> destination(m_rows->size(), -1);
                for (std::size_t row = 0; row < m_indexes->size(); ++row) destination[(*m_indexes)[row]] = static_cast<int>(row);
                QModelIndexList nextPersistent; nextPersistent.reserve(previousPersistent.size());
                for (const auto& index : previousPersistent) {
                    const auto source = (*previousIndexes)[static_cast<std::size_t>(index.row())];
                    nextPersistent.push_back(source < destination.size() && destination[source] >= 0 ? this->index(destination[source], index.column()) : QModelIndex{});
                }
                changePersistentIndexList(previousPersistent, nextPersistent);
                emit layoutChanged({}, QAbstractItemModel::VerticalSortHint);
            } else endResetModel();
            // Large immutable snapshots can become last-owned here; release their strings off GUI.
            QThreadPool::globalInstance()->start(QRunnable::create(
                [previousRows = std::move(previousRows), previousIndexes = std::move(previousIndexes)]() {}));
        }
    private:
        QString m_filter;
        std::function<void()> m_request;
        int m_requestedSortColumn = -1, m_appliedSortColumn = -1;
        Qt::SortOrder m_requestedSortOrder = Qt::AscendingOrder, m_appliedSortOrder = Qt::AscendingOrder;
        std::shared_ptr<const std::vector<WinAPIDock::CoverageDisplayRow>> m_rows;
        std::shared_ptr<const std::vector<std::size_t>> m_indexes;
    };

    QString coverageText(const wchar_t* text, std::size_t capacity)
    { return QString::fromWCharArray(text, static_cast<int>(wcsnlen_s(text, capacity))); }
    QString coverageStateText(std::uint32_t state)
    {
        using ks::winapi_monitor::CoverageState;
        switch (static_cast<CoverageState>(state))
        {
        case CoverageState::Installed: return QStringLiteral("已安装");
        case CoverageState::SharedEntry: return QStringLiteral("共享入口");
        case CoverageState::CategoryDisabled: return QStringLiteral("分类关闭");
        case CoverageState::WaitingModule: return QStringLiteral("等待模块");
        case CoverageState::ExportMissing: return QStringLiteral("导出缺失");
        case CoverageState::RuleExcluded: return QStringLiteral("规则排除");
        case CoverageState::RetryableFailure: return QStringLiteral("可重试失败");
        case CoverageState::Unsupported: return QStringLiteral("不支持");
        case CoverageState::Removed: return QStringLiteral("已移除");
        }
        return QStringLiteral("未知");
    }
    QString coverageKindText(std::uint32_t kind)
    {
        using ks::winapi_monitor::HookKind;
        switch (static_cast<HookKind>(kind))
        {
        case HookKind::Strong: return QStringLiteral("强类型");
        case HookKind::Raw: return QString::fromLatin1("Raw");
        case HookKind::Fake: return QString::fromLatin1("Fake");
        case HookKind::DynamicExtension: return QStringLiteral("动态扩展");
        }
        return QStringLiteral("未知");
    }

    // coverageReaderCreationTime：
    // - 作用：在会话的管道读取端列表里，按 PID 和会话标识找到该进程的创建时间；
    // - 调用方式：flushCoverageUpdates 在 GUI 线程收到某个 PID 的覆盖数据时调用；
    // - 入参 backend：当前会话后端，可为空；
    // - 入参 pid：覆盖快照所属 PID；
    // - 入参 session：覆盖快照携带的会话标识，与读取端的会话标识一致才算同一条管道；
    // - 返回：找到时返回创建时间（FILETIME，100ns），找不到返回 0。
    std::uint64_t coverageReaderCreationTime(
        const std::shared_ptr<WinAPISessionBackend>& backend,
        const std::uint32_t pid,
        const std::uint64_t session)
    {
        // 没有会话后端或 PID 无效时没有可查的读取端。
        if (!backend || pid == 0)
        {
            return 0;
        }

        // 读取端在加入列表前已写好 PID、会话标识和创建时间，之后不再修改；持锁遍历列表即可。
        const std::lock_guard<std::mutex> lock(backend->readerMutex);
        for (const auto& reader : backend->readers)
        {
            if (reader && reader->pid == pid && reader->session == session)
            {
                return reader->creation;
            }
        }
        return 0;
    }
}

void WinAPISessionBackend::queueCoverageSnapshot(std::uint32_t pid, std::uint64_t session, std::uint64_t revision,
    std::vector<ks::winapi_monitor::ApiMonitorEventPacket> rows, bool stale, std::uint64_t generation)
{
    std::shared_ptr<const std::vector<CoverageDisplayRow>> displayRows;
    if (!stale)
    {
        auto prepared = std::make_shared<std::vector<CoverageDisplayRow>>();
        prepared->reserve(rows.size());
        for (const auto& packet : rows)
        {
            const QString api = coverageText(packet.moduleName, std::size(packet.moduleName)) + QString::fromLatin1("!")
                + coverageText(packet.apiName, std::size(packet.apiName));
            const QString state = coverageStateText(packet.coverageState);
            const QString kind = coverageKindText(packet.hookKind);
            const QString detail = coverageText(packet.detailText, std::size(packet.detailText));
            prepared->push_back({{QString::number(pid), QString::number(packet.apiId), kind, api, state,
                QString::fromLatin1("0x%1").arg(static_cast<qulonglong>(packet.hookAddress), 0, 16), detail}, api + state + kind + detail});
        }
        displayRows = std::move(prepared);
    }
    const std::lock_guard<std::mutex> lock(pendingMutex);
    if (generation != config.generation) return;
    auto& pending = pendingCoverage[pid];
    if (pending.session && (pending.session != session || pending.revision > revision)) return;
    pending.session = session;
    pending.revision = revision;
    pending.stale = stale;
    if (!stale) { pending.rows = std::move(rows); pending.displayRows = std::move(displayRows); pending.complete = true; }
}

void WinAPIDock::flushCoverageUpdates()
{
    // A canceled GUI delivery only publishes a value flag. This existing tick
    // reconciles it and recomputes the latest replaceable projection/hash.
    if (m_coverageHashDeliveryDropped && m_coverageHashDeliveryDropped->exchange(false)) {
        m_coverageHashPending = false; refreshCoverageDefinitionHash();
    }
    if (m_coverageFilterDeliveryDropped && m_coverageFilterDeliveryDropped->exchange(false)) {
        m_coverageFilterRunning = false; m_coverageDirty = true; updateCoverageView();
    }
    std::unordered_map<std::uint32_t, CoverageViewState> updates;
    {
        const std::lock_guard<std::mutex> lock(m_pendingMutex);
        updates.swap(m_pendingCoverage);
    }
    bool changed = false;
    for (auto& [pid, update] : updates)
    {
        auto& visible = m_coverageViews[pid];
        if (visible.session && (visible.session != update.session || visible.revision > update.revision)) continue;
        visible.session = update.session;
        // 记下这个 PID 的进程创建时间，供覆盖表右键跳转确认进程身份；已记录的 PID 不重复查。
        if (m_coverageCreationTimes.find(pid) == m_coverageCreationTimes.end())
        {
            // coverageCreation：先按 PID + 会话标识在当前会话的管道读取端里查。
            std::uint64_t coverageCreation = coverageReaderCreationTime(m_sessionBackend, pid, update.session);
            // 停止后读取端会被回收；根进程改用启动成功时记下的进程身份。
            if (coverageCreation == 0 && pid == m_currentSessionPid && pid == m_residentAgentPid)
            {
                coverageCreation = m_residentAgentCreationTime100ns;
            }
            if (coverageCreation != 0)
            {
                m_coverageCreationTimes[pid] = coverageCreation;
            }
        }
        if (update.complete) {
            visible.revision = update.revision; visible.rows = std::move(update.rows); visible.displayRows = std::move(update.displayRows); visible.complete = true;
            const auto rows = visible.displayRows; const auto dispatcher = m_coverageDispatcher;
            if (rows && dispatcher) QThreadPool::globalInstance()->start(QRunnable::create([this, rows, dispatcher]() {
                auto entries = std::make_shared<ks::monitor::WinAPIFilterCatalog>(); entries->reserve(rows->size());
                for (const auto& row : *rows) {
                    const auto api = row.columns.value(3); const int split = api.indexOf(QChar('!'));
                    if (split > 0 && split + 1 < api.size()) entries->push_back({api.left(split), api.mid(split + 1), {}});
                }
                dispatcher->post([this, entries]() { queueEventRuleCatalog(entries); });
            }));
        }
        visible.stale = update.stale;
        if (pid == m_currentSessionPid && !visible.rows.empty())
        {
            m_definitionMismatch = m_coverageDefinitionHash.isEmpty()
                || m_coverageDefinitionHash != QByteArray(visible.rows.front().definitionSha256, 64);
        }
        changed = true;
    }
    if (!changed) return;
    m_coverageDirty = true;
    const QSignalBlocker blocker(m_coveragePidCombo);
    const auto previousPid = m_coveragePidCombo->currentData().toUInt();
    m_coveragePidCombo->clear();
    std::vector<std::uint32_t> pids;
    for (const auto& [pid, view] : m_coverageViews) pids.push_back(pid);
    std::sort(pids.begin(), pids.end());
    for (const auto pid : pids) m_coveragePidCombo->addItem(QString::number(pid), pid);
    const int selected = m_coveragePidCombo->findData(previousPid);
    if (selected >= 0) m_coveragePidCombo->setCurrentIndex(selected);
    if (m_resultTabs->currentIndex() == 1) updateCoverageView();
}

void WinAPIDock::initializeCoverageTable()
{
    m_coverageDispatcher = std::make_shared<ks::ui::AsyncUiDispatcher>(this);
    m_coverageModel = new CoverageTableModel(m_coverageTable, [this]() { updateCoverageView(); });
    m_coverageTable->setModel(m_coverageModel);
    // 覆盖表行右键：页面自己的跳转项在前，共享表格层在菜单显示时补上复制和导出。
    m_coverageTable->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_coverageTable, &QTableView::customContextMenuRequested, this, [this](const QPoint& position) {
        showCoverageContextMenu(position);
    });
    auto* watcher = new QFileSystemWatcher(this);
    const QString directory = QApplication::applicationDirPath() + QStringLiteral("/profiles");
    watcher->addPath(directory);
    watcher->addPath(directory + QStringLiteral("/api_monitor_definitions.json"));
    connect(watcher, &QFileSystemWatcher::directoryChanged, this, [this, watcher, directory]() {
        // Atomic replacement invalidates a file watch. The directory watch reconnects it.
        if (watcher->files().isEmpty()) watcher->addPath(directory + QStringLiteral("/api_monitor_definitions.json"));
        refreshCoverageDefinitionHash(); loadEventRuleDefinitions();
    });
    connect(watcher, &QFileSystemWatcher::fileChanged, this, [this]() { refreshCoverageDefinitionHash(); loadEventRuleDefinitions(); });
    refreshCoverageDefinitionHash();
}

void WinAPIDock::refreshCoverageDefinitionHash()
{
    m_coverageHashDirty = true;
    if (m_coverageHashPending || !m_coverageDispatcher) return;
    m_coverageHashPending = true;
    const auto deliveryDropped = m_coverageHashDeliveryDropped = std::make_shared<std::atomic_bool>(false);
    m_coverageHashDirty = false;
    const QString path = QApplication::applicationDirPath() + QStringLiteral("/profiles/api_monitor_definitions.json");
    const auto dispatcher = m_coverageDispatcher;
    QThreadPool::globalInstance()->start(QRunnable::create([this, dispatcher, path, deliveryDropped]() {
        QFile file(path);
        QCryptographicHash hasher(QCryptographicHash::Sha256);
        const QByteArray hash = file.open(QIODevice::ReadOnly) && hasher.addData(&file)
            && file.error() == QFileDevice::NoError ? hasher.result().toHex() : QByteArray();
        dispatcher->post([this, hash]() {
            m_coverageHashPending = false;
            const bool changed = m_coverageDefinitionHash != hash;
            m_coverageDefinitionHash = hash;
            if (changed)
            {
                const auto root = m_coverageViews.find(m_currentSessionPid);
                if (root != m_coverageViews.end() && !root->second.rows.empty())
                    m_definitionMismatch = hash.isEmpty() || hash != QByteArray(root->second.rows.front().definitionSha256, 64);
                m_coverageDirty = true;
                updateCoverageView();
                updateStatusLabel();
            }
            if (m_coverageHashDirty) refreshCoverageDefinitionHash();
        }, [deliveryDropped]() { deliveryDropped->store(true); });
    }));
}

void WinAPIDock::updateCoverageView()
{
    if (!m_coverageTable || !m_coveragePidCombo || !m_coverageStatusLabel || !m_coverageDispatcher) return;
    m_coverageDirty = true;
    const auto ticket = ++m_coverageFilterTicket;
    // Hidden coverage keeps its accepted canonical snapshot; only its display projection waits.
    if (!m_coverageTable->isVisible()) return;
    if (!m_coverageDebounceDue)
    {
        if (!m_coverageDebouncePending)
        {
            m_coverageDebouncePending = true;
            QTimer::singleShot(180, this, [this]() {
                m_coverageDebouncePending = false;
                m_coverageDebounceDue = true;
                updateCoverageView();
            });
        }
        return;
    }
    m_coverageDebounceDue = false;
    const auto pid = m_coveragePidCombo->currentData().toUInt();
    const auto iterator = m_coverageViews.find(pid);
    if (iterator == m_coverageViews.end())
    {
        static_cast<CoverageTableModel*>(m_coverageModel)->replace({}, {});
        m_coverageStatusLabel->setText(QStringLiteral("覆盖快照：等待 Agent 完整快照"));
        m_coverageDirty = false;
        return;
    }
    const auto& view = iterator->second;
    const auto remoteHash = view.rows.empty() ? QByteArray() : QByteArray(view.rows.front().definitionSha256, 64);
    const bool mismatch = m_coverageDefinitionHash.isEmpty() || remoteHash != m_coverageDefinitionHash;
    if (pid == m_currentSessionPid) m_definitionMismatch = mismatch;
    QString status = view.stale ? QStringLiteral("覆盖快照：已过期或不完整") : QStringLiteral("覆盖快照：完整");
    status += QStringLiteral(" | PID=%1，修订=%2，API=%3").arg(pid).arg(static_cast<qulonglong>(view.revision)).arg(view.rows.size());
    if (mismatch) status += QStringLiteral(" | API 定义不匹配或缺失");
    m_coverageStatusLabel->setText(status);
    ks::ui::ApplyStatusRole(m_coverageStatusLabel, view.stale || mismatch ? ks::ui::StatusRole::Warning : ks::ui::StatusRole::Info);
    const auto rows = view.displayRows;
    const QString filter = m_coverageFilterEdit->text().trimmed();
    const auto model = static_cast<CoverageTableModel*>(m_coverageModel);
    const int sortColumn = model->requestedSortColumn();
    const auto sortOrder = model->requestedSortOrder();
    const auto language = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
    if (model->matches(rows, filter, sortColumn, sortOrder))
    { m_coverageDirty = false; return; }
    const auto dispatcher = m_coverageDispatcher;
    // One timer samples the latest request; one worker scans it without touching the model.
    if (m_coverageFilterRunning) return;
    m_coverageFilterRunning = true;
    const auto deliveryDropped = m_coverageFilterDeliveryDropped = std::make_shared<std::atomic_bool>(false);
        QThreadPool::globalInstance()->start(QRunnable::create([this, ticket, rows, filter, sortColumn, sortOrder, language, dispatcher, deliveryDropped]() {
            const auto matching = std::make_shared<const std::vector<std::size_t>>(
                rows ? coverageMatchingRows(*rows, filter, sortColumn, sortOrder, language) : std::vector<std::size_t>());
            dispatcher->post([this, ticket, rows, matching, filter, sortColumn, sortOrder]() {
                m_coverageFilterRunning = false;
                if (ticket != m_coverageFilterTicket) { updateCoverageView(); return; }
                if (!m_coverageTable->isVisible()) return;
                auto commit = [this, ticket, rows, matching, filter, sortColumn, sortOrder]() {
                    if (ticket != m_coverageFilterTicket || !m_coverageTable->isVisible()) return;
                    static_cast<CoverageTableModel*>(m_coverageModel)->replace(rows, matching, filter, sortColumn, sortOrder);
                    m_coverageDirty = false;
                };
                if (!ks::ui::DeferTableUiCommitIfContextMenuOpen(this,
                    QStringLiteral("winapi-coverage-projection-apply"), {m_coverageTable}, commit)) commit();
            }, [deliveryDropped]() { deliveryDropped->store(true); });
        }));
}

void WinAPIDock::resetCoverageView()
{
    {
        const std::lock_guard<std::mutex> lock(m_pendingMutex);
        m_pendingCoverage.clear();
    }
    m_coverageViews.clear();
    // 进程身份随覆盖视图一起作废，新会话收到覆盖数据时重新记录。
    m_coverageCreationTimes.clear();
    refreshCoverageDefinitionHash();
    m_coveragePidCombo->clear();
    m_coverageDirty = true;
    updateCoverageView();
}

void WinAPIDock::markCoverageStale()
{
    flushCoverageUpdates();
    for (auto& [pid, view] : m_coverageViews) view.stale = true;
    m_coverageDirty = true;
    if (m_resultTabs->currentIndex() == 1) updateCoverageView();
}

void WinAPIDock::showCoverageContextMenu(const QPoint& position)
{
    // 表格或模型还没建好时不弹菜单。
    if (m_coverageTable == nullptr || m_coverageModel == nullptr)
    {
        return;
    }

    // ---- 冻结右键所在行：经模型的排序/筛选映射取源行，点击时不再读当前选中行 ----
    // clickedIndex：右键命中的单元格；点在空白处时无效，三项跳转全部禁用，共享复制/导出照常补上。
    const QModelIndex clickedIndex = m_coverageTable->indexAt(position);
    // frozenRow：右键行的源数据副本（PID、API ID、Hook 类型、API、覆盖状态、入口地址、原因）。
    WinAPIDock::CoverageDisplayRow frozenRow;
    // hasRow：是否取到了右键行的源数据。
    const bool hasRow = clickedIndex.isValid()
        && clickedIndex.model() == m_coverageModel
        && static_cast<const CoverageTableModel*>(m_coverageModel)->sourceRowAt(clickedIndex.row(), &frozenRow);

    // frozenPid：覆盖行所属进程 PID；0 表示无效。
    quint32 frozenPid = 0;
    // frozenEntryAddress：覆盖行记录的入口地址；0 表示这条 API 没有可用的入口。
    quint64 frozenEntryAddress = 0;
    // frozenEntryAddressText：入口地址列原文，用在悬停说明里，与表格显示一致。
    QString frozenEntryAddressText;
    // frozenApiText：要填进事件筛选框的 API 文本，格式与事件表 API 列一致（模块!函数，没有模块时只有函数名）。
    QString frozenApiText;
    if (hasRow)
    {
        // PID 列是十进制数字。
        bool pidOk = false;
        const quint32 parsedPid = frozenRow.columns.value(0).trimmed().toUInt(&pidOk);
        frozenPid = pidOk ? parsedPid : 0U;

        // 入口地址列是“0x + 十六进制”文本，去掉前缀后按十六进制解析。
        frozenEntryAddressText = frozenRow.columns.value(5).trimmed();
        QString addressDigits = frozenEntryAddressText;
        if (addressDigits.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
        {
            addressDigits = addressDigits.mid(2);
        }
        bool addressOk = false;
        const quint64 parsedAddress = addressDigits.toULongLong(&addressOk, 16);
        frozenEntryAddress = addressOk ? parsedAddress : 0U;

        // API 列是“模块!函数”；函数名为空时不提供筛选，模块为空时只填函数名。
        const QString apiColumn = frozenRow.columns.value(3).trimmed();
        const int apiSplit = apiColumn.indexOf(QChar('!'));
        const QString apiModule = apiSplit >= 0 ? apiColumn.left(apiSplit).trimmed() : QString();
        const QString apiFunction = apiSplit >= 0 ? apiColumn.mid(apiSplit + 1).trimmed() : apiColumn;
        if (!apiFunction.isEmpty())
        {
            frozenApiText = apiModule.isEmpty()
                ? apiFunction
                : QStringLiteral("%1!%2").arg(apiModule, apiFunction);
        }
    }

    // frozenCreationTime100ns：收到该 PID 覆盖数据时记下的进程创建时间；0 表示没有记录。
    quint64 frozenCreationTime100ns = 0;
    if (frozenPid != 0U)
    {
        const auto creationIterator = m_coverageCreationTimes.find(frozenPid);
        if (creationIterator != m_coverageCreationTimes.end())
        {
            frozenCreationTime100ns = static_cast<quint64>(creationIterator->second);
        }
    }

    // ---- 菜单显式套用不透明主题样式，避免继承透明背景导致浅色下黑底黑字 ----
    QMenu menu(this);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    // 禁用原因写在悬停说明里，菜单需要打开 tooltip 显示。
    menu.setToolTipsVisible(true);
    // noRowTip：右键点在空白处时三项共用的说明。
    const QString noRowTip = ks::i18n::sourceText(QStringLiteral("请在覆盖记录行上右键"));

    // 1) 筛选此 API 的事件：切到“API 事件”页，只替换事件筛选框的文字。
    QAction* const filterEventsAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/filter_funnel.svg")),
        ks::i18n::sourceText(QStringLiteral("筛选此 API 的事件")));
    // canFilterEvents：取到了 API 名且事件筛选框存在。
    const bool canFilterEvents = hasRow && !frozenApiText.isEmpty() && m_eventFilterEdit != nullptr;
    filterEventsAction->setEnabled(canFilterEvents);
    // 悬停说明：依次说明空白处、没有 API 名，否则写明会填入的文字。
    filterEventsAction->setToolTip(!hasRow
        ? noRowTip
        : frozenApiText.isEmpty()
        ? ks::i18n::sourceText(QStringLiteral("此行没有 API 名称"))
        : ks::i18n::sourceText(QStringLiteral("切到“API 事件”页，用 %1 替换筛选框内容")).arg(frozenApiText));

    // 2) 在内存工作台打开入口地址：PID、创建时间和入口地址都可用时才启用；没有创建时间不能确认进程身份。
    QAction* const openEntryAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/memwb_tab_hex.svg")),
        ks::i18n::sourceText(QStringLiteral("在内存工作台打开入口地址")));
    // canOpenEntry：是否具备跳到内存工作台的全部条件。
    const bool canOpenEntry = hasRow
        && frozenPid != 0U
        && frozenEntryAddress != 0U
        && frozenCreationTime100ns != 0U;
    openEntryAction->setEnabled(canOpenEntry);
    // 悬停说明：按空白处、无入口地址、无 PID、无创建时间的顺序写禁用原因，可用时写明目标。
    openEntryAction->setToolTip(!hasRow
        ? noRowTip
        : frozenEntryAddress == 0U
        ? ks::i18n::sourceText(QStringLiteral("此行没有入口地址"))
        : frozenPid == 0U
        ? ks::i18n::sourceText(QStringLiteral("此行没有可用的 PID"))
        : frozenCreationTime100ns == 0U
        ? ks::i18n::sourceText(QStringLiteral("没有记录此进程的创建时间，无法确认进程身份。重新开始监控后再试"))
        : ks::i18n::sourceText(QStringLiteral("在内存页打开 PID %1，定位到入口地址 %2"))
            .arg(frozenPid)
            .arg(frozenEntryAddressText));

    // 3) 打开进程详情：有创建时间按 PID+创建时间打开；没有时按 PID 打开当前进程，悬停说明写明。
    QAction* const openProcessAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_details.svg")),
        ks::i18n::sourceText(QStringLiteral("打开进程详情")));
    openProcessAction->setEnabled(hasRow && frozenPid != 0U);
    // 悬停说明：空白处、无 PID 时写禁用原因；没有创建时间时写明按 PID 打开。
    openProcessAction->setToolTip(!hasRow
        ? noRowTip
        : frozenPid == 0U
        ? ks::i18n::sourceText(QStringLiteral("此行没有对应的进程"))
        : frozenCreationTime100ns != 0U
        ? ks::i18n::sourceText(QStringLiteral("打开 PID %1 的进程详情")).arg(frozenPid)
        : ks::i18n::sourceText(QStringLiteral("按 PID 打开当前进程，进程可能已退出或 PID 已被复用")));

    // selectedAction：用户点中的动作；共享层追加的复制与导出项由它们自己的信号处理。
    const QAction* const selectedAction = menu.exec(m_coverageTable->viewport()->mapToGlobal(position));
    if (selectedAction == nullptr)
    {
        return;
    }

    if (selectedAction == filterEventsAction && canFilterEvents)
    {
        // 只替换关键字筛选框的文字；前置/后置筛选规则、时间范围和列视图保持不变。
        // setText 触发 textChanged，由已有连接重新应用事件筛选。
        m_eventFilterEdit->setText(frozenApiText);

        // 按导航 id 找“API 事件”页，不依赖页签顺序。
        if (m_resultTabs != nullptr)
        {
            for (int tabIndex = 0; tabIndex < m_resultTabs->count(); ++tabIndex)
            {
                // tabPage：当前检查的结果页。
                const QWidget* const tabPage = m_resultTabs->widget(tabIndex);
                if (tabPage != nullptr
                    && tabPage->property("ksword_monitor_navigation_id").toString() == QStringLiteral("winapi-events"))
                {
                    m_resultTabs->setCurrentIndex(tabIndex);
                    break;
                }
            }
        }
        return;
    }

    if (selectedAction == openEntryAction && canOpenEntry)
    {
        // 使用弹菜单前冻结的 PID、创建时间和入口地址；进程已退出或 PID 被复用时由内存页拒绝跳转。
        ks::ui::RequestOpenProcessAddressInWorkbench(frozenPid, frozenCreationTime100ns, frozenEntryAddress);
        return;
    }

    if (selectedAction == openProcessAction && frozenPid != 0U)
    {
        // 有创建时间时进程已退出或 PID 被复用会被进程页拒绝；为 0 时按 PID 打开当前进程。
        ks::ui::RequestOpenProcessDetail(frozenPid, frozenCreationTime100ns);
    }
}
