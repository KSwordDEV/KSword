#include "ProcessDetectionPane.h"
#include "ProcessDetectionMethods.h"
#include "ProcessResearchCatalog.h"
#include "ProcessDetectionSelector.h"
#include "ProcessLiveDump.h"
#include "../PluginHost.h"
#include <QDir>
#include <QMessageBox>
#include <QTemporaryDir>
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/DetailLayoutHost.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlatTableModel.h"
#include "../UI/PageControlStyle.h"
#include "../UI/FlowLayout.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ToolbarMetrics.h"
#include <QMenu>
#include <QProgressBar>
#include <QElapsedTimer>
#include <QCheckBox>
#include <QRegularExpression>
#include <QLineEdit>
#include <QSortFilterProxyModel>
#include "../UI/ResultTableHost.h"
#include "../UI/StructuredFieldView.h"
#include "../theme.h"
#include "../ksword/string/string.h"
#include <QDateTime>
#include <algorithm>

#include <QHash>
#include <QSet>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QPushButton>
#include <QSplitter>
#include <QTabWidget>
#include <QVBoxLayout>

namespace ksword::detection
{
    namespace
    {
        using TableModel = ks::ui::FlatTableModel<QStringList>;


        QString statusName(Status status)
        {
            switch (status)
            {
            case Status::Complete: return QStringLiteral("完成");
            case Status::Partial: return QStringLiteral("部分完成");
            case Status::Unavailable: return QStringLiteral("不可用");
            case Status::Failed: return QStringLiteral("失败");
            case Status::Cancelled: return QStringLiteral("已取消");
            }
            return {};
        }

        QString objectText(quint64 value)
        {
            return value ? QStringLiteral("0x%1").arg(value, 0, 16) : QString();
        }

        struct DisplaySnapshot
        {
            QString started;
            QString dumpNotice;
            std::vector<QStringList> reports;
            std::vector<QStringList> evidence;
            std::shared_ptr<const ProcessEnumeration> base;
            ProcessObservations observations;
            int usable = 0;
            int complete = 0;
            int unavailable = 0;
            int failed = 0;
            int cancelled = 0;
            bool quickViewComparison = false; // quickViewComparison：本次是否为首页同款快速视图比对。
            int missingFromViews = 0;         // missingFromViews：至少一种进程视图看不到的观测数（与首页同一计数规则）。
            bool quickBaselineComplete = false; // quickBaselineComplete：快速比对的基准（进程快照）是否完整读取。
            int quickIncompleteViews = 0;       // quickIncompleteViews：快速比对中没有完整读取的视图数（读取失败、不可用或只读到一部分）。
        };

        // Build rows and the process tooltip index on the same worker as acquisition.
        // Raw R0 matrices remain available in the dedicated Cross-View page.
        DisplaySnapshot present(const ScanResult& scan,
            const ks::i18n::SourceTextSnapshot& language, const ks::ui::AsyncOperationToken& token)
        {
            DisplaySnapshot result;
            result.observations = summarizeProcesses(scan);
            result.started = result.observations.sampled;
            const auto catalog = Methods();
            QHash<MethodMask, QString> names;
            std::array<QString, ResearchCount> researchNames;
            for (const auto& point : ResearchCatalog())
                researchNames[point.id-1] = QStringLiteral("%1. %2").arg(point.id).arg(language.sourceText(point.name));
            auto methodNames = [&](MethodMask mask)
            {
                const auto existing = names.constFind(mask);
                if (existing != names.constEnd()) return *existing;
                QStringList selected;
                for (const auto& method : catalog)
                    if (method.bit & mask) selected.append(language.sourceText(method.name));
                return names.insert(mask, selected.join(QStringLiteral(", "))).value();
            };
            for (const auto& report : scan.reports)
            {
                result.usable += report.status == Status::Complete || report.status == Status::Partial;
                result.complete += report.status == Status::Complete;
                result.unavailable += report.status == Status::Unavailable;
                result.failed += report.status == Status::Failed;
                result.cancelled += report.status == Status::Cancelled;
                const QString label = report.researchId ? researchNames.at(report.researchId-1) : methodNames(report.method);
                result.reports.push_back({label, statusName(report.status),
                    QString::number(report.elapsedMs), QString::number(report.count), report.detail});
            }
            result.evidence.reserve(static_cast<size_t>(scan.evidence.size()));
            std::vector<QStringList> ordinary;
            QSet<quint32> listedPids;
            for (const auto& e : scan.evidence)
                if (e.methods & ProcessBaseline) listedPids.insert(e.pid);
            for (const auto& entry : scan.evidence)
            {
                if (token.isCanceled()) return result;
                QStringList matched;
                if (entry.researchPoints.any())
                {
                    for (const auto& point : ResearchCatalog())
                        if (entry.researchPoints.test(point.id-1)) matched.append(researchNames[point.id-1]);
                }
                const auto sources = methodNames(entry.methods);
                if (!sources.isEmpty()) matched.append(sources);
                const QString methods = matched.join(QStringLiteral(", "));
                QString category = QStringLiteral("此方法报告的记录");
                if (entry.absentFromBaseline) category = QStringLiteral("两次进程快照均无此 PID");
                else if (!entry.category.isEmpty()) category = entry.category;
                else if (entry.historical) category = QStringLiteral("历史记录");
                else if (entry.lifetimeUnknown) category = QStringLiteral("生命周期未核实");
                else if (!entry.scope.isEmpty()) category = QStringLiteral("来自外部数据源");
                else if (listedPids.contains(entry.pid)) category = QStringLiteral("进程快照中可见");
                auto& rows = entry.absentFromBaseline ? result.evidence : ordinary;
                rows.push_back({category, entry.scope.isEmpty() ? QStringLiteral("本机") : entry.scope,
                    entry.pid || (entry.methods & ProcessBaseline) ? QString::number(entry.pid) : QString(),
                    QString(), entry.image, objectText(entry.objectAddress),
                    entry.creationTime100ns ? QString::fromStdString(ks::str::FileTime100nsToLocalText(entry.creationTime100ns)) : QString(),
                    methods, entry.detail, entry.creationTime100ns ? QString::number(entry.creationTime100ns) : QString()});

            }
            const auto addNative = [&](const auto& row, QString tid, MethodMask group)
            {
                if (!ComparableAnomalies(scan, row)) return;
                const auto detail = language.sourceText(QStringLiteral("来源掩码 %1，异常掩码 %2。%3"))
                    .arg(objectText(row.sourceMask), objectText(row.anomalyFlags), QString::fromStdString(row.detail));
                result.evidence.push_back({QStringLiteral("内核结构差异"), QStringLiteral("本机"),
                    QString::number(row.processId), std::move(tid), QString::fromStdString(row.imageName),
                    objectText(row.objectAddress), QString(), methodNames(scan.selected & group), detail, QString()});
            };
            if (scan.processCrossView)
                for (const auto& row : scan.processCrossView->entries)
                {
                    if (token.isCanceled()) return result;
                    addNative(row, {}, ProcessKernelMethods);
                }
            if (scan.threadCrossView)
                for (const auto& row : scan.threadCrossView->entries)
                {
                    if (token.isCanceled()) return result;
                    addNative(row, QString::number(row.threadId), ThreadKernelMethods);
                }
            const auto byProcess = [](const QStringList& left, const QStringList& right) {
                if (left[1] != right[1]) return left[1] < right[1];
                return left[2].toUInt() < right[2].toUInt();
            };
            std::stable_sort(result.evidence.begin(), result.evidence.end(), byProcess);
            std::stable_sort(ordinary.begin(), ordinary.end(), byProcess);
            // Surface discrepancies before ordinary baseline rows on large hosts.
            result.evidence.insert(result.evidence.end(), std::make_move_iterator(ordinary.begin()),
                std::make_move_iterator(ordinary.end()));
            return result;
        }

        struct ResultTable
        {
            ks::ui::TableActionTableView* view;
            TableModel* model;
            ks::ui::ResultTableHost* host;
        };

        ResultTable makeTable(QWidget* parent, const QStringList& titles, const QStringList& ids)
        {
            auto* view = new ks::ui::TableActionTableView(parent);
            view->setSelectionBehavior(QAbstractItemView::SelectRows);
            view->setSelectionMode(QAbstractItemView::ExtendedSelection);
            view->setEditTriggers(QAbstractItemView::NoEditTriggers);
            view->setAlternatingRowColors(true);
            view->verticalHeader()->hide();
            std::vector<TableModel::ColumnSpec> columns;
            QList<ks::ui::ResultTableColumn> bindings;
            for (int i = 0; i < titles.size(); ++i)
            {
                columns.push_back({titles.at(i)});
                bindings.append({i, ids.at(i)});
            }
            auto* model = new TableModel(std::move(columns),
                [kindColumn = ids.indexOf(QStringLiteral("kind")), detailColumn = ids.indexOf(QStringLiteral("detail"))]
                (const QStringList& row, int column, int role) -> QVariant
                {
                    if (role == Qt::DisplayRole || role == Qt::ToolTipRole)
                    {
                        const auto& value = row.at(column);
                        if (column != kindColumn && column != detailColumn) return value;
                        // Collector diagnostics can originate in either language, mixed with raw event fields.
                        const auto& language = ks::i18n::LanguageManager::instance();
                        if (!value.contains(QChar::LineFeed)) return language.packedSourceText(value);
                        auto lines = value.split(QChar::LineFeed);
                        for (auto& line : lines) line = language.packedSourceText(line);
                        return lines.join(QChar::LineFeed);
                    }
                    if (role == Qt::ForegroundRole && column == 0 &&
                        (row.front() == QStringLiteral("两次进程快照均无此 PID") || row.front() == QStringLiteral("内核结构差异")))
                        return KswordTheme::WarningColor();
                    return {};
                }, view);
            auto* host = ks::ui::ResultTableHost::ensure(view);
            ks::ui::ResultTableCapabilities capabilities;
            capabilities.actionBar = ks::ui::TableActionBarMode::Compact;
            host->bindModel(model, bindings, capabilities);
            view->horizontalHeader()->setStretchLastSection(true);
            return {view, model, host};
        }
    }

    struct ProcessDetectionPane::State
    {
        ks::ui::AsyncOperation* operation = nullptr;
        ProcessDetectionSelector* selector = nullptr;
        QPushButton* run = nullptr;
        QPushButton* cancel = nullptr;
        QLabel* status = nullptr;
        QProgressBar* progress = nullptr;
        quint64 previewGeneration = 0;
        QLabel* progressCount = nullptr;
        std::shared_ptr<ks::ui::AsyncUiDispatcher> progressDispatcher;
        QLabel* evidenceCaption = nullptr;
        QTabWidget* tabs = nullptr;
        ResultTable findings{};
        ResultTable receipts{};
        ks::ui::StructuredFieldView* details = nullptr;
        QTableView* processes = nullptr;
        QLineEdit* search = nullptr; // search：“进程列表”结果页的文字搜索框，首页跳转时清空。
        EnumerateProcesses enumerate;
        std::function<void(const ProcessEnumeration&, const ProcessObservations&)> reportChanged;
        void setStatus(const QString& message) { status->setText(message); }
        bool cancelRequested = false;

        void showDetail()
        {
            if (tabs->currentWidget() == processes) return;
            const auto& table = tabs->currentWidget() == findings.view ? findings : receipts;
            const QModelIndex current = table.view->currentIndex();
            ks::ui::FieldDocument doc;
            if (current.isValid())
            {
                for (int column = 0; column < current.model()->columnCount(); ++column)
                {
                    const auto value = current.siblingAtColumn(column).data().toString();
                    if (!value.isEmpty()) doc.field(current.model()->headerData(column, Qt::Horizontal).toString(), value);
                }
            }
            details->setDocument(doc);
        }
    };

    ProcessDetectionPane::ProcessDetectionPane(QTableView* processes, QCheckBox* tree, QCheckBox* differencesOnly, std::function<void()> refreshTree, const QList<int>& snapshotColumns, EnumerateProcesses enumerate, QWidget* parent) : QWidget(parent), m_state(std::make_unique<State>())
    {
        auto& s = *m_state;
        auto* root = new QVBoxLayout(this);
        ks::ui::StyleWorkspaceContentFrame(this);
        root->setSpacing(0);
        s.processes = processes;
        s.enumerate = std::move(enumerate);
        auto* toolbarWidget = new QWidget(this);
        ks::ui::StylePrimaryToolbar(toolbarWidget);
        auto* headerLayout = new QVBoxLayout(toolbarWidget);
        headerLayout->setContentsMargins(8, 4, 8, 4);
        headerLayout->setSpacing(4);
        auto* toolbar = new ks::ui::FlowLayout(nullptr, 0, 8, 4);
        headerLayout->addLayout(toolbar);
        root->addWidget(toolbarWidget);
        s.operation = new ks::ui::AsyncOperation(this);
        s.progressDispatcher = std::make_shared<ks::ui::AsyncUiDispatcher>(this);
        s.selector = new ProcessDetectionSelector(true, this);
        s.run = new QPushButton(QStringLiteral("开始扫描"), this);
        // 逐页引导目标：深度检测“开始扫描”按钮。
        s.run->setProperty("ks_tour_target", QStringLiteral("ks_process_deep_scan_run"));
        ks::ui::ApplyFlatButtonTheme(s.run, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        s.cancel = new QPushButton(QStringLiteral("取消"), this);
        s.cancel->setEnabled(false);
        toolbar->addWidget(s.run);
        toolbar->addWidget(s.cancel);
        toolbar->addWidget(s.selector);
        auto* settings = new QPushButton(QIcon(QStringLiteral(":/Icon/process_settings.svg")), QString(), this);
        KswordTheme::ApplyCompactIconButtonMetrics(settings);
        settings->setToolTip(QStringLiteral("选择列"));
        auto* columns = new QMenu(settings);
        settings->setMenu(columns);
        connect(columns, &QMenu::aboutToShow, this, [columns, processes, snapshotColumns] {
            columns->clear();
            auto* model = processes->model();
            for (int i : snapshotColumns) {
                auto* action = columns->addAction(model->headerData(i, Qt::Horizontal).toString());
                action->setCheckable(true);
                action->setChecked(!processes->isColumnHidden(i));
                connect(action, &QAction::toggled, processes, [processes, i](bool visible) { processes->setColumnHidden(i, !visible); });
            }
        });
        toolbar->addWidget(settings);
        toolbar->addWidget(tree);
        // “只看视图差异”紧跟树形视图，同属进程列表的显示方式。
        toolbar->addWidget(differencesOnly);
        auto* search = new QLineEdit(this);
        search->setClearButtonEnabled(true);
        search->setPlaceholderText(QStringLiteral("搜索进程"));
        search->setMinimumWidth(search->fontMetrics().horizontalAdvance(QLatin1Char('M')) * 15);
        toolbar->addWidget(search);
        s.search = search;
        auto* proxy = qobject_cast<QSortFilterProxyModel*>(processes->model());
        proxy->setFilterCaseSensitivity(Qt::CaseInsensitive);
        proxy->setDynamicSortFilter(true);
        connect(search, &QLineEdit::textChanged, proxy, [proxy, refreshTree](const QString& searchText) {
            const bool wasFiltered = !proxy->filterRegularExpression().pattern().isEmpty();
            proxy->setFilterFixedString(searchText);
            if (wasFiltered != !searchText.isEmpty()) refreshTree();
        });
        ks::ui::NormalizeToolbarLayout(toolbar);
        s.status = new QLabel(QStringLiteral("等待检测"), this);
        s.status->setWordWrap(true);
        s.status->setTextFormat(Qt::PlainText);
        s.status->setTextInteractionFlags(Qt::TextSelectableByMouse);
        auto* progressRow = new QHBoxLayout;
        progressRow->setSpacing(8);
        s.progress = new QProgressBar(toolbarWidget);
        s.progress->setTextVisible(false);
        s.progress->setMaximumWidth(200);
        s.progress->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
        s.progressCount = new QLabel(toolbarWidget);
        progressRow->addWidget(s.progress);
        progressRow->addWidget(s.progressCount);
        progressRow->addWidget(s.status, 1);
        headerLayout->addLayout(progressRow);
        s.progress->hide();
        s.progressCount->hide();
        auto* splitter = new QSplitter(Qt::Vertical, this);
        s.tabs = new QTabWidget(splitter);
        // 逐页引导目标：深度检测结果分页。
        s.tabs->setProperty("ks_tour_target", QStringLiteral("ks_process_deep_scan_tabs"));
        ks::ui::StyleJoinedResultTabs(s.tabs, toolbarWidget);
        s.findings = makeTable(s.tabs, {QStringLiteral("检查结果"), QStringLiteral("数据来源"), QStringLiteral("PID"),
            QStringLiteral("TID"), QStringLiteral("映像"), QStringLiteral("对象地址"), QStringLiteral("创建时间（本地）"),
            QStringLiteral("发现方式"), QStringLiteral("说明"), QStringLiteral("原始创建时间（FILETIME）")},
            {"kind", "scope", "pid", "tid", "image", "object", "creation", "methods", "detail", "filetime"});
        s.receipts = makeTable(s.tabs, {QStringLiteral("检测方法"), QStringLiteral("状态"), QStringLiteral("耗时 (ms)"),
            QStringLiteral("记录数"), QStringLiteral("说明")}, {"method", "status", "elapsed", "count", "detail"});
        s.tabs->addTab(processes, QStringLiteral("进程列表"));
        s.tabs->addTab(s.receipts.view, QStringLiteral("各方法运行情况"));
        s.tabs->addTab(s.findings.view, QStringLiteral("原始检测记录"));
        auto* header = s.findings.view->horizontalHeader();
        header->setStretchLastSection(false);
        int visual = 0;
        for (int column : {4, 2, 0, 6, 7})
            header->moveSection(header->visualIndex(column), visual++);
        for (int column : {1, 3, 5, 8, 9}) s.findings.view->setColumnHidden(column, true);
        for (auto pair : {qMakePair(4, 180), qMakePair(2, 75), qMakePair(0, 185), qMakePair(6, 165), qMakePair(7, 260)})
            s.findings.view->setColumnWidth(pair.first, pair.second);
        s.receipts.view->setColumnWidth(0, 250);
        s.details = new ks::ui::StructuredFieldView(splitter);
        splitter->addWidget(s.tabs);
        splitter->addWidget(s.details);
        splitter->setStretchFactor(0, 4);
        splitter->setStretchFactor(1, 1);
        auto* host = ks::ui::DetailLayoutRegistry::registerStructuredHost(
            s.findings.view, s.details, this, splitter, s.tabs, s.details);
        if (host) host->setTableView(s.receipts.view);
        root->addWidget(splitter, 1);
        s.evidenceCaption = new QLabel(this);
        s.evidenceCaption->hide();
        s.evidenceCaption->setWordWrap(true);
        s.evidenceCaption->setTextFormat(Qt::PlainText);
        s.evidenceCaption->setTextInteractionFlags(Qt::TextSelectableByMouse);
        root->addWidget(s.evidenceCaption);
        s.details->hide();
        connect(s.tabs, &QTabWidget::currentChanged, this, [this, search, settings, tree, differencesOnly, host = QPointer<ks::ui::DetailLayoutHost>(host)] {
            auto& state = *m_state;
            const bool evidence = state.tabs->currentWidget() == state.findings.view;
            const bool showDetail = state.tabs->currentWidget() != state.processes;
            if (host && showDetail) host->setTableView(evidence ? state.findings.view : state.receipts.view);
            state.details->setVisible(showDetail);
            tree->setVisible(!showDetail);
            // “只看视图差异”只作用于进程列表结果页，其它结果页隐藏。
            differencesOnly->setVisible(!showDetail);
            search->setVisible(!showDetail);
            settings->setVisible(!showDetail);
            state.evidenceCaption->setVisible(evidence);
            state.showDetail();
        });
        for (const auto& table : {s.findings, s.receipts})
            connect(table.view->selectionModel(), &QItemSelectionModel::currentChanged, this,
                [this] { m_state->showDetail(); });
        connect(s.run, &QPushButton::clicked, this, [this] { runSelected(); });
        connect(s.cancel, &QPushButton::clicked, this, [this] {
            m_state->cancelRequested = true;
            m_state->operation->cancel();
        });
        s.operation->setStateChangedCallback([this] {
            auto& state = *m_state;
            const bool running = state.operation->isInFlight();
            state.progress->setVisible(running);
            state.progressCount->setVisible(running && state.progress->maximum() > 0);
            state.run->setEnabled(!running);
            state.cancel->setEnabled(running && !state.cancelRequested);
            if (state.cancelRequested)
                state.setStatus(running ? QStringLiteral("正在取消检测…") : (state.previewGeneration != 0 ? QStringLiteral("扫描被取消，结果不完整。") : QStringLiteral("检测已取消")));
        });
    }

    ProcessDetectionPane::~ProcessDetectionPane()
    {
        m_state->progressDispatcher->close();
        m_state->operation->close();
    }

    void ProcessDetectionPane::runSelected()
    {
        auto& s = *m_state;
        if (s.operation->isInFlight()) return;
        const auto methods = s.selector->selectedMethods();
        auto inputs = s.selector->scanInputs();
        const auto dumpNeeds = RequiredLiveDump(methods, inputs);
        bool captureDump = false;
        if (dumpNeeds.methodCount > 0)
        {
            if (dumpNeeds.needsVolatility)
                inputs.volatilityProgram = ks::plugin_host::installedVolatilityExecutable();
            const bool installed = !dumpNeeds.needsVolatility || !inputs.volatilityProgram.isEmpty();
            using ks::i18n::sourceText;
            QMessageBox confirm(QMessageBox::Question, sourceText(QStringLiteral("深度扫描需要内存转储")),
                installed
                    ? sourceText(QStringLiteral("所选方法中有 %1 项需要内存转储。是否生成本机的临时转储并继续扫描？扫描结束后将删除转储。"))
                        .arg(dumpNeeds.methodCount)
                    : sourceText(QStringLiteral("所选方法中有 %1 项需要 Volatility 3。请在插件管理中安装，或继续运行无需转储的方法。"))
                        .arg(dumpNeeds.methodCount),
                QMessageBox::NoButton, this);
            if (installed)
            {
                QString info;
                if (dumpNeeds.needsVolatility)
                    info = sourceText(QStringLiteral("分析时可能下载与本机 Windows 匹配的符号。"));
                if (dumpNeeds.includeUserPages)
                    info.prepend(sourceText(QStringLiteral("此次转储会请求采集活动的用户进程内存页。")) +
                        (info.isEmpty() ? QString() : QString(QLatin1Char('\n'))));
                confirm.setInformativeText(info);
            }
            auto* proceed = confirm.addButton(installed ? sourceText(QStringLiteral("生成转储并扫描"))
                : sourceText(QStringLiteral("打开插件管理")), QMessageBox::AcceptRole);
            auto* liveOnly = confirm.addButton(sourceText(QStringLiteral("扫描无需转储的方法")), QMessageBox::ActionRole);
            confirm.addButton(sourceText(QStringLiteral("取消")), QMessageBox::RejectRole);
            confirm.setDefaultButton(proceed);
            confirm.exec();
            if (confirm.clickedButton() == liveOnly)
                inputs.dumpUnavailableReason = installed
                    ? QStringLiteral("本次选择了只运行无需转储的方法。")
                    : QStringLiteral("Volatility 3 插件尚未安装或安装校验失败。");
            else if (confirm.clickedButton() == proceed)
            {
                if (!installed)
                {
                    ks::plugin_host::showPluginManager(this, QStringLiteral("volatility3"));
                    return;
                }
                captureDump = true;
                inputs.fetchMissingWindowsSymbols = dumpNeeds.needsVolatility;
            }
            else return;
        }
        startRun(methods, inputs, s.selector->strategyIndex(), s.selector->compareKernel(),
            captureDump, dumpNeeds.includeUserPages, false);
    }

    bool ProcessDetectionPane::runQuickViewComparison()
    {
        auto& s = *m_state;
        // 已有检测在运行：不打断，交给调用方只调整显示方式。
        if (s.operation->isInFlight())
        {
            return false;
        }

        // quick：与首页“隐藏进程（快速）”相同的方法集合——只用三种 R3 进程视图，不需要驱动和转储。
        DetectionSelection quick;
        quick.sources = Defaults(false);
        // 不对比内核进程：首页这一项同样不访问驱动，两边的进程集合与计数规则保持一致。
        startRun(quick, ScanInputs{}, s.selector->strategyIndex(), false, false, false, true);
        return true;
    }

    void ProcessDetectionPane::clearProcessSearch()
    {
        // 清空文字搜索会触发搜索框自身的过滤刷新，结果表随之恢复全部行。
        if (m_state->search != nullptr && !m_state->search->text().isEmpty())
        {
            m_state->search->clear();
        }
    }

    void ProcessDetectionPane::showProcessList()
    {
        // 结果页切换会同步工具行显隐（树形视图、只看视图差异、搜索框只在进程列表页显示）。
        if (m_state->tabs != nullptr && m_state->processes != nullptr)
        {
            m_state->tabs->setCurrentWidget(m_state->processes);
        }
    }

    void ProcessDetectionPane::startRun(const DetectionSelection& methods, const ScanInputs& scanInputs, const int strategy,
        const bool compareKernel, const bool captureDump, const bool includeUserPages, const bool quickViewComparison)
    {
        auto& s = *m_state;
        struct Request {
            DetectionSelection methods;
            ScanInputs inputs;
            ks::i18n::SourceTextSnapshot language;
            EnumerateProcesses enumerate;
            int strategy;
            bool kernel;
            bool captureDump;
            bool includeUserPages;
            bool quickViewComparison; // quickViewComparison：是否为快速视图比对，完成后状态行先写差异计数。
        };
        s.cancelRequested = false;
        s.previewGeneration = 0;
        s.progress->setRange(0, 0);
        s.progressCount->clear();
        s.setStatus(ks::i18n::sourceText(QStringLiteral("正在枚举进程")));
        const auto publish = [this, dispatcher = s.progressDispatcher](const ks::ui::AsyncOperationToken& token,
                int done, int total, QString step, quint64 part = 0, quint64 parts = 0, QString unit = {}) {
            if (token.isCanceled()) return;
            dispatcher->post([this, token, done, total, step = std::move(step), part, parts, unit = std::move(unit)] {
                auto& state = *m_state;
                if (token.isCanceled() || !state.operation->isCurrent(token.generation()) || state.cancelRequested) return;
                state.progress->setRange(0, total * 1000);
                const int fraction = parts ? static_cast<int>(qMin(1.0, double(part) / double(parts)) * 999) : 0;
                state.progress->setValue(done * 1000 + fraction);
                state.progressCount->setText(QStringLiteral("%1/%2").arg(done).arg(total));
                state.progressCount->setVisible(total > 0);
                auto label = ks::i18n::sourceText(step);
                if (!unit.isEmpty()) {
                    const QString count = parts ? QStringLiteral("%1/%2").arg(part).arg(parts) : QString::number(part);
                    label += QStringLiteral("   %1 %2").arg(count, ks::i18n::sourceText(unit));
                }
                state.setStatus(label);
            });
        };
        auto previewQueued = std::make_shared<std::atomic_bool>(false);
        const auto preview = [this, dispatcher = s.progressDispatcher, previewQueued](const ks::ui::AsyncOperationToken& token,
                std::shared_ptr<const ProcessEnumeration> base, ProcessObservations sample) {
            dispatcher->post([this, token, previewQueued, base = std::move(base), sample = std::move(sample)] {
                previewQueued->store(false);
                auto& state = *m_state;
                if (!state.operation->isCurrent(token.generation()) || state.cancelRequested || !state.reportChanged) return;
                if (ks::ui::ResultTableHost::isGroupCommitBlocked({ks::ui::ResultTableHost::ensure(state.processes),
                        state.findings.host, state.receipts.host})) return;
                if (state.previewGeneration != token.generation()) {
                    state.receipts.model->setRows({});
                    state.findings.model->setRows({});
                    state.evidenceCaption->clear();
                    state.showDetail();
                    state.previewGeneration = token.generation();
                }
                state.reportChanged(*base, sample);
            });
        };
        s.operation->submit<Request, std::shared_ptr<DisplaySnapshot>>(
            {methods, scanInputs, ks::i18n::LanguageManager::instance().sourceTextSnapshot(),
                s.enumerate, strategy, compareKernel,
                captureDump, includeUserPages, quickViewComparison},
            [publish, preview, previewQueued](const Request& request, const ks::ui::AsyncOperationToken& token) {
                const auto started = QDateTime::currentDateTimeUtc();
                ScanResult initial;
                initial.startedUtc = started;
                const auto initialSample = summarizeProcesses(initial);
                const auto ready = [&](std::shared_ptr<const ProcessEnumeration> batch) {
                    preview(token, std::move(batch), initialSample);
                };
                auto base = std::make_shared<ProcessEnumeration>(request.enumerate(request.strategy, request.kernel, ready));
                if (!base->records.empty()) ready(base);
                auto inputs = request.inputs;
                std::unique_ptr<QTemporaryDir> dumpDirectory;
                QString dumpNotice = inputs.dumpUnavailableReason;
                if (request.captureDump && !token.isCanceled())
                {
                    publish(token, 0, 0, QStringLiteral("正在生成本机内存转储…"));
                    dumpDirectory = std::make_unique<QTemporaryDir>(
                        QDir::temp().absoluteFilePath(QStringLiteral("ksword-process-scan-XXXXXX")));
                    if (dumpDirectory->isValid())
                    {
                        const auto dump = CaptureProcessLiveDump(dumpDirectory->filePath(QStringLiteral("memory.dmp")),
                            request.includeUserPages, [&token] { return token.isCanceled(); });
                        inputs.memoryImage = dump.path;
                        inputs.memoryImageScope = request.language.sourceText(QStringLiteral("本次本机转储"));
                        if (inputs.memoryImage.isEmpty())
                            inputs.dumpUnavailableReason = dump.cancelled
                                ? QStringLiteral("Windows 中止了本次转储。") : dump.detail;
                    }
                    else inputs.dumpUnavailableReason = dumpDirectory->errorString();
                    if (inputs.memoryImage.isEmpty() && !token.isCanceled())
                        dumpNotice = request.language.sourceText(QStringLiteral("生成内存转储失败，已继续扫描无需转储的方法。%1"))
                            .arg(inputs.dumpUnavailableReason);
                }
                publish(token, 0, 0, QStringLiteral("准备检测方法"));
                int completed = 0, planned = 0;
                QString currentMethod;
                QElapsedTimer detailClock, previewClock;
                qsizetype lastEvidence = 0;
                auto scan = RunSelected(request.methods, [&token] { return token.isCanceled(); }, inputs,
                    [&](int done, int total, const QString& step) {
                        completed = done + 1;
                        planned = total + 2;
                        currentMethod = step;
                        detailClock.invalidate();
                        publish(token, completed, planned, step);
                    },
                    [&](const ScanResult& partial, quint64 done, quint64 total, const QString& unit) {
                        if (token.isCanceled()) return;
                        if (!unit.isEmpty() && (!detailClock.isValid() || detailClock.elapsed() >= 150)) {
                            publish(token, completed, planned, currentMethod, done, total, unit);
                            detailClock.start();
                        }
                        if (partial.evidence.size() != lastEvidence && (!previewClock.isValid() || previewClock.elapsed() >= 500) &&
                            !previewQueued->exchange(true)) {
                            auto sample = summarizeProcesses(SelectedPreview(partial, request.methods, inputs));
                            sample.startFileTime = initialSample.startFileTime;
                            sample.sampled = initialSample.sampled;
                            preview(token, base, std::move(sample));
                            lastEvidence = partial.evidence.size();
                            previewClock.start();
                        }
                    });
                scan.startedUtc = started;
                auto result = std::make_shared<DisplaySnapshot>(present(scan, request.language, token));
                result->quickViewComparison = request.quickViewComparison;
                if (request.quickViewComparison)
                {
                    // 与首页“隐藏进程（快速）”同一计数：逐条观测，至少一种视图看不到即计一条。
                    for (auto row = result->observations.rows.cbegin(); row != result->observations.rows.cend(); ++row)
                    {
                        if (row.value().missing)
                        {
                            ++result->missingFromViews;
                        }
                    }

                    // 与首页同一规则逐个核对视图读取状态：进程快照是比对基准，它不完整时没有比对结果；
                    // 其它视图没有完整读取时，比对只覆盖一部分进程，状态行要如实写“检查不完整”。
                    for (const MethodReport& methodReport : scan.reports)
                    {
                        if ((methodReport.method & request.methods.sources) == 0)
                        {
                            continue;
                        }
                        // viewComplete：该视图是否完整读取。
                        const bool viewComplete = methodReport.status == Status::Complete;
                        if (methodReport.method == ProcessBaseline)
                        {
                            result->quickBaselineComplete = viewComplete;
                        }
                        if (!viewComplete)
                        {
                            ++result->quickIncompleteViews;
                        }
                    }
                }
                result->complete += base->complete;
                result->usable += base->complete + base->partial;
                result->failed += base->failed;
                result->reports.insert(result->reports.begin(), base->reports.begin(), base->reports.end());
                if (dumpDirectory && dumpDirectory->isValid() && !dumpDirectory->remove())
                    dumpNotice += QLatin1Char('\n') +
                        request.language.sourceText(QStringLiteral("临时转储目录清理失败：%1")).arg(dumpDirectory->path());
                result->dumpNotice = std::move(dumpNotice);
                result->base = std::move(base);
                return result;
            },
            [this](const std::shared_ptr<DisplaySnapshot>& result, std::uint64_t generation) {
                const QPointer<ProcessDetectionPane> guard(this);
                const auto apply = [guard, result, generation] {
                    if (!guard || !guard->m_state->operation->isCurrent(generation)) return;
                    auto& state = *guard->m_state;
                    ks::ui::DetailLayoutRegistry::prepareDataRebuild(state.details);

                    state.receipts.model->setRows(std::move(result->reports));
                    if (result->usable > 0)
                    {
                        const auto evidenceCount = result->evidence.size();
                        state.findings.model->setRows(std::move(result->evidence));

                        state.evidenceCaption->setText(ks::i18n::sourceText(QStringLiteral("%1 的检测记录，共 %2 条。"))
                            .arg(result->started).arg(evidenceCount));
                    }
                    auto status = ks::i18n::sourceText(QStringLiteral("%1　完成 %2，部分完成 %3，不可用 %4，失败 %5，取消 %6"))
                        .arg(result->started).arg(result->complete).arg(result->usable - result->complete).arg(result->unavailable)
                        .arg(result->failed).arg(result->cancelled);
                    if (!result->dumpNotice.isEmpty())
                        status += QLatin1Char('\n') + ks::i18n::sourceText(result->dumpNotice);
                    if (result->quickViewComparison)
                    {
                        // 快速视图比对：结论在前，结论与数字和首页“隐藏进程（快速）”同一规则；
                        // 各方法完成 / 失败 / 取消的统计仍在下一行。
                        // headlineSeparator：结论与原因之间的分隔符，与列表摘要一致。
                        const QString headlineSeparator = QStringLiteral(" · ");
                        QString headline;
                        if (!result->observations.usable || !result->quickBaselineComplete)
                        {
                            // 没有完整的进程快照：没有比对基准，不能写“未发现视图差异”，如实写检查失败。
                            headline = ks::i18n::sourceText(QStringLiteral("检查失败")) + headlineSeparator
                                + ks::i18n::sourceText(QStringLiteral("进程快照不完整，无法比对"));
                        }
                        else
                        {
                            if (result->missingFromViews > 0)
                            {
                                headline = ks::i18n::sourceText(QStringLiteral("%1 个进程只在部分视图出现"))
                                    .arg(result->missingFromViews);
                            }
                            else if (result->quickIncompleteViews > 0)
                            {
                                // 有视图没有完整读取：不显示干净结论。
                                headline = ks::i18n::sourceText(QStringLiteral("检查不完整"));
                            }
                            else
                            {
                                headline = ks::i18n::sourceText(QStringLiteral("未发现视图差异"));
                            }
                            // 不完整的原因：几种视图没有完整读取。
                            if (result->quickIncompleteViews > 0)
                            {
                                headline += headlineSeparator
                                    + ks::i18n::sourceText(QStringLiteral("%1 种视图读取不完整"))
                                        .arg(result->quickIncompleteViews);
                            }
                        }
                        status = headline + QLatin1Char('\n') + status;
                    }
                    state.setStatus(status);
                    if (result->usable == 0) state.tabs->setCurrentWidget(state.receipts.view);
                    state.showDetail();
                    if (state.reportChanged && result->usable)
                        state.reportChanged(*result->base, result->observations);
                    state.progress->setValue(state.progress->maximum());
                };
                if (ks::ui::ResultTableHost::deferGroupIfBlocked(this, QStringLiteral("process-detection-apply"),
                    {ks::ui::ResultTableHost::ensure(m_state->processes), m_state->findings.host, m_state->receipts.host}, [guard, generation, apply] {
                        apply();
                        if (guard) guard->m_state->operation->completeDeferred(generation);
                    })) return false;
                apply();
                return true;
            },
            [this](std::exception_ptr) { m_state->setStatus(QStringLiteral("检测中断，请重试。")); });
    }

    void ProcessDetectionPane::setReportChanged(std::function<void(const ProcessEnumeration&, const ProcessObservations&)> callback)
    {
        m_state->reportChanged = std::move(callback);
    }
}
