#include "ProcessDetectionPane.h"
#include "ProcessDetectionMethods.h"
#include "ProcessResearchCatalog.h"
#include "ProcessDetectionSelector.h"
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
            std::vector<QStringList> reports;
            std::vector<QStringList> evidence;
            ProcessEnumeration base;
            ProcessObservations observations;
            int usable = 0;
            int complete = 0;
            int unavailable = 0;
            int failed = 0;
            int cancelled = 0;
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
        QLabel* evidenceCaption = nullptr;
        QTabWidget* tabs = nullptr;
        ResultTable findings{};
        ResultTable receipts{};
        ks::ui::StructuredFieldView* details = nullptr;
        QTableView* processes = nullptr;
        EnumerateProcesses enumerate;
        std::function<void(ProcessEnumeration, ProcessObservations)> reportChanged;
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

    ProcessDetectionPane::ProcessDetectionPane(QTableView* processes, const QList<int>& snapshotColumns, EnumerateProcesses enumerate, QWidget* parent) : QWidget(parent), m_state(std::make_unique<State>())
    {
        auto& s = *m_state;
        auto* root = new QVBoxLayout(this);
        root->setContentsMargins(0, 0, 0, 0);
        s.processes = processes;
        s.enumerate = std::move(enumerate);
        auto* toolbarWidget = new QWidget(this);
        ks::ui::StylePrimaryToolbar(toolbarWidget);
        auto* toolbar = new ks::ui::FlowLayout(toolbarWidget, 4, 8, 4);
        root->addWidget(toolbarWidget);
        s.operation = new ks::ui::AsyncOperation(this);
        s.selector = new ProcessDetectionSelector(true, this);
        s.run = new QPushButton(QStringLiteral("开始扫描"), this);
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
        auto* search = new QLineEdit(this);
        search->setClearButtonEnabled(true);
        search->setPlaceholderText(QStringLiteral("搜索进程"));
        toolbar->addExpandingWidget(search, 140);
        auto* proxy = qobject_cast<QSortFilterProxyModel*>(processes->model());
        proxy->setFilterCaseSensitivity(Qt::CaseInsensitive);
        proxy->setDynamicSortFilter(true);
        connect(search, &QLineEdit::textChanged, proxy, &QSortFilterProxyModel::setFilterFixedString);
        ks::ui::NormalizeToolbarLayout(toolbar);
        s.status = new QLabel(QStringLiteral("等待检测"), this);
        s.status->setWordWrap(true);
        s.status->setTextFormat(Qt::PlainText);
        s.status->setTextInteractionFlags(Qt::TextSelectableByMouse);
        root->addWidget(s.status);
        auto* splitter = new QSplitter(Qt::Vertical, this);
        s.tabs = new QTabWidget(splitter);
        ks::ui::StylePageTabs(s.tabs);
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
        connect(s.tabs, &QTabWidget::currentChanged, this, [this, search, settings, host = QPointer<ks::ui::DetailLayoutHost>(host)] {
            auto& state = *m_state;
            const bool evidence = state.tabs->currentWidget() == state.findings.view;
            const bool showDetail = state.tabs->currentWidget() != state.processes;
            if (host && showDetail) host->setTableView(evidence ? state.findings.view : state.receipts.view);
            state.details->setVisible(showDetail);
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
            state.run->setEnabled(!running);
            state.cancel->setEnabled(running && !state.cancelRequested);
            if (state.cancelRequested)
                state.setStatus(running ? QStringLiteral("正在取消检测…") : QStringLiteral("检测已取消"));
        });
    }

    ProcessDetectionPane::~ProcessDetectionPane()
    {
        m_state->operation->close();
    }

    void ProcessDetectionPane::runSelected()
    {
        auto& s = *m_state;
        if (s.operation->isInFlight()) return;
        struct Request {
            DetectionSelection methods;
            ScanInputs inputs;
            ks::i18n::SourceTextSnapshot language;
            EnumerateProcesses enumerate;
            int strategy;
            bool kernel;
        };
        s.cancelRequested = false;
        s.setStatus(QStringLiteral("正在扫描进程…"));
        s.operation->submit<Request, std::shared_ptr<DisplaySnapshot>>(
            {s.selector->selectedMethods(), s.selector->scanInputs(), ks::i18n::LanguageManager::instance().sourceTextSnapshot(),
                s.enumerate, s.selector->strategyIndex(), s.selector->compareKernel()},
            [](const Request& request, const ks::ui::AsyncOperationToken& token) {
                const auto started = QDateTime::currentDateTimeUtc();
                auto base = request.enumerate(request.strategy, request.kernel);
                auto scan = RunSelected(request.methods, [&token] { return token.isCanceled(); }, request.inputs);
                scan.startedUtc = started;
                auto result = std::make_shared<DisplaySnapshot>(present(scan, request.language, token));
                result->complete += base.complete;
                result->usable += base.complete + base.partial;
                result->failed += base.failed;
                result->reports.insert(result->reports.begin(), base.reports.begin(), base.reports.end());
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
                    state.setStatus(ks::i18n::sourceText(QStringLiteral("%1　完成 %2，部分完成 %3，不可用 %4，失败 %5，取消 %6"))
                        .arg(result->started).arg(result->complete).arg(result->usable - result->complete).arg(result->unavailable).arg(result->failed).arg(result->cancelled));
                    if (result->usable == 0) state.tabs->setCurrentWidget(state.receipts.view);
                    state.showDetail();
                    if (state.reportChanged && result->usable)
                        state.reportChanged(std::move(result->base), std::move(result->observations));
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

    void ProcessDetectionPane::setReportChanged(std::function<void(ProcessEnumeration, ProcessObservations)> callback)
    {
        m_state->reportChanged = std::move(callback);
    }
}
