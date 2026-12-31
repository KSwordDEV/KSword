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
#include "../UI/InlineProgressStrip.h" // 共享页内进度行：替代原页内 QProgressBar、计数标签与取消按钮。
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
            bool quickBaselineComplete = false; // quickBaselineComplete：快速比对的基准（进程快照）是否完整读取。
            int quickIncompleteViews = 0;       // quickIncompleteViews：快速比对中没有完整读取的视图数（读取失败、不可用或只读到一部分）。
            QDateTime startedUtc;               // startedUtc：本次检测开始时间（UTC），写进页底摘要的采集时间。
            qint64 elapsedMs = -1;              // elapsedMs：本次检测从枚举到整理结果的耗时毫秒。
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
        QLabel* status = nullptr;
        ks::ui::InlineProgressStrip* strip = nullptr; // strip：共享页内进度行（阶段文字、n/N、用时与取消图标）。
        quint64 previewGeneration = 0;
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
        // runStateChanged：运行阶段回调（页底摘要行）；lastRunState：最近一次通知的阶段，避免取消状态重复通知。
        std::function<void(const DetectionRunSummary&)> runStateChanged;
        DetectionRunState lastRunState = DetectionRunState::Finished;

        // notifyRunState 作用：记录并通知一次运行阶段变化。
        // 调用方式：startRun（开始）、结果写入末尾（完成）、取消与出错处理各调用一次；
        // 入参 summary：本次运行概况；没有登记回调时只记录阶段。
        void notifyRunState(const DetectionRunSummary& summary)
        {
            lastRunState = summary.state;
            if (runStateChanged)
            {
                // callback：复制一份再调用，回调里重新登记也不会影响本次调用。
                const auto callback = runStateChanged;
                callback(summary);
            }
        }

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

    ProcessDetectionPane::ProcessDetectionPane(QTableView* processes, QCheckBox* tree, QWidget* processListFilter, QWidget* processListFooter, std::function<void()> refreshTree, const QList<int>& snapshotColumns, EnumerateProcesses enumerate, QWidget* parent) : QWidget(parent), m_state(std::make_unique<State>())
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
        toolbar->addWidget(s.run);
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
        // 判定筛选标签紧跟树形视图（占用原“只看视图差异”的位置），同属进程列表的显示方式。
        if (processListFilter != nullptr)
        {
            toolbar->addWidget(processListFilter);
        }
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
        // 共享进度行：放在工具区内部（工具区与结果页签连成一组，不在两者之间插入控件）；
        // 扫描期间显示阶段、已完成方法数 n/N、用时与取消图标，约 400ms 后才出现，空闲时隐藏不占位。
        s.strip = new ks::ui::InlineProgressStrip(toolbarWidget);
        s.strip->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止扫描，已显示的部分结果保留")));
        headerLayout->addWidget(s.strip);
        headerLayout->addWidget(s.status);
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
        // 本页不接入自适应右侧面板：详情只在“各方法运行情况 / 原始记录”结果页显示，“进程列表”结果页用
        // setVisible(false) 隐藏详情槽；右侧面板只镜像字段视图、不看页面是否隐藏了它，接入后会在进程列表页
        // 显示空白或上一条记录。详情保持下方折叠。
        root->addWidget(splitter, 1);
        // 进程列表页底区（说明条；摘要行浮在进程列表底部，不在这里）紧接结果区，只在“进程列表”结果页显示。
        if (processListFooter != nullptr)
        {
            root->addWidget(processListFooter);
        }
        s.evidenceCaption = new QLabel(this);
        s.evidenceCaption->hide();
        s.evidenceCaption->setWordWrap(true);
        s.evidenceCaption->setTextFormat(Qt::PlainText);
        s.evidenceCaption->setTextInteractionFlags(Qt::TextSelectableByMouse);
        root->addWidget(s.evidenceCaption);
        s.details->hide();
        connect(s.tabs, &QTabWidget::currentChanged, this, [this, search, settings, tree,
            filterGuard = QPointer<QWidget>(processListFilter), footerGuard = QPointer<QWidget>(processListFooter),
            host = QPointer<ks::ui::DetailLayoutHost>(host)] {
            auto& state = *m_state;
            const bool evidence = state.tabs->currentWidget() == state.findings.view;
            const bool showDetail = state.tabs->currentWidget() != state.processes;
            if (host && showDetail) host->setTableView(evidence ? state.findings.view : state.receipts.view);
            state.details->setVisible(showDetail);
            tree->setVisible(!showDetail);
            // 判定筛选标签与页底区只作用于进程列表结果页，其它结果页隐藏。
            if (filterGuard != nullptr)
            {
                filterGuard->setVisible(!showDetail);
            }
            if (footerGuard != nullptr)
            {
                footerGuard->setVisible(!showDetail);
            }
            search->setVisible(!showDetail);
            settings->setVisible(!showDetail);
            state.evidenceCaption->setVisible(evidence);
            state.showDetail();
        });
        for (const auto& table : {s.findings, s.receipts})
            connect(table.view->selectionModel(), &QItemSelectionModel::currentChanged, this,
                [this] { m_state->showDetail(); });
        connect(s.run, &QPushButton::clicked, this, [this] { runSelected(); });
        // 进度行取消图标：与原“取消”按钮同一语义——标记取消并取消当前请求，已运行的方法返回后结束。
        s.strip->setCancelHandler([this] {
            m_state->cancelRequested = true;
            m_state->strip->setStage(QStringLiteral("正在取消检测…"));
            m_state->operation->cancel();
        });
        s.operation->setStateChangedCallback([this] {
            auto& state = *m_state;
            const bool running = state.operation->isInFlight();
            state.run->setEnabled(!running);
            // 运行中阶段与计数由进度行显示，状态行只在结束后给出结果，避免两行重复同一句话。
            state.status->setVisible(!running);
            if (!running)
            {
                // 任意结束方式（完成、失败、取消、被替代）都收起进度行。
                state.strip->finish();
            }
            if (state.cancelRequested && !running)
                state.setStatus(state.previewGeneration != 0 ? QStringLiteral("扫描被取消，结果不完整。") : QStringLiteral("检测已取消"));
            // 取消已经生效：通知页底摘要行一次（只从“运行中”转入，重复的状态回调不再通知）。
            if (!running && state.cancelRequested && state.lastRunState == DetectionRunState::Running)
            {
                // cancelledSummary：取消时的运行概况；previewShown 区分“已有部分结果”与“什么都没显示”。
                DetectionRunSummary cancelledSummary;
                cancelledSummary.state = DetectionRunState::Cancelled;
                cancelledSummary.previewShown = state.previewGeneration != 0;
                state.notifyRunState(cancelledSummary);
            }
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
        // 结果页切换会同步工具行显隐（树形视图、判定筛选标签、搜索框与页底区只在进程列表页显示）。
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
            bool quickViewComparison; // quickViewComparison：是否为快速视图比对，完成后页底摘要行按快速比对的规则写结论。
        };
        s.cancelRequested = false;
        s.previewGeneration = 0;
        s.setStatus(ks::i18n::sourceText(QStringLiteral("正在枚举进程")));
        // 共享进度行开始新一轮：总量未知时显示忙碌滑块，方法开始运行后改为“已完成方法数/方法总数”。
        s.strip->start(QStringLiteral("正在枚举进程"), 0);
        // 页底摘要行进入“正在采集”；运行中的预览结果只更新筛选计数。
        DetectionRunSummary runningSummary;
        runningSummary.state = DetectionRunState::Running;
        runningSummary.quick = quickViewComparison;
        s.notifyRunState(runningSummary);
        const auto publish = [this, dispatcher = s.progressDispatcher](const ks::ui::AsyncOperationToken& token,
                int done, int total, QString step, quint64 part = 0, quint64 parts = 0, QString unit = {}) {
            if (token.isCanceled()) return;
            dispatcher->post([this, token, done, total, step = std::move(step), part, parts, unit = std::move(unit)] {
                auto& state = *m_state;
                if (token.isCanceled() || !state.operation->isCurrent(token.generation()) || state.cancelRequested) return;
                // 阶段文字：方法名；方法内部有细分计数时追加“已完成/总量 单位”。
                auto label = ks::i18n::sourceText(step);
                if (!unit.isEmpty()) {
                    const QString count = parts ? QStringLiteral("%1/%2").arg(part).arg(parts) : QString::number(part);
                    label += QStringLiteral("   %1 %2").arg(count, ks::i18n::sourceText(unit));
                }
                state.strip->setStage(label);
                // 计数：已完成方法数 / 方法总数；总量为 0 时显示忙碌滑块。
                state.strip->setProgress(done, total);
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
                // runClock：本次检测从枚举到整理结果的耗时，写进页底摘要。
                QElapsedTimer runClock;
                runClock.start();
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
                    // 与首页同一规则逐个核对视图读取状态：进程快照是比对基准，它不完整时没有比对结果；
                    // 其它视图没有完整读取时，比对只覆盖一部分进程，页底摘要行要如实写“采集不完整”。
                    // 差异数量由进程列表按行判定计数（隐藏的进程即至少一种视图看不到的进程）。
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
                // 采集时间与耗时：页底摘要行据此写“什么时候采集、用了多久”。
                result->startedUtc = started;
                result->elapsedMs = runClock.elapsed();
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
                    // 状态行只保留各方法完成 / 失败 / 取消统计与转储说明；
                    // 快速视图比对的结论（差异数量、检查是否完整）改由进程列表的页底摘要行显示。
                    state.setStatus(status);
                    if (result->usable == 0) state.tabs->setCurrentWidget(state.receipts.view);
                    state.showDetail();
                    if (state.reportChanged && result->usable)
                        state.reportChanged(*result->base, result->observations);
                    // 结果已应用：收起进度行（控制器状态回调随后也会收起，重复调用无副作用）。
                    state.strip->finish();

                    // finishedSummary：本次运行概况，交给页底摘要行（结果行已经写入，计数与显示行数可以读取）。
                    DetectionRunSummary finishedSummary;
                    finishedSummary.state = DetectionRunState::Finished;
                    finishedSummary.startedUtc = result->startedUtc;
                    finishedSummary.elapsedMs = result->elapsedMs;
                    finishedSummary.complete = result->complete;
                    finishedSummary.partial = result->usable - result->complete;
                    finishedSummary.unavailable = result->unavailable;
                    finishedSummary.failed = result->failed;
                    finishedSummary.cancelled = result->cancelled;
                    finishedSummary.usable = result->usable > 0;
                    finishedSummary.quick = result->quickViewComparison;
                    // 快速比对以进程快照为基准：基准不完整或没有可用观测时没有比对结果。
                    finishedSummary.quickComparable = result->observations.usable && result->quickBaselineComplete;
                    finishedSummary.quickIncompleteViews = result->quickIncompleteViews;
                    state.notifyRunState(finishedSummary);
                };
                if (ks::ui::ResultTableHost::deferGroupIfBlocked(this, QStringLiteral("process-detection-apply"),
                    {ks::ui::ResultTableHost::ensure(m_state->processes), m_state->findings.host, m_state->receipts.host}, [guard, generation, apply] {
                        apply();
                        if (guard) guard->m_state->operation->completeDeferred(generation);
                    })) return false;
                apply();
                return true;
            },
            [this](std::exception_ptr) {
                m_state->setStatus(QStringLiteral("检测中断，请重试。"));
                // failedSummary：检测中途出错，页底摘要行写“采集失败”。
                DetectionRunSummary failedSummary;
                failedSummary.state = DetectionRunState::Failed;
                m_state->notifyRunState(failedSummary);
            });
    }

    void ProcessDetectionPane::setReportChanged(std::function<void(const ProcessEnumeration&, const ProcessObservations&)> callback)
    {
        m_state->reportChanged = std::move(callback);
    }

    void ProcessDetectionPane::setRunStateChanged(std::function<void(const DetectionRunSummary&)> callback)
    {
        // 输入：运行阶段回调；处理：替换已登记的回调（之后的阶段变化才通知）；返回：无。
        m_state->runStateChanged = std::move(callback);
    }
}
