#include "TableCompleteExport.h"
#include "TableInteractionSupport.h"
#include "CompleteExportCapture.h"
#include "TableFreezeSupport.h"
#include "TableRowFilterSupport.h"
#include "UiCommitCoordinator.h"
// TableActionProgress.h：只使用其中的视图进度属性名常量，不产生额外链接依赖。
#include "TableActionProgress.h"
#include "../Framework.h"

#include <QAbstractItemModel>
#include <QApplication>
#include <QClipboard>
#include <QDateTime>
#include <QDynamicPropertyChangeEvent>
#include <QElapsedTimer>
#include <QFileDialog>
#include <QFileInfo>
#include <QHeaderView>
#include <QHash>
#include <QItemSelectionModel>
#include <QKeyEvent>
#include <QMessageBox>
#include <QPersistentModelIndex>
#include <QPointer>
#include <QTableView>
#include <QTimer>
#include <QTreeView>
#include <QVariant>
#include <QVariantList>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <limits>
#include <utility>

namespace ks::ui
{
    namespace
    {
        QString text(const char* source) { return ks::i18n::sourceText(QString::fromUtf8(source)); }
        constexpr char kProducerName[] = "ksword_complete_export_producer";
        constexpr char kControllerName[] = "ksword_complete_export_controller";
        struct Producer final : QObject
        {
            CompleteExportTableProducer factory;
            explicit Producer(QTableView* view) : QObject(view) { setObjectName(QLatin1String(kProducerName)); }
        };
        template<class Object> Object* namedChild(QObject* owner, const char* name)
        {
            if (owner) for (auto* child : owner->children())
                if (child->objectName() == QLatin1String(name)) return static_cast<Object*>(child);
            return nullptr;
        }

        QVector<QPersistentModelIndex> selectedTreeRowsInVisualOrder(QTreeView* tree)
        {
            struct Row { QPersistentModelIndex index; QVector<int> path; };
            QVector<Row> rows;
            if (!tree || !tree->model() || !tree->selectionModel()) return {};
            const QModelIndex root = tree->rootIndex();
            QHash<QPersistentModelIndex, QVector<std::pair<int, int>>> rangesByParent;
            for (const auto& range : tree->selectionModel()->selection())
                if (range.isValid()) rangesByParent[QPersistentModelIndex(range.parent())].push_back({range.top(), range.bottom()});
            for (auto it = rangesByParent.begin(); it != rangesByParent.end(); ++it)
            {
                auto& intervals = it.value();
                std::sort(intervals.begin(), intervals.end());
                int emittedThrough = -1;
                for (const auto& interval : intervals)
                {
                    for (int row = std::max(interval.first, emittedThrough + 1); row <= interval.second; ++row)
                    {
                        const QModelIndex index = tree->model()->index(row, 0, it.key());
                        QModelIndex current = index;
                        QVector<int> path;
                        bool visible = index.isValid();
                        while (visible && current != root)
                        {
                            if (!current.isValid() || tree->isRowHidden(current.row(), current.parent())) { visible = false; break; }
                            path.push_back(current.row());
                            const auto parent = current.parent();
                            if (parent != root && (!parent.isValid() || !tree->isExpanded(parent))) { visible = false; break; }
                            current = parent;
                        }
                        if (visible && current == root)
                        {
                            std::reverse(path.begin(), path.end());
                            rows.push_back({QPersistentModelIndex(index), std::move(path)});
                        }
                    }
                    emittedThrough = std::max(emittedThrough, interval.second);
                }
            }
            std::sort(rows.begin(), rows.end(), [](const Row& a, const Row& b)
            { return std::lexicographical_compare(a.path.cbegin(), a.path.cend(), b.path.cbegin(), b.path.cend()); });
            QVector<QPersistentModelIndex> result;
            result.reserve(rows.size());
            for (auto& row : rows) result.push_back(std::move(row.index));
            return result;
        }

        // ExportRowCounter：写入阶段的“已写行数”计数器。
        // 作用：纯值序列化线程每完成一行就原子更新，UI 线程按约 100ms 轮询，不跨线程访问任何控件。
        struct ExportRowCounter
        {
            std::atomic<std::uint64_t> rows{0}; // rows：已经完整写入（或生成文本）的数据行数。
        };

        struct ExportValues
        {
            std::shared_ptr<const CompleteExportCapturedTable> scope;
            CompleteExportPublishedTable published;
            bool includeHeader = false;
            bool appendNewline = false;
            std::shared_ptr<ExportRowCounter> rowsWritten; // rowsWritten：可选的已写行数计数器，空表示不报告进度。
        };
        bool normalizedText(CompleteExportSink& sink, QStringView value)
        {
            constexpr qsizetype chunk = 32768;
            qsizetype offset = 0;
            while (offset < value.size())
            {
                auto count = std::min(chunk, value.size() - offset);
                if (offset + count < value.size() && value[offset + count - 1].isHighSurrogate()
                    && value[offset + count].isLowSurrogate()) --count;
                auto part = value.sliced(offset, count).toString();
                for (auto& character : part)
                    if (character == QLatin1Char('\t') || character == QLatin1Char('\r') || character == QLatin1Char('\n'))
                        character = QLatin1Char(' ');
                if (!sink.writeText(part)) return false;
                offset += count;
            }
            return sink.good();
        }
        bool normalizedCell(CompleteExportSink& sink, const CompleteExportCapturedCell& value)
        {
            for (const auto& fragment : value.fragments) if (!normalizedText(sink, fragment)) return false;
            return sink.good();
        }
        bool serialize(const ExportValues& value, CompleteExportSink& sink, const ks::i18n::SourceTextSnapshot&)
        {
            if (!value.scope || value.scope->sourceColumns.empty()) return false;
            const auto& scope = *value.scope;
            bool hasLine = false;
            if (value.includeHeader)
            {
                if (scope.headers.size() != scope.sourceColumns.size()) return false;
                for (std::size_t column = 0; column < scope.headers.size(); ++column)
                {
                    if (column && !sink.writeText(u"\t")) return false;
                    if (!normalizedCell(sink, scope.headers[column])) return false;
                }
                hasLine = true;
            }
            for (std::size_t row = 0; row < scope.sourceRows.size(); ++row)
            {
                if (hasLine && !sink.writeText(u"\n")) return false;
                for (std::size_t column = 0; column < scope.sourceColumns.size(); ++column)
                {
                    if (column && !sink.writeText(u"\t")) return false;
                    if (value.published.values)
                    {
                        const auto sourceRow = scope.sourceRows[row];
                        const auto sourceColumn = scope.sourceColumns[column];
                        if (!value.published.cell || sourceRow >= static_cast<std::uint64_t>(value.published.rows)
                            || sourceColumn < 0 || sourceColumn >= value.published.columns) return false;
                        const auto cell = value.published.cell(value.published.values.get(), static_cast<int>(sourceRow), sourceColumn);
                        if (!normalizedText(sink, cell)) return false;
                    }
                    else if (!normalizedCell(sink, scope.cell(row, column))) return false;
                }
                if (!sink.rowsCompleted()) return false;
                // 行写完后更新计数器：只写原子值，UI 线程自行读取，不在此处通知界面。
                if (value.rowsWritten)
                {
                    value.rowsWritten->rows.store(static_cast<std::uint64_t>(row) + 1U, std::memory_order_relaxed);
                }
                hasLine = true;
            }
            return !value.appendNewline || !hasLine || sink.writeText(u"\n");
        }

        // makeCountedTableExportInput 作用：生成完整表格导出输入，并可附带已写行数计数器。
        // 调用方式：控制器在 GUI 线程冻结完整值版本后调用；公开的 MakeCompleteTableExportInput 传空计数器。
        // 传入：scope 为已采集的范围；published 为生产者发布的完整值；includeHeader/appendNewline 同公开接口；
        //      translator 为冻结的语言快照；rowsWritten 为可选计数器（空表示不报告进度）。
        // 传出：导出输入；scope 为空或仍带 GUI 回调时返回空输入（与公开接口一致）。
        CompleteExportInput makeCountedTableExportInput(std::shared_ptr<const CompleteExportCapturedTable> scope,
            CompleteExportPublishedTable published, bool includeHeader, bool appendNewline,
            ks::i18n::SourceTextSnapshot translator, std::shared_ptr<ExportRowCounter> rowsWritten)
        {
            // 与公开接口相同的前置检查：任何 GUI 可调用对象都不能进入纯值线程。
            if (!scope || published.prepareRow)
            {
                return {};
            }

            // 身份、版本与行数沿用原规则；计数器只是值快照的一部分，不改变序列化内容。
            const auto identity = published.values ? published.sourceIdentity : scope->sourceIdentity;
            const auto version = published.values ? published.sourceVersion : scope->sourceVersion;
            const auto rows = static_cast<std::uint64_t>(scope->sourceRows.size());
            const auto values = std::make_shared<const ExportValues>(ExportValues{
                std::move(scope), std::move(published), includeHeader, appendNewline, std::move(rowsWritten) });
            return MakeCompleteExportInput(values, identity, version, rows, std::move(translator), &serialize);
        }

        class Controller final : public QObject
        {
        public:
            explicit Controller(QAbstractItemView* view)
                : QObject(view), m_view(view), m_capture(this), m_operation(this)
            {
                setObjectName(QLatin1String(kControllerName));
                view->installEventFilter(this);
                if (view->viewport()) view->viewport()->installEventFilter(this);
                m_operation.setStateChangedCallback([this]() { updateBusy(); });
                m_capture.setProgressCallback([this](const CompleteExportCaptureStatus& status)
                {
                    if (m_progress) kPro.set(m_progress, text("正在准备完整复制/导出（Esc 取消准备）").toStdString(), 0,
                        status.sourceRows > 0 ? 0.8f * static_cast<float>(status.visitedRows) / static_cast<float>(status.sourceRows) : 0.0f);
                    // 同一份采集进度发布到视图属性，操作条进度行据此显示“已读行数/总行数”；准备阶段可取消。
                    const qint64 total = std::max(0, status.sourceRows);
                    const qint64 visited = static_cast<qint64>(std::min<std::uint64_t>(status.visitedRows,
                        static_cast<std::uint64_t>(total)));
                    publishProgress(QStringLiteral("正在读取行"), visited, total, true, false);
                });

                // 写入阶段轮询计时器：只在后台写入期间运行，按固定间隔读取已写行数。
                m_writeTimer = new QTimer(this);
                m_writeTimer->setInterval(static_cast<int>(kProgressPublishIntervalMs));
                connect(m_writeTimer, &QTimer::timeout, this, [this]()
                {
                    pollWriteProgress();
                });
            }
            ~Controller() override
            {
                m_closed = true;
                m_capture.close(); m_operation.close(); releaseLease();
                // Producer roots and captured scope use worker-retired handles.
                m_published = {};
            }
            void start(CompleteTableScope scope, bool file, const QString& prefix, CompleteTableColumns columns = CompleteTableColumns::Visible)
            {
                const QPointer<Controller> alive(this);
                try { startImpl(scope, file, prefix, columns); }
                catch (...) { if (alive) failedPreparation(); }
            }
            void startImpl(CompleteTableScope scope, bool file, const QString& prefix, CompleteTableColumns columns)
            {
                const QPointer<Controller> alive(this);
                m_operation.reconcile();
                if (!alive || m_closed || !m_view || !m_view->model()) return;
                if (IsTablePresentationPreparing(qobject_cast<QTableView*>(m_view.data()))) return;
                if (busy())
                {
                    QMessageBox::information(m_view, text("导出 TSV"), text("当前复制/导出尚未完成，请稍候。"));
                    return;
                }
                QString path;
                if (file)
                {
                    m_dialog = true; updateBusy();
                    if (!alive) return;
                    path = QFileDialog::getSaveFileName(m_view, text("导出 TSV"),
                        prefix + QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd_HHmmss")) + QStringLiteral(".tsv"),
                        text("TSV 文件 (*.tsv)"));
                    if (!alive) return;
                    m_dialog = false; updateBusy();
                    if (!alive) return;
                    if (m_closed || !m_view || !m_view->model() || path.trimmed().isEmpty()) return;
                    if (QFileInfo(path).suffix().isEmpty()) path += QStringLiteral(".tsv");
                    if (busy()) return; // Native dialogs can reenter, close or admit another request.
                    if (IsTablePresentationPreparing(qobject_cast<QTableView*>(m_view.data()))) return;
                }
                m_scope = scope; m_columns = columns; m_file = file; m_path = std::move(path); m_fallback = false;
                m_translator = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
                m_current = m_view->currentIndex();
                m_coordinator = UiCommitCoordinator::forApplication();
                if (m_coordinator) { m_lease = true; m_coordinator->beginValueCapture(m_view); }
                if (!alive || !m_view) return;
                m_published = {};
                if (auto* table = qobject_cast<QTableView*>(m_view.data()))
                    if (const auto* producer = namedChild<Producer>(table, kProducerName))
                    {
                        const auto factory = producer->factory;
                        if (factory) m_published = factory();
                        if (!alive) return;
                        if (!m_view || !m_view->model() || !m_published.values || !m_published.cell
                            || m_published.rows != m_view->model()->rowCount(m_view->rootIndex())
                            || m_published.columns != m_view->model()->columnCount(m_view->rootIndex()))
                        {
                            endPreparation(kProgressState::Failure);
                            if (!alive) return;
                            QMessageBox::warning(m_view, text("导出 TSV"), text("当前表格尚无可用的完整数据版本，请刷新后重试。"));
                            return;
                        }
                    }
                m_progress = kPro.add(this, text("复制/导出完整表格").toStdString(), text("正在准备完整复制/导出（Esc 取消准备）").toStdString());
                beginCapture();
            }
        protected:
            bool eventFilter(QObject* watched, QEvent* event) override
            {
                if (m_view && (watched == m_view || watched == m_view->viewport()) && event && event->type() == QEvent::KeyPress
                    && static_cast<QKeyEvent*>(event)->key() == Qt::Key_Escape && m_capture.isBusy())
                {
                    m_capture.cancel(); return true;
                }
                // 操作条进度行的取消按钮经视图属性请求取消：与 Esc 走同一个准备取消入口，写入阶段不受影响。
                if (m_view && watched == m_view && event && event->type() == QEvent::DynamicPropertyChange
                    && static_cast<QDynamicPropertyChangeEvent*>(event)->propertyName() == CompleteExportCancelRequestProperty)
                {
                    handleCancelRequest();
                    return false;
                }
                return QObject::eventFilter(watched, event);
            }
        private:
            // kProgressPublishIntervalMs：视图进度属性与写入轮询的最小间隔（毫秒）。
            static constexpr qint64 kProgressPublishIntervalMs = 100;

            bool busy() const { return m_dialog || m_capture.isBusy() || m_operation.isBusy(); }
            void updateBusy()
            {
                if (!m_view || m_closed) return;
                // Set preparation first so the single busy notification observes
                // the correct cancel semantics when toolbar roles refresh.
                const auto view = m_view;
                const bool preparing = m_capture.isBusy(), active = busy();
                view->setProperty(CompleteExportPreparingProperty, preparing);
                if (view) view->setProperty(CompleteExportBusyProperty, active);
                // 采集与写入都已结束（包括回执丢失）时撤下进度属性，操作条进度行随之收起。
                if (view && !m_capture.isBusy() && !m_operation.isBusy()) clearProgress();
            }

            // publishProgress 作用：把当前阶段与计数写入视图动态属性，供操作条进度行显示。
            // 调用方式：采集回调与写入轮询中调用；阶段或可取消状态变化时立即写入，否则约 100ms 写一次。
            // 传入：stageSource 为阶段中文源文；done/total 为已完成与总行数；cancellable 为是否允许取消；
            //      force 为 true 时忽略节流（写入轮询本身已按间隔触发）。
            void publishProgress(const QString& stageSource, const qint64 done, const qint64 total,
                const bool cancellable, const bool force)
            {
                if (!m_view || m_closed) return;
                const bool stageChanged = stageSource != m_publishedStage || cancellable != m_publishedCancellable;
                if (!force && !stageChanged && m_publishThrottle.isValid()
                    && m_publishThrottle.elapsed() < kProgressPublishIntervalMs)
                {
                    return;
                }

                // 记录本次发布的阶段，再写入属性；属性变化会同步通知操作条。
                m_publishThrottle.start();
                m_publishedStage = stageSource;
                m_publishedCancellable = cancellable;
                m_view->setProperty(CompleteExportProgressProperty,
                    QVariantList{ stageSource, done, total, cancellable });
            }

            // clearProgress 作用：停止写入轮询、丢弃计数器并移除视图上的进度属性。
            // 调用方式：准备结束、写入完成或采集/写入都已空闲时调用；可重复调用。
            void clearProgress()
            {
                if (m_writeTimer) m_writeTimer->stop();
                m_rowsWritten.reset();
                m_writeTotal = 0;
                m_publishThrottle.invalidate();
                m_publishedStage.clear();
                m_publishedCancellable = false;
                // 只有确实发布过才写回，避免每次忙碌刷新都产生属性变化事件。
                if (m_view && !m_closed && m_view->property(CompleteExportProgressProperty).isValid())
                    m_view->setProperty(CompleteExportProgressProperty, QVariant());
            }

            // pollWriteProgress 作用：写入阶段按间隔读取已写行数，更新进度属性与任务卡片。
            // 调用方式：由 m_writeTimer 触发，只在 UI 线程运行；计数器为空或控制器关闭时停止计时器。
            void pollWriteProgress()
            {
                if (!m_rowsWritten || m_closed)
                {
                    if (m_writeTimer) m_writeTimer->stop();
                    return;
                }

                // 读取原子计数并封顶到总行数，再发布给操作条。
                const std::uint64_t written = m_rowsWritten->rows.load(std::memory_order_relaxed);
                const qint64 total = static_cast<qint64>(m_writeTotal);
                const qint64 done = static_cast<qint64>(std::min(written, m_writeTotal));
                publishProgress(m_writeStage, done, total, false, true);

                // 任务卡片：写入阶段占 0.8~1.0，完成前封顶 0.998，避免提前触发卡片的完成隐藏。
                if (m_progress && total > 0)
                {
                    const float fraction = std::min(0.99f, static_cast<float>(done) / static_cast<float>(total));
                    kPro.set(m_progress, text("正在处理，请稍候…").toStdString(), 0, 0.8f + 0.2f * fraction);
                }
            }

            // handleCancelRequest 作用：响应操作条写入的取消请求属性。
            // 调用方式：视图属性 CompleteExportCancelRequestProperty 变化时由事件过滤器调用。
            // 处理：先清除请求属性，再在准备阶段调用既有取消入口；写入阶段按原设计不可取消。
            void handleCancelRequest()
            {
                if (!m_view || m_closed || !m_view->property(CompleteExportCancelRequestProperty).toBool()) return;
                m_view->setProperty(CompleteExportCancelRequestProperty, QVariant());
                if (m_capture.isBusy()) m_capture.cancel();
            }
            void releaseLease()
            {
                if (!m_lease) return;
                m_lease = false;
                if (m_coordinator) m_coordinator->endValueCapture(m_view);
            }
            void endPreparation(kProgressState state)
            {
                const QPointer<Controller> alive(this);
                m_published = {};
                if (m_progress) kPro.finish(std::exchange(m_progress, 0), state, text("复制/导出准备结束").toStdString());
                releaseLease();
                // 准备结束（成功、失败或取消）时收起操作条进度行。
                if (alive) clearProgress();
                if (alive) updateBusy();
            }
            void beginCapture()
            {
                if (!m_view || !m_view->model()) { endPreparation(kProgressState::Failure); return; }
                const QPointer<Controller> alive(this);
                auto* table = qobject_cast<QTableView*>(m_view.data());
                auto* tree = qobject_cast<QTreeView*>(m_view.data());
                const auto selected = m_scope == CompleteTableScope::Selected;
                const auto fallback = m_fallback;
                const auto current = m_current;
                auto port = MakeCompleteExportItemViewCapturePort(m_view,
                    m_published.values ? m_published.sourceIdentity : QStringLiteral("view/%1").arg(reinterpret_cast<quintptr>(m_view.data()), 0, 16),
                    m_published.sourceVersion,
                    [alive, table, selected, fallback, current](int row)
                    {
                        if (!alive || !table || !table->selectionModel() || IsTableRowExcludedByFilter(table, row)) return false;
                        if (fallback) return current.isValid() && row == current.row();
                        return !selected || table->selectionModel()->rowIntersectsSelection(row, table->rootIndex());
                    },
                    [table, columns = m_columns](int column) { return table && (columns == CompleteTableColumns::All
                        || !table->isColumnHidden(column) || isColumnHiddenByFreeze(table, column)); },
                    [table]() { return table ? TableRowFilterIdentityRevision(table) : 0; },
                    []() { return ks::i18n::LanguageManager::instance().currentLanguageId(); }, {true, selected});
                port.scopeOnly = static_cast<bool>(m_published.values);
                port.rowCaptured = m_published.prepareRow;
                if (tree)
                {
                    struct Cursor { QPersistentModelIndex index; };
                    const auto cursor = std::make_shared<Cursor>();
                    const auto selectedRows = std::make_shared<const QVector<QPersistentModelIndex>>(
                        selectedTreeRowsInVisualOrder(tree));
                    port.rowAvailable = [cursor, selectedRows, fallback, current](std::uint64_t ordinal)
                    {
                        if (fallback) { cursor->index = current; return ordinal == 0 && current.isValid(); }
                        if (ordinal >= static_cast<std::uint64_t>(selectedRows->size())) return false;
                        cursor->index = selectedRows->at(static_cast<qsizetype>(ordinal));
                        return cursor->index.isValid();
                    };
                    port.rowIncluded = [](int) { return true; };
                    port.columnIncluded = [tree](int position)
                    { const int column = tree->header() ? tree->header()->logicalIndex(position) : position;
                      return column >= 0 && !tree->isColumnHidden(column); };
                    port.header = [tree](int position)
                    { const int column = tree->header() ? tree->header()->logicalIndex(position) : position;
                      return tree->model()->headerData(column, Qt::Horizontal, Qt::DisplayRole).toString(); };
                    port.cell = [tree, cursor](int, int position)
                    { const int column = tree->header() ? tree->header()->logicalIndex(position) : position;
                      return tree->model()->data(cursor->index.sibling(cursor->index.row(), column), Qt::DisplayRole).toString(); };
                }
                const auto started = m_capture.start(std::move(port), [alive](const CompleteExportCaptureStatus& status,
                    std::shared_ptr<const CompleteExportCapturedTable> captured)
                { if (alive) alive->captured(status, std::move(captured)); });
                if (!alive) return;
                if (!started) { endPreparation(kProgressState::Failure); return; }
                updateBusy();
            }
            void failedPreparation()
            {
                const QPointer<Controller> alive(this);
                endPreparation(kProgressState::Failure);
                if (alive && m_view) QMessageBox::warning(m_view, text("导出 TSV"), text("复制/导出准备失败，请重试。"));
            }
            void captured(const CompleteExportCaptureStatus& status, std::shared_ptr<const CompleteExportCapturedTable> captured)
            {
                const QPointer<Controller> alive(this);
                try { capturedImpl(status, std::move(captured)); }
                catch (...) { if (alive) failedPreparation(); }
            }
            void capturedImpl(const CompleteExportCaptureStatus& status, std::shared_ptr<const CompleteExportCapturedTable> captured)
            {
                const QPointer<Controller> alive(this);
                if (status.phase != CompleteExportCapturePhase::Completed || !captured)
                {
                    const bool canceled = status.phase == CompleteExportCapturePhase::Canceled || status.phase == CompleteExportCapturePhase::Closed;
                    endPreparation(canceled ? kProgressState::Canceled : kProgressState::Failure);
                    if (alive && !canceled && m_view)
                        QMessageBox::warning(m_view, text("导出 TSV"), status.phase == CompleteExportCapturePhase::Invalidated
                            ? text("复制/导出准备期间数据或范围已变化，请重试。") : text("复制/导出准备失败，请重试。"));
                    return;
                }
                if (captured->sourceRows.empty() && m_scope == CompleteTableScope::Selected && !m_fallback && m_current.isValid())
                { m_fallback = true; beginCapture(); return; }
                if (captured->sourceRows.empty() || captured->sourceColumns.empty())
                {
                    const bool file = m_file;
                    endPreparation(kProgressState::Success);
                    if (alive && file && m_view) QMessageBox::information(m_view, text("导出 TSV"), text("没有可导出的行。"));
                    return;
                }
                m_published.prepareRow = {}; // Every GUI callable is destroyed before the pure value worker.
                // 写入阶段进度：计数器随值快照进入纯值线程，UI 侧只轮询它；总行数来自已冻结的范围。
                m_rowsWritten = std::make_shared<ExportRowCounter>();
                m_writeTotal = static_cast<std::uint64_t>(captured->sourceRows.size());
                m_writeStage = m_file ? QStringLiteral("正在写入文件") : QStringLiteral("正在生成文本");
                auto input = makeCountedTableExportInput(captured, std::move(m_published), m_file, m_file, m_translator, m_rowsWritten);
                releaseLease(); // Complete pure values now survive every subsequent live update.
                if (!alive) return;
                // 任务卡片从 0.8 开始，随已写行数推进到接近 1.0（原先固定停在 0.9）。
                if (m_progress) kPro.set(m_progress, text("正在处理，请稍候…").toStdString(), 0, 0.8f);
                publishProgress(m_writeStage, 0, static_cast<qint64>(m_writeTotal), false, true);
                if (m_writeTimer) m_writeTimer->start();
                const auto completed = [alive](const CompleteExportReceipt& receipt)
                {
                    if (!alive) return;
                    if (alive->m_progress) kPro.finish(std::exchange(alive->m_progress, 0),
                        receipt.succeeded() ? kProgressState::Success : kProgressState::Failure,
                        text("复制/导出准备结束").toStdString());
                    // 写入结束（成功或失败）：停止轮询并收起进度行，再刷新忙碌状态。
                    alive->clearProgress();
                    alive->updateBusy();
                    if (!receipt.succeeded() && alive->m_view)
                        QMessageBox::warning(alive->m_view, text("导出 TSV"), text("导出失败：%1").arg(receipt.nativeError));
                };
                std::uint64_t id;
                if (m_file) id = m_operation.startFile(m_path, std::move(input), completed);
                else
                {
                    const bool suppressEmpty = qobject_cast<QTableView*>(m_view.data()) != nullptr;
                    id = m_operation.startCopy(std::move(input), [suppressEmpty](const QString& copied)
                    {
                        if (suppressEmpty && copied.isEmpty()) return true; // Preserve the table's legacy empty-text no-op.
                        auto* clipboard = QApplication::clipboard();
                        if (!clipboard) return false;
                        clipboard->setText(copied); return true;
                    }, completed);
                }
                if (!alive) return;
                if (!id) endPreparation(kProgressState::Failure);
                else updateBusy();
            }
            QPointer<QAbstractItemView> m_view;
            QPointer<UiCommitCoordinator> m_coordinator;
            CompleteExportCapture m_capture;
            CompleteExportOperation m_operation;
            CompleteExportPublishedTable m_published;
            ks::i18n::SourceTextSnapshot m_translator;
            QPersistentModelIndex m_current;
            QString m_path;
            CompleteTableScope m_scope = CompleteTableScope::All;
            CompleteTableColumns m_columns = CompleteTableColumns::Visible;
            int m_progress = 0;
            bool m_file = false, m_fallback = false, m_dialog = false, m_lease = false, m_closed = false;
            QTimer* m_writeTimer = nullptr;                   // m_writeTimer：写入阶段的进度轮询计时器（子对象）。
            std::shared_ptr<ExportRowCounter> m_rowsWritten;  // m_rowsWritten：本次写入的已写行数计数器，空表示不在写入阶段。
            std::uint64_t m_writeTotal = 0;                   // m_writeTotal：本次写入的总行数。
            QString m_writeStage;                             // m_writeStage：写入阶段的中文源文（写文件或生成文本）。
            QElapsedTimer m_publishThrottle;                  // m_publishThrottle：视图进度属性的发布节流计时。
            QString m_publishedStage;                         // m_publishedStage：最近一次发布的阶段源文。
            bool m_publishedCancellable = false;              // m_publishedCancellable：最近一次发布的可取消状态。
        };
        Controller* controller(QAbstractItemView* view)
        {
            if (!view) return nullptr;
            auto* existing = namedChild<Controller>(view, kControllerName);
            return existing ? existing : new Controller(view);
        }
    }

    CompleteExportInput MakeCompleteTableExportInput(std::shared_ptr<const CompleteExportCapturedTable> scope,
        CompleteExportPublishedTable published, bool includeHeader, bool appendNewline,
        ks::i18n::SourceTextSnapshot translator)
    {
        // 公开接口不附带进度计数器，生成的输入与原实现逐项相同。
        return makeCountedTableExportInput(std::move(scope), std::move(published), includeHeader,
            appendNewline, std::move(translator), {});
    }
    void RegisterCompleteExportTableProducer(QTableView* view, CompleteExportTableProducer factory)
    {
        if (!view) return;
        auto* producer = namedChild<Producer>(view, kProducerName);
        if (!producer) producer = new Producer(view);
        producer->factory = std::move(factory);
    }
    void CopyCompleteTableRows(QTableView* view, CompleteTableScope scope, CompleteTableColumns columns)
    { if (auto* value = controller(view)) value->start(scope, false, {}, columns); }
    void ExportCompleteTableRows(QTableView* view, CompleteTableScope scope, const QString& prefix, CompleteTableColumns columns)
    { if (auto* value = controller(view)) value->start(scope, true, prefix, columns); }
    void CopyCompleteTreeRows(QTreeView* view)
    { if (auto* value = controller(view)) value->start(CompleteTableScope::Selected, false, {}); }
}
