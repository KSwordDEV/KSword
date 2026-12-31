#pragma once

#include "../UI/AsyncOperation.h"
#include "../UI/InlineProgressStrip.h" // 用户改筛选条件后整表重算时的页内进度行。
#include "../UI/TableInteractionSupport.h"
#include "../UI/TableRowFilterSupport.h"

#include <QDynamicPropertyChangeEvent>
#include <QPersistentModelIndex>
#include <QPointer>
#include <QRegularExpression>
#include <QSet>
#include <QTableWidget>
#include <QTimer>

#include <algorithm>
#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <vector>
#include <tuple>
#include <limits>

namespace ks::monitor
{
    struct EventFilterRow
    {
        QStringList fields;
        QString type;
        quint64 time100ns = 0;
        QStringList exportCells; // Complete logical-column values, cached with this same immutable row.
    };

    struct EventFilterSpec
    {
        QStringList patterns;
        std::vector<int> fieldIndexes; // -1 means the full fields joined by one space (WMI).
        QString type;
        bool regex = false, invert = false, timeline = false;
        Qt::CaseSensitivity sensitivity = Qt::CaseInsensitive;
        quint64 start100ns = 0, end100ns = 0;
        bool operator==(const EventFilterSpec& other) const
        {
            return patterns == other.patterns && fieldIndexes == other.fieldIndexes && type == other.type
                && regex == other.regex && invert == other.invert && timeline == other.timeline
                && sensitivity == other.sensitivity && start100ns == other.start100ns && end100ns == other.end100ns;
        }
        bool matchesAll() const
        {
            if (invert || timeline || !type.isEmpty()) return false;
            for (const auto& pattern : patterns) if (!pattern.trimmed().isEmpty()) return false;
            return true;
        }
    };

    // One immutable condition revision. The first value worker compiles each nonempty regex
    // once, and all later append batches share it. No regex compilation occurs on the GUI.
    class CompiledEventFilter final
    {
    public:
        explicit CompiledEventFilter(EventFilterSpec spec) : spec(std::move(spec)) {}
        const EventFilterSpec spec;
        mutable std::atomic<unsigned> compilationCount{0};

        bool matches(const EventFilterRow& row) const
        {
            std::call_once(m_once, [this]() {
                m_regexes.resize(static_cast<std::size_t>(spec.patterns.size()));
                if (!spec.regex) return;
                const auto options = spec.sensitivity == Qt::CaseInsensitive
                    ? QRegularExpression::CaseInsensitiveOption : QRegularExpression::NoPatternOption;
                for (qsizetype i = 0; i < spec.patterns.size(); ++i)
                {
                    if (spec.patterns[i].trimmed().isEmpty()) continue;
                    auto& expression = m_regexes[static_cast<std::size_t>(i)];
                    expression = QRegularExpression(spec.patterns[i], options);
                    expression.optimize();
                    compilationCount.fetch_add(1);
                }
            });
            bool matched = spec.type.isEmpty() || row.type.compare(spec.type, Qt::CaseInsensitive) == 0;
            for (qsizetype i = 0; matched && i < spec.patterns.size(); ++i)
            {
                const auto& pattern = spec.patterns[i];
                if (pattern.trimmed().isEmpty()) continue;
                const int field = static_cast<std::size_t>(i) < spec.fieldIndexes.size() ? spec.fieldIndexes[static_cast<std::size_t>(i)] : (std::numeric_limits<int>::max)();
                const QString text = field < 0 ? row.fields.join(QChar(' ')) : row.fields.value(field);
                if (spec.regex)
                {
                    const auto& expression = m_regexes[static_cast<std::size_t>(i)];
                    matched = expression.isValid() && expression.match(text).hasMatch();
                }
                else matched = text.contains(pattern, spec.sensitivity);
            }
            if (spec.invert) matched = !matched;
            // Time selection remains outside inversion, including unknown/zero timestamps.
            return matched && (!spec.timeline || (row.time100ns >= spec.start100ns && row.time100ns <= spec.end100ns));
        }

    private:
        mutable std::once_flag m_once;
        mutable std::vector<QRegularExpression> m_regexes;
    };

    // A display projection only: accepted monitor/archive events retain their original owner.
    // GUI caches immutable field values once per row; workers never receive QModelIndex/QObject.
    class EventFilterProjection final : public QObject
    {
    public:
        using Resolver = std::function<EventFilterRow(int)>;
        using Status = std::function<void(int, int, bool)>;

        EventFilterProjection(QTableWidget* table, Resolver resolver, Status status)
            : QObject(table), m_table(table), m_resolver(std::move(resolver)), m_status(std::move(status))
            , m_operation(new ks::ui::AsyncOperation(this))
        {
            // This local controller is installed only on the three event tables
            // whose complete business hide/reset/clear paths use canonical identities.
            ks::ui::SetTableRowFilterBusinessOwnership(table,
                ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
            m_suspended = !table->isVisible();
            m_timer.setSingleShot(true); m_timer.setInterval(16);
            connect(&m_timer, &QTimer::timeout, this, [this]() { launch(); });
            m_operation->setStateChangedCallback([this]() {
                // 筛选任务结束（完成、被取消或被新条件替代）后进度行收起；追加行的增量筛选不再显示。
                if (!m_operation->isBusy()) finishProgress();
                if (!m_closed && !m_suspended && !m_operation->isBusy() && !m_operation->isInFlight()
                    && m_filter && !m_filter->spec.matchesAll() && (m_allDirty || !m_pending.isEmpty())) schedule();
                notify();
            });
            table->installEventFilter(this);
            connect(table->model(), &QAbstractItemModel::rowsAboutToBeRemoved, this,
                [this](const QModelIndex& parent, int first, int last) {
                    if (parent != m_table->rootIndex()) return;
                    for (int row = first; row <= last; ++row)
                    {
                        const QPersistentModelIndex index(m_table->model()->index(row, 0, parent));
                        const auto found = m_ids.find(index);
                        if (found == m_ids.end()) continue;
                        m_records.erase(found.value()); m_versions.erase(found.value()); m_pending.remove(found.value());
                        m_indexes.erase(found.value()); m_excluded.remove(index); m_ids.erase(found); ++m_retainedRowsRevision;
                    }
                });
            connect(table->model(), &QAbstractItemModel::rowsRemoved, this, [this]() { notify(); });
            connect(table->model(), &QAbstractItemModel::modelReset, this, [this]() {
                ++m_revision; ++m_retainedRowsRevision; m_timer.stop(); m_ids.clear(); m_indexes.clear(); m_records.clear(); m_versions.clear();
                m_pending.clear(); m_excluded.clear(); m_allDirty = false; m_operation->cancel(); notify();
            });
            connect(table->model(), &QAbstractItemModel::dataChanged, this,
                [this](const QModelIndex& first, const QModelIndex& last, const QList<int>& roles) {
                    if (!roles.isEmpty() && !roles.contains(Qt::DisplayRole) && !roles.contains(Qt::EditRole)) return;
                    for (int row = first.row(); row <= last.row(); ++row)
                    {
                        const QPersistentModelIndex index(m_table->model()->index(row, 0, m_table->rootIndex()));
                        if (m_ids.contains(index)) trackRow(row);
                    }
                });
            for (int row = 0; row < table->rowCount(); ++row) trackRow(row);
        }

        ~EventFilterProjection() override { close(); }
        void close()
        {
            if (m_closed) return;
            m_closed = true; ++m_revision; m_timer.stop(); m_operation->close();
            // 页面关闭：进度行立即收起。
            finishProgress();
        }

        // setProgressStrip 作用：登记页内进度行；用户修改关键词、类型、正则等条件后的整表重算显示进度。
        // 调用方式：页面创建筛选对象后调用一次，例如
        //   projection->setProgressStrip(ks::ui::InsertInlineProgressStripAfter(page, key, anchor));
        // 传入：strip 为页面布局里的进度行；nullptr 表示不显示。
        // 传出：无。采集期间新行的增量筛选和时间窗自动跟随不会打开进度行；重算不提供取消，
        //       因为取消后未完成的行仍会被重新排队。
        void setProgressStrip(ks::ui::InlineProgressStrip* strip)
        {
            m_progressStrip = strip;
            // guard：投递回调执行时确认筛选对象仍存活。
            const QPointer<EventFilterProjection> guard(this);
            m_operation->setProgressCallback([guard](const ks::ui::AsyncProgress& progress)
            {
                // 只接收当前显示进度的那一次重算，增量筛选或旧请求的进度直接丢弃。
                if (guard && guard->m_progressStrip && progress.generation == guard->m_progressTicket)
                {
                    guard->m_progressStrip->setProgress(progress);
                }
            });
        }

        // GUI-only publication of a pure immutable condition. A null value means
        // the controller has not yet received a condition and excludes no row.
        std::shared_ptr<const CompiledEventFilter> currentCompiledFilter() const { return m_filter; }
        quint64 retainedRowsRevision() const { return m_retainedRowsRevision; }
        std::vector<std::shared_ptr<const EventFilterRow>> retainedRowsInDisplayOrder() const
        {
            std::vector<std::shared_ptr<const EventFilterRow>> rows(static_cast<std::size_t>(m_table->rowCount()));
            for (const auto& [id, index] : m_indexes)
            {
                const auto found = m_records.find(id);
                if (!index.isValid() || found == m_records.end() || index.row() < 0
                    || static_cast<std::size_t>(index.row()) >= rows.size()) continue;
                rows[static_cast<std::size_t>(index.row())] = found->second;
            }
            rows.erase(std::remove(rows.begin(), rows.end(), nullptr), rows.end());
            return rows;
        }


        // The display owner controls this independently from capture/archive.
        // In-flight/deferred old results cannot commit after suspension. Values
        // and the latest condition remain available to canonical export workers.
        void setSuspended(const bool suspended)
        {
            if (m_closed || suspended == m_suspended) return;
            m_suspended = suspended; ++m_revision;
            if (m_suspended)
            {
                m_timer.stop();
                if (m_filter) m_allDirty = true;
                m_operation->cancel();
                // 表格隐藏时重算暂停，进度行随之收起。
                finishProgress();
            }
            else if (m_filter && m_filter->spec.matchesAll())
            {
                m_pending.clear(); m_allDirty = false; m_excluded.clear();
                ks::ui::ApplyTableRowFilterIncrementally(m_table, m_excluded);
            }
            else if (m_filter) { m_allDirty = true; schedule(); }
            notify();
        }
        bool isSuspended() const { return m_suspended; }

        void setFilter(EventFilterSpec spec)
        {
            if (m_closed) return;
            if (m_filter && m_filter->spec == spec) { notify(); return; }
            // userConditionChanged：关键词、字段、类型、正则、反选或大小写有变化，说明是用户改了条件；
            // 仅时间窗边界变化（采集中自动跟随）不算，避免周期性重算反复打开进度行。
            const bool userConditionChanged = !m_filter || userConditionsDiffer(m_filter->spec, spec);
            m_filter = std::make_shared<CompiledEventFilter>(std::move(spec));
            ++m_revision;
            if (m_suspended) { m_allDirty = true; notify(); return; }
            if (m_filter->spec.matchesAll())
            {
                m_operation->cancel(); m_pending.clear(); m_allDirty = false; m_excluded.clear();
                m_progressRequested = false;
                finishProgress();
                ks::ui::ApplyTableRowFilterIncrementally(m_table, m_excluded);
            }
            else
            {
                m_allDirty = true;
                m_progressRequested = m_progressRequested || userConditionChanged;
                schedule();
            }
            notify();
        }

        void trackRow(const int row)
        {
            if (m_closed || row < 0 || row >= m_table->rowCount()) return;
            const QPersistentModelIndex index(m_table->model()->index(row, 0, m_table->rootIndex()));
            auto found = m_ids.find(index);
            quint64 id = found == m_ids.end() ? ++m_nextId : found.value();
            m_ids.insert(index, id); m_indexes[id] = index;
            m_records[id] = std::make_shared<const EventFilterRow>(m_resolver(row));
            ++m_versions[id]; ++m_retainedRowsRevision;
            if (m_filter && !m_filter->spec.matchesAll()) { m_pending.insert(id); schedule(); }
        }

        bool isPending() const
        {
            return m_allDirty || !m_pending.isEmpty() || m_operation->isBusy()
                || ks::ui::IsTableRowFilterProjectionPending(m_table);
        }

    protected:
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (watched == m_table && (event->type() == QEvent::Show || event->type() == QEvent::Hide))
                setSuspended(!m_table->isVisible());
            if (event->type() == QEvent::DynamicPropertyChange
                && static_cast<QDynamicPropertyChangeEvent*>(event)->propertyName() == ks::ui::TableRowFilterRevisionProperty) notify();
            return QObject::eventFilter(watched, event);
        }

    private:
        struct Work
        {
            quint64 revision = 0;
            std::shared_ptr<const CompiledEventFilter> filter;
            std::vector<std::tuple<quint64, quint64, std::shared_ptr<const EventFilterRow>>> rows;
            bool reportProgress = false; // reportProgress：本次重算是否向进度行报告“已筛选/总数”。
        };

        // userConditionsDiffer 作用：比较两份条件中由用户直接编辑的部分（不含时间窗边界）。
        // 传入：left/right 为新旧条件；传出：true 表示用户改了关键词、字段、类型、匹配方式，
        //       或开关了时间窗选择（开关由用户拖选产生，自动跟随只移动边界）。
        static bool userConditionsDiffer(const EventFilterSpec& left, const EventFilterSpec& right)
        {
            return left.patterns != right.patterns
                || left.fieldIndexes != right.fieldIndexes
                || left.type != right.type
                || left.timeline != right.timeline
                || left.regex != right.regex
                || left.invert != right.invert
                || left.sensitivity != right.sensitivity;
        }

        // finishProgress 作用：结束进度行并清除本次重算的代次；可以重复调用。
        void finishProgress()
        {
            m_progressTicket = 0;
            if (m_progressStrip)
            {
                m_progressStrip->finish();
            }
        }
        struct Matches { quint64 revision = 0; std::vector<std::tuple<quint64, quint64, bool>> rows; };

        void schedule() { if (!m_closed && !m_suspended && !m_timer.isActive()) m_timer.start(); }
        void notify() { if (m_status) m_status(static_cast<int>(static_cast<int>(m_records.size()) - static_cast<int>(m_excluded.size())), static_cast<int>(m_records.size()), isPending()); }

        void launch()
        {
            if (m_closed || m_suspended || !m_filter || m_filter->spec.matchesAll()) return;
            Work work; work.revision = m_revision; work.filter = m_filter;
            if (m_allDirty)
            {
                work.rows.reserve(m_records.size());
                for (const auto& [id, row] : m_records) { work.rows.emplace_back(id, m_versions[id], row); m_pending.insert(id); }
                m_allDirty = false;
            }
            else
            {
                work.rows.reserve(static_cast<std::size_t>(m_pending.size()));
                for (const auto id : m_pending)
                {
                    const auto found = m_records.find(id);
                    if (found != m_records.end()) work.rows.emplace_back(id, m_versions[id], found->second);
                }
            }
            if (work.rows.empty())
            {
                // 没有可核对的行：本次用户请求已完成，不把进度留给之后的增量筛选。
                m_progressRequested = false;
                notify();
                return;
            }
            // showProgress：用户改条件后的首轮重算，或进度行仍在显示时接续的重算，才报告进度。
            const bool showProgress = m_progressStrip
                && (m_progressRequested || m_progressStrip->isActive());
            // progressTotal：本轮要核对的行数，作为进度行总量。
            const qint64 progressTotal = static_cast<qint64>(work.rows.size());
            work.reportProgress = showProgress;
            // submittedTicket：本轮请求代次；不与下方应用回调的 ticket 参数同名，避免遮蔽。
            const std::uint64_t submittedTicket = m_operation->submit<Work, Matches>(std::move(work),
                [](const Work& request, const ks::ui::AsyncOperationToken& token) {
                    Matches result; result.revision = request.revision; result.rows.reserve(request.rows.size());
                    // total/checked：进度行的总量与已核对行数，每 1024 行报告一次。
                    const qint64 total = static_cast<qint64>(request.rows.size());
                    qint64 checked = 0;
                    for (const auto& [id, version, row] : request.rows)
                    {
                        if (token.isCanceled()) break;
                        if (request.reportProgress && (checked % 1024) == 0)
                        {
                            token.reportProgress(checked, total, QStringLiteral("正在筛选事件"));
                        }
                        ++checked;
                        result.rows.emplace_back(id, version, request.filter->matches(*row));
                    }
                    return result;
                },
                [this](const Matches& result, const std::uint64_t ticket) {
                    if (m_closed || m_suspended || result.revision != m_revision) return true;
                    const auto values = std::make_shared<const Matches>(result);
                    auto deferred = [this, ticket, values]() {
                        if (!m_closed && !m_suspended && m_operation->isCurrent(ticket) && values->revision == m_revision) apply(*values);
                        m_operation->completeDeferred(ticket);
                    };
                    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this,
                        QStringLiteral("monitor-event-filter-apply"), {m_table}, deferred)) return false;
                    apply(result); return true;
                },
                [this](std::exception_ptr) { if (!m_closed) { m_allDirty = true; notify(); } });
            // 受理后才开始或接续进度行：同一显示过程内只更新总量，不重新计时。
            if (showProgress && submittedTicket != 0)
            {
                m_progressRequested = false;
                m_progressTicket = submittedTicket;
                if (m_progressStrip->isActive())
                {
                    m_progressStrip->setProgress(0, progressTotal);
                }
                else
                {
                    m_progressStrip->start(QStringLiteral("正在筛选事件"), progressTotal);
                }
            }
        }

        void apply(const Matches& result)
        {
            if (m_closed || m_suspended || result.revision != m_revision) return;
            QSet<QPersistentModelIndex> newlyExcluded, newlyIncluded;
            for (const auto& [id, version, matched] : result.rows)
            {
                const auto found = m_indexes.find(id);
                if (found == m_indexes.end() || !found->second.isValid() || m_versions[id] != version) continue;
                const auto& index = found->second;
                const bool excluded = m_excluded.contains(index);
                if (matched && excluded) { m_excluded.remove(index); newlyIncluded.insert(index); }
                else if (!matched && !excluded) { m_excluded.insert(index); newlyExcluded.insert(index); }
                m_pending.remove(id);
            }
            // An append/update result changes only its validated identities. Do
            // not copy or normalize the complete retained exclusion set again.
            const QPointer<EventFilterProjection> guard(this);
            ks::ui::ApplyTableRowFilterDelta(m_table, newlyExcluded, newlyIncluded);
            if (!guard) return;
            if (!m_pending.isEmpty()) schedule();
            notify();
        }

        QTableWidget* m_table;
        Resolver m_resolver;
        Status m_status;
        ks::ui::AsyncOperation* m_operation;
        QTimer m_timer;
        std::shared_ptr<const CompiledEventFilter> m_filter;
        quint64 m_revision = 0, m_nextId = 0, m_retainedRowsRevision = 0;
        bool m_allDirty = false, m_suspended = false, m_closed = false;
        QHash<QPersistentModelIndex, quint64> m_ids;
        std::unordered_map<quint64, QPersistentModelIndex> m_indexes;
        std::unordered_map<quint64, std::shared_ptr<const EventFilterRow>> m_records;
        std::unordered_map<quint64, quint64> m_versions;
        QSet<quint64> m_pending;
        QSet<QPersistentModelIndex> m_excluded;
        QPointer<ks::ui::InlineProgressStrip> m_progressStrip; // m_progressStrip：页面登记的筛选进度行，可为空。
        std::uint64_t m_progressTicket = 0; // m_progressTicket：正在显示进度的筛选请求代次，0 表示没有。
        bool m_progressRequested = false;   // m_progressRequested：用户改了条件，下一次整表重算需要显示进度。
    };
}
