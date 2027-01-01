#pragma once

#include "WinAPISessionBackend.h"
#include "WinAPIEventColumns.h"
#include "../Internationalization/LanguageManager.h"
#include "UI/TableSearchFilterSnapshot.h"
#include <unordered_set>
#include <QCollator>
#include <algorithm>
#include <limits> // std::numeric_limits：完整信息流开启时对外报告“没有行数上限”。

// GUI-owned bounded canonical record ledger. Hidden pages and menu barriers do
// not stop acceptance; only the widget projection waits. Immutable refs retain
// their data after eviction, clear, generation changes, filtering or export.
// 完整信息流：setUnbounded(true) 期间不移出旧事件；关闭后当前保留量成为临时上限，
// 多出原上限的旧事件由 trimTowardConfiguredLimits 分批移出，clear 后直接回到配置上限。
class WinAPIEventArchive final
{
public:
    static constexpr std::size_t capacity = 1000000;
    static constexpr std::size_t memoryCapacity = 512ULL * 1024 * 1024;
    // restoreTrimBatch：关闭完整信息流后每个刷新节拍最多移出的旧事件条数，分批回到原上限，避免一次移出大量事件卡住界面。
    static constexpr std::size_t restoreTrimBatch = 8192;
    explicit WinAPIEventArchive(std::size_t rowLimit = capacity, std::size_t byteLimit = memoryCapacity)
        : m_rowLimit(std::max<std::size_t>(1, rowLimit)), m_byteLimit(byteLimit),
          m_configuredRowLimit(std::max<std::size_t>(1, rowLimit)), m_configuredByteLimit(byteLimit) {}
    WinAPIEventRef append(WinAPIEventRef row)
    {
        if (!row) return {};
        const auto [present, inserted] = m_present.insert(row.get());
        if (!inserted) return {};
        try { m_rows.push_back(row); }
        catch (...) { m_present.erase(present); throw; }
        ++m_revision;
        m_bytes += estimatedBytes(row);
        WinAPIEventRef firstEvicted;
        // 完整信息流开启期间不按行数或文本预算移出旧事件，保留全部已接收事件。
        if (m_unbounded)
        {
            return firstEvicted;
        }
        while (m_rows.size() > m_rowLimit || (m_rows.size() > 1 && m_bytes > m_byteLimit))
        {
            auto evicted = std::move(m_rows.front());
            m_rows.pop_front(); m_present.erase(evicted.get()); m_bytes -= estimatedBytes(evicted); ++m_evicted;
            if (!firstEvicted) firstEvicted = std::move(evicted);
        }
        return firstEvicted;
    }
    void clear()
    {
        m_rows.clear(); m_present.clear(); m_bytes = 0; m_evicted = 0; ++m_revision;
        // 清空后临时上限失效，直接回到配置的行数上限与文本预算。
        m_rowLimit = m_configuredRowLimit;
        m_byteLimit = m_configuredByteLimit;
    }
    bool contains(const WinAPIEventRef& row) const { return row && m_present.contains(row.get()); }
    std::size_t size() const { return m_rows.size(); }
    std::uint64_t revision() const { return m_revision; }
    std::size_t estimatedMemoryBytes() const { return m_bytes; }
    std::size_t evictedCount() const { return m_evicted; }
    void setMemoryCapacity(std::size_t bytes)
    {
        // restoring：关闭完整信息流后仍在分批移出多出的旧事件（临时上限高于配置上限）。
        const bool restoring = isRestoring();
        m_configuredByteLimit = bytes;
        // 开启期间只记下新预算，关闭后生效；分批移出期间把新预算交给分批移出，避免一次移出大量事件卡住界面。
        if (m_unbounded || restoring)
        {
            if (!m_unbounded)
            {
                m_byteLimit = std::max(m_configuredByteLimit, m_bytes);
            }
            return;
        }
        m_byteLimit = bytes;
        while (m_rows.size() > 1 && m_bytes > m_byteLimit) {
            auto row = std::move(m_rows.front()); m_rows.pop_front();
            m_present.erase(row.get()); m_bytes -= estimatedBytes(row); ++m_evicted;
        }
    }

    // setUnbounded：
    // - 作用：开启或关闭“完整信息流”的不限量保留；
    // - 调用方式：WinAPIDock 在界面线程切换开关时调用；
    // - 入参 enabled：true 表示之后不再因行数或文本预算移出旧事件；
    //   false 表示把当前保留的行数和估算字节作为临时上限（表格不再增长），
    //   多出原上限的部分交给 trimTowardConfiguredLimits 每次少量移出；
    // - 返回：无。
    void setUnbounded(bool enabled)
    {
        // 状态未变化时不重算临时上限。
        if (enabled == m_unbounded)
        {
            return;
        }
        m_unbounded = enabled;
        if (!enabled)
        {
            // 关闭：临时上限取“配置上限”和“当前保留量”中较大的一个，后续追加按原规则先进先出滚动。
            m_rowLimit = std::max(m_configuredRowLimit, m_rows.size());
            m_byteLimit = std::max(m_configuredByteLimit, m_bytes);
        }
    }

    // unbounded：返回完整信息流是否开启（开启时不移出旧事件）。
    bool unbounded() const
    {
        return m_unbounded;
    }

    // rowLimit：
    // - 作用：返回当前实际生效的行数上限；完整信息流开启时返回 size_t 最大值，表示不限；
    // - 调用方式：页面判断待投影队列是否积压过多时使用，避免把不限量保留误判成积压。
    std::size_t rowLimit() const
    {
        return m_unbounded ? std::numeric_limits<std::size_t>::max() : m_rowLimit;
    }

    // trimTowardConfiguredLimits：
    // - 作用：关闭完整信息流后，按原来的先进先出规则从最旧的事件开始移出，每次最多 maxRows 条，
    //   临时上限随之下降，直到回到配置的行数上限与文本预算；
    // - 调用方式：页面每个刷新节拍调用一次；没有超出原上限时立即返回 0；
    // - 入参 maxRows：本次最多移出的事件条数；
    // - 返回：本次实际移出的条数。
    std::size_t trimTowardConfiguredLimits(std::size_t maxRows)
    {
        // 开启期间或已经回到配置上限时没有需要移出的事件。
        if (m_unbounded || !isRestoring())
        {
            return 0;
        }
        // removed：本次已移出的条数，达到 maxRows 后留给下一个刷新节拍。
        std::size_t removed = 0;
        while (removed < maxRows && m_rows.size() > 1
            && (m_rows.size() > m_configuredRowLimit || m_bytes > m_configuredByteLimit))
        {
            // 与 append 相同：移出最前面（最旧）的一条，扣减估算字节并计入“已移出表格”。
            auto evicted = std::move(m_rows.front());
            m_rows.pop_front();
            m_present.erase(evicted.get());
            m_bytes -= estimatedBytes(evicted);
            ++m_evicted;
            ++removed;
        }
        // 临时上限跟着降低；两项都回到配置值后 isRestoring 变为 false，恢复原规则。
        m_rowLimit = std::max(m_configuredRowLimit, m_rows.size());
        m_byteLimit = std::max(m_configuredByteLimit, m_bytes);
        if (removed > 0)
        {
            ++m_revision;
        }
        return removed;
    }
    std::vector<WinAPIEventRef> snapshot() const { return {m_rows.begin(), m_rows.end()}; }
private:
    // isRestoring：关闭完整信息流后临时上限仍高于配置上限时返回 true。
    bool isRestoring() const
    {
        return !m_unbounded && (m_rowLimit > m_configuredRowLimit || m_byteLimit > m_configuredByteLimit);
    }
    static std::size_t estimatedBytes(const WinAPIEventRef& row)
    {
        const auto& v = row->value;
        return sizeof(WinAPIEventRecord) + 128 + 2 * static_cast<std::size_t>(row->searchText.size()
            + v.time100nsText.size() + v.categoryText.size() + v.apiText.size() + v.resultText.size()
            + v.pidTidText.size() + v.detailText.size() + v.agentStatus.size() + v.sourceProcessName.size() + v.capturedReturnValue.size() + v.capturedCallStack.size());
    }
    std::deque<WinAPIEventRef> m_rows;
    std::unordered_set<const WinAPIEventRecord*> m_present;
    std::uint64_t m_revision = 0;
    std::size_t m_rowLimit, m_byteLimit, m_bytes = 0, m_evicted = 0;
    std::size_t m_configuredRowLimit = capacity;        // m_configuredRowLimit：配置的行数上限；临时上限最终回到这里。
    std::size_t m_configuredByteLimit = memoryCapacity; // m_configuredByteLimit：配置的文本预算（用户在“文本预算”里设置的值）。
    bool m_unbounded = false;                           // m_unbounded：完整信息流是否开启；开启时不移出旧事件。
};

// Frozen source, conditions and translation values. The exporter evaluates the
// same business substring and shared search predicate without visiting a table,
// including when API coverage is the current result tab.
struct WinAPIEventExportSnapshot
{
    std::vector<WinAPIEventRef> rows;
    ks::monitor::CallerColumnMap callerColumns; // Frozen UI snapshot values, not historical mappings.
    QString businessKeyword, lossSummary;
    ks::monitor::EventTimeRange timeRange;
    std::shared_ptr<const ks::monitor::WinAPIFilterSnapshot> eventRules;
    QStringList headers;
    ks::ui::TableSearchResultFilterSpec search;
    ks::i18n::SourceTextSnapshot language;
    std::uint64_t sessionGeneration = 0, archiveRevision = 0;
    std::uint32_t targetPid = 0;
    bool continuousSort = false;
    int sortColumn = -1;
    Qt::SortOrder sortOrder = Qt::AscendingOrder;
    QCollator collator;
    QStringList displayedCells(const WinAPIEventRef& record) const
    {
        if (!record) return {};
        auto cells = ks::monitor::EventColumnTexts(record, &callerColumns);
        for (auto& cell : cells) cell = language.displayText(cell);
        return cells;
    }
    std::vector<WinAPIEventRef> orderedRows() const
    {
        if (!continuousSort || sortColumn < 0 || sortColumn >= ks::monitor::ColumnCount) return rows;
        struct SortRow { WinAPIEventRef record; QVariant value; std::size_t ordinal; };
        std::vector<SortRow> keyed;
        keyed.reserve(rows.size());
        for (std::size_t ordinal = 0; ordinal < rows.size(); ++ordinal)
            keyed.push_back({rows[ordinal], ks::monitor::EventSortValue(rows[ordinal], sortColumn, &callerColumns), ordinal});
        std::stable_sort(keyed.begin(), keyed.end(), [this](const auto& left, const auto& right) {
            int order = 0;
            if (!left.value.isValid() || !right.value.isValid())
                order = int(right.value.isValid()) - int(left.value.isValid());
            else if (left.value.metaType().id() == QMetaType::ULongLong && right.value.metaType().id() == QMetaType::ULongLong) {
                const auto a = left.value.toULongLong(), b = right.value.toULongLong();
                order = a < b ? -1 : a > b ? 1 : 0;
            } else if (left.value.metaType().id() == QMetaType::LongLong && right.value.metaType().id() == QMetaType::LongLong) {
                const auto a = left.value.toLongLong(), b = right.value.toLongLong();
                order = a < b ? -1 : a > b ? 1 : 0;
            } else order = collator.compare(language.displayText(left.value.toString()), language.displayText(right.value.toString()));
            if (order == 0) return sortOrder == Qt::AscendingOrder
                ? left.ordinal < right.ordinal : left.ordinal > right.ordinal;
            return sortOrder == Qt::AscendingOrder ? order < 0 : order > 0;
        });
        std::vector<WinAPIEventRef> ordered;
        ordered.reserve(keyed.size());
        for (auto& row : keyed) ordered.push_back(std::move(row.record));
        return ordered;
    }
    bool matches(const WinAPIEventRef& record) const
    {
        return record && (businessKeyword.isEmpty()
            || record->searchText.contains(businessKeyword, Qt::CaseInsensitive)
            || record->value.sourceProcessName.contains(businessKeyword, Qt::CaseInsensitive)
            || record->value.capturedReturnValue.contains(businessKeyword, Qt::CaseInsensitive))
            && (record->value.internalEvent || !eventRules || !eventRules->rejectsApi(record->value.apiText, false))
            && ks::monitor::EventInTimeRange(record, timeRange)
            && (!search.active || ks::ui::MatchTableSearchResultFilterCells(search.query, search.columns,
                [this, &record](int column) {
                    return column >= 0 && column < ks::monitor::ColumnCount
                        ? language.displayText(ks::monitor::EventColumnText(record, column, &callerColumns)) : QString();
                }));
    }
};
