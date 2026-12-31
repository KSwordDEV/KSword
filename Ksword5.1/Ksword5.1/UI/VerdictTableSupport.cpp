#include "VerdictTableSupport.h"

// ============================================================
// VerdictTableSupport.cpp
// 作用：VerdictTableSupport.h 的实现——QTableWidget 判定单元格、整行淡底色、
//      主题切换后的自动重新着色、筛选计数与行匹配，以及自定义模型的判定角色数据。
// 线程：本文件全部函数只在界面线程调用（读当前主题颜色或操作控件）。
// 说明：主题监听对象只重写 eventFilter，不声明 Q_OBJECT，因此不需要 moc。
// ============================================================

#include <QAbstractItemModel>
#include <QBrush>
#include <QColor>
#include <QEvent>
#include <QObject>
#include <QPointer>
#include <QSignalBlocker>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTimer>

namespace ks::ui
{
    namespace
    {
        // kVerdictTintRefresherName：主题监听子对象的 objectName；重复安装时据此找回已有监听。
        const char kVerdictTintRefresherName[] = "ksVerdictTintRefresher";

        // isValidCell 作用：判断行列号是否落在表格范围内。
        // 入参 table：目标表格（非空）；row/column：行列号。返回：位置合法时为 true。
        bool isValidCell(const QTableWidget* const table, const int row, const int column)
        {
            return row >= 0
                && row < table->rowCount()
                && column >= 0
                && column < table->columnCount();
        }

        // applyRowBackground 作用：把一行全部已有单元格的底色设为 brush，底色已相同的单元格跳过。
        // 入参 table：目标表格（非空）；row：合法行号；brush：目标底色（QBrush() 表示清除）。
        // 返回：该行至少有一个单元格的底色被改写时为 true。
        bool applyRowBackground(QTableWidget* const table, const int row, const QBrush& brush)
        {
            bool rowChanged = false; // rowChanged：本行是否有单元格被改写。
            const int columnCount = table->columnCount(); // columnCount：表格列数。
            for (int column = 0; column < columnCount; ++column)
            {
                QTableWidgetItem* const cell = table->item(row, column); // cell：该行第 column 列的已有单元格，可能为空。
                if (cell == nullptr)
                {
                    continue;
                }
                // 值没变就不写：避免逐格触发无用的 dataChanged 与重绘。
                if (cell->background() != brush)
                {
                    cell->setBackground(brush);
                    rowChanged = true;
                }
            }
            return rowChanged;
        }

        // ============================================================
        // VerdictTintRefresher
        // 作用：挂在表格下的主题监听子对象。表格收到 PaletteChange/StyleChange 时，
        //      合并到下一轮事件循环检查一次判定底色；颜色与上次相同直接返回，否则重新着色。
        // 调用方式：只由 InstallVerdictRowTintRefresh 创建；父对象是表格，随表格一起释放。
        // ============================================================
        class VerdictTintRefresher final : public QObject
        {
        public:
            // 构造：入参 table 为被监听的表格（同时作为父对象），verdictColumn 为判定列。
            // 记录当前判定底色作为“上次着色颜色”，主题没变时后续事件都不会重新遍历。
            VerdictTintRefresher(QTableWidget* const table, const int verdictColumn)
                : QObject(table)
                , m_table(table)
                , m_verdictColumn(verdictColumn)
                , m_lastApplied(CurrentVerdictTintColors())
            {
                setObjectName(QString::fromLatin1(kVerdictTintRefresherName));
            }

            // setVerdictColumn 作用：重复安装时更新判定列号（不立即重新着色）。
            void setVerdictColumn(const int verdictColumn)
            {
                m_verdictColumn = verdictColumn;
            }

        protected:
            // eventFilter 作用：只关心被监听表格自身的 PaletteChange/StyleChange，其余事件原样放行。
            // 入参 watched：事件目标；event：事件。返回：始终交给基类（不拦截任何事件）。
            bool eventFilter(QObject* const watched, QEvent* const event) override
            {
                if (event != nullptr
                    && watched == static_cast<QObject*>(m_table.data())
                    && (event->type() == QEvent::PaletteChange || event->type() == QEvent::StyleChange))
                {
                    scheduleRefresh();
                }
                return QObject::eventFilter(watched, event);
            }

        private:
            // scheduleRefresh 作用：合并同一轮事件循环里的多次主题事件，只排一次检查。
            // 单次定时器以本对象为上下文，回调里再用弱引用确认本对象仍然存在。
            void scheduleRefresh()
            {
                if (m_refreshPending)
                {
                    return;
                }
                m_refreshPending = true;
                const QPointer<VerdictTintRefresher> self(this); // self：本对象的弱引用，防止回调时已被释放。
                QTimer::singleShot(0, this, [self]()
                {
                    if (!self.isNull())
                    {
                        self->refreshIfColorsChanged();
                    }
                });
            }

            // refreshIfColorsChanged 作用：判定底色真的变了才重新着色，并记下本次颜色。
            void refreshIfColorsChanged()
            {
                m_refreshPending = false;
                if (m_table.isNull())
                {
                    return;
                }
                // currentColors：当前主题下的两种判定底色；与上次一致说明主题事件没有改变判定色。
                const VerdictTintColors currentColors = CurrentVerdictTintColors();
                if (currentColors == m_lastApplied)
                {
                    return;
                }
                m_lastApplied = currentColors;
                RefreshVerdictRowTints(m_table.data(), m_verdictColumn);
            }

            QPointer<QTableWidget> m_table;   // m_table：被监听的表格（也是父对象）。
            int m_verdictColumn = -1;         // m_verdictColumn：判定列逻辑列号。
            VerdictTintColors m_lastApplied;  // m_lastApplied：上次着色（或安装时）的判定底色。
            bool m_refreshPending = false;    // m_refreshPending：是否已排队一次检查，用于合并事件。
        };
    }

    VerdictTableItem* ApplyVerdictCell(QTableWidget* const table, const int row, const int column,
        const VerdictLevel level, const QString& text, const QString& toolTip)
    {
        // 输入：表格、单元格位置、判定等级、已翻译的判定文字与悬停说明。
        // 处理：已有判定单元格时只改变化的值；否则新建并 setItem（setItem 会释放旧单元格）。
        // 返回：判定单元格；表格为空或位置非法时返回 nullptr。
        if (table == nullptr || !isValidCell(table, row, column))
        {
            return nullptr;
        }

        auto* item = dynamic_cast<VerdictTableItem*>(table->item(row, column)); // item：该位置已有的判定单元格。
        if (item == nullptr)
        {
            item = MakeVerdictTableItem(level, text, toolTip);
            table->setItem(row, column, item);
            return item;
        }

        // ---- 原位更新：逐项比较，值没变就不写，避免无用的 dataChanged ----
        if (item->text() != text)
        {
            item->setText(text);
        }
        const int levelValue = static_cast<int>(level); // levelValue：判定等级的整数值。
        const QVariant storedLevel = item->data(kVerdictLevelRole); // storedLevel：单元格上已写入的判定等级。
        if (!storedLevel.isValid() || storedLevel.toInt() != levelValue)
        {
            item->setData(kVerdictLevelRole, levelValue);
        }
        const int severityRank = VerdictSeverityRank(level); // severityRank：严重度排序键。
        const QVariant storedRank = item->data(kVerdictSortRole); // storedRank：单元格上已写入的严重度排序键。
        if (!storedRank.isValid() || storedRank.toInt() != severityRank)
        {
            item->setData(kVerdictSortRole, severityRank);
        }

        // 悬停说明为空时也要写，把复用单元格上的旧说明清掉；判定单元格保持只读。
        if (item->toolTip() != toolTip)
        {
            item->setToolTip(toolTip);
        }
        if (item->flags().testFlag(Qt::ItemIsEditable))
        {
            item->setFlags(item->flags() & ~Qt::ItemIsEditable);
        }
        return item;
    }

    void ApplyVerdictRowTint(QTableWidget* const table, const int row, const VerdictLevel level,
        const bool clearWhenNone)
    {
        // 输入：表格、行号、判定等级与“无底色等级是否清除底色”。
        // 处理：高危/可疑设当前主题的判定淡底色；其它等级按 clearWhenNone 决定清除还是保持页面自管的底色。
        // 返回：无。只改 Qt::BackgroundRole，不碰前景色与悬停说明。
        if (table == nullptr || row < 0 || row >= table->rowCount())
        {
            return;
        }
        const QColor rowTint = VerdictRowTint(level); // rowTint：当前主题的判定底色；无效表示该等级不着色。
        if (!rowTint.isValid() && !clearWhenNone)
        {
            return;
        }
        applyRowBackground(table, row, rowTint.isValid() ? QBrush(rowTint) : QBrush());
    }

    VerdictTintColors CurrentVerdictTintColors()
    {
        // 输入：无。处理：按当前主题取高危、可疑两种整行淡底色的 ARGB 值。返回：颜色快照。
        VerdictTintColors colors; // colors：要返回的颜色快照。
        colors.danger = VerdictRowTint(VerdictLevel::Danger).rgba();
        colors.suspicious = VerdictRowTint(VerdictLevel::Suspicious).rgba();
        return colors;
    }

    int RefreshVerdictRowTints(QTableWidget* const table, const int verdictColumn)
    {
        // 输入：表格与判定列。
        // 处理：屏蔽模型信号（不触发重新排序与 itemChanged），逐行按判定单元格的等级重设底色；
        //       只重写有判定底色的行，其它行（页面自管的底色，如服务运行状态）保持不变。
        // 返回：底色有变化的行数；有变化时刷新视口（模型信号被屏蔽，视图不会自己重绘）。
        if (table == nullptr || verdictColumn < 0 || verdictColumn >= table->columnCount())
        {
            return 0;
        }

        int changedRows = 0; // changedRows：底色被改写的行数。
        {
            const QSignalBlocker modelBlocker(table->model()); // modelBlocker：着色期间屏蔽模型信号。
            const int rowCount = table->rowCount();            // rowCount：表格行数。
            for (int row = 0; row < rowCount; ++row)
            {
                // rowTint：该行判定等级对应的当前主题底色；无效表示该行不归判定着色管理，跳过。
                const QColor rowTint = VerdictRowTint(VerdictLevelOfCell(table->item(row, verdictColumn)));
                if (!rowTint.isValid())
                {
                    continue;
                }
                if (applyRowBackground(table, row, QBrush(rowTint)))
                {
                    ++changedRows;
                }
            }
        }

        // 模型信号被屏蔽期间视图收不到 dataChanged，手动刷新一次视口。
        if (changedRows > 0 && table->viewport() != nullptr)
        {
            table->viewport()->update();
        }
        return changedRows;
    }

    void InstallVerdictRowTintRefresh(QTableWidget* const table, const int verdictColumn)
    {
        // 输入：表格与判定列。
        // 处理：表格下已有监听子对象时只更新判定列号；否则新建一个并装到表格的事件过滤链上。
        // 返回：无。监听对象随表格一起释放；不装在 qApp 上，避免给全局每个事件增加开销。
        if (table == nullptr)
        {
            return;
        }
        // existing：表格下已有的同名监听子对象，可能为空。
        QObject* const existing = table->findChild<QObject*>(
            QString::fromLatin1(kVerdictTintRefresherName), Qt::FindDirectChildrenOnly);
        auto* refresher = dynamic_cast<VerdictTintRefresher*>(existing); // refresher：已有或新建的监听对象。
        if (refresher != nullptr)
        {
            refresher->setVerdictColumn(verdictColumn);
            return;
        }
        refresher = new VerdictTintRefresher(table, verdictColumn);
        table->installEventFilter(refresher);
    }

    QHash<QString, int> CountVerdictCellFilters(const QTableWidget* const table, const int verdictColumn,
        const QVector<VerdictCellFilter>& filters)
    {
        // 输入：表格、判定列与页面的筛选定义。
        // 处理：先把每个筛选的计数置 0（筛选标签对没有命中的筛选也显示 0），
        //       再按全部行逐个筛选计数；不看文字搜索，也不看行是否被隐藏。
        // 返回：筛选 id → 行数。
        QHash<QString, int> counts; // counts：要返回的计数表。
        for (const VerdictCellFilter& filter : filters)
        {
            counts.insert(filter.id, 0);
        }
        if (table == nullptr)
        {
            return counts;
        }

        // hasVerdictColumn：判定列是否落在表格列范围内；不在时谓词收到空单元格（按“未检查”判断）。
        const bool hasVerdictColumn = verdictColumn >= 0 && verdictColumn < table->columnCount();
        const int rowCount = table->rowCount(); // rowCount：表格行数。
        for (int row = 0; row < rowCount; ++row)
        {
            // verdictCell：本行的判定单元格，可能为空。
            const QTableWidgetItem* const verdictCell = hasVerdictColumn ? table->item(row, verdictColumn) : nullptr;
            for (const VerdictCellFilter& filter : filters)
            {
                if (!filter.accepts || filter.accepts(verdictCell))
                {
                    ++counts[filter.id];
                }
            }
        }
        return counts;
    }

    bool VerdictRowMatchesFilter(const QTableWidget* const table, const int row, const int verdictColumn,
        const QVector<VerdictCellFilter>& filters, const QString& filterId)
    {
        // 输入：表格、行号、判定列、页面的筛选定义与当前筛选 id。
        // 处理：“全部”、空 id、找不到的 id 与空谓词都直接通过；其余交给该筛选的谓词判断。
        // 返回：该行属于当前筛选时为 true。
        if (filterId.isEmpty() || filterId == QLatin1StringView(kVerdictFilterAll))
        {
            return true;
        }
        const VerdictCellFilter* const filter = FindVerdictCellFilter(filters, filterId); // filter：当前筛选。
        if (filter == nullptr || !filter->accepts)
        {
            return true;
        }
        // verdictCell：该行的判定单元格；表格为空或位置非法时传空单元格，由谓词按“未检查”判断。
        const QTableWidgetItem* const verdictCell = table != nullptr && isValidCell(table, row, verdictColumn)
            ? table->item(row, verdictColumn)
            : nullptr;
        return filter->accepts(verdictCell);
    }

    QVariant VerdictRowRoleData(const VerdictLevel level, const int role)
    {
        // 输入：该行判定等级与模型请求的数据角色。
        // 处理：背景角色在调用时按当前主题取判定底色（换主题后重绘即跟随）；等级与排序键直接给出。
        // 返回：对应数据；不处理的角色返回无效 QVariant，调用方继续按原逻辑取值。
        if (role == Qt::BackgroundRole)
        {
            const QColor rowTint = VerdictRowTint(level); // rowTint：当前主题的判定底色。
            return rowTint.isValid() ? QVariant(QBrush(rowTint)) : QVariant();
        }
        if (role == kVerdictLevelRole)
        {
            return static_cast<int>(level);
        }
        if (role == kVerdictSortRole)
        {
            return VerdictSeverityRank(level);
        }
        return QVariant();
    }
}
