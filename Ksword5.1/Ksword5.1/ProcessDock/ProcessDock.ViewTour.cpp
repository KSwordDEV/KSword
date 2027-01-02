#include "ProcessDock.h"

// ============================================================
// ProcessDock.ViewTour.cpp
// 作用：进程列表页面引导里的“视图预设”切换演示。
// - 引导表（UI/PageTours/PageTourTable.Process.cpp）里目标名写成 "ProcessDockViewModeCombo#<预设键>"；
// - 进入这一步时把下拉框切到该预设，并按预设的默认列重铺表格，让用户直接看到这个预设显示什么；
// - 演示只改显示：不走下拉框的切换处理（那条路径会清空并保存用户的逐列选择），不写任何设置；
// - 引导结束（走完、跳过或中止）后恢复引导前的下拉框选项与每一列的显隐。
// ============================================================

#include "../UI/PageTourDemo.h"
#include "../UI/SpotlightGeometry.h"

#include <QAbstractItemModel>
#include <QComboBox>
#include <QHeaderView>
#include <QScrollBar>
#include <QTableView>

#include <algorithm>
#include <array>
#include <memory>
#include <utility>
#include <vector>

namespace
{
    // PresetKey：引导表里的预设键与视图预设下标的对应（下标与 ProcessDock::ViewMode 的取值相同）。
    struct PresetKey
    {
        const char* key; // 引导表里的预设键。
        int mode;        // ProcessDock::ViewMode 的整数值。
    };

    // kPresetKeys：七个内置预设（顺序与 ViewMode 一致：监视、详细信息、内存、磁盘、GPU、安全策略、内核）。
    constexpr std::array<PresetKey, 7> kPresetKeys{{
        {"monitor", 0},
        {"detail", 1},
        {"memory", 2},
        {"disk", 3},
        {"gpu", 4},
        {"security", 5},
        {"kernel", 6}}};

    // PresetModeOf：预设键转视图预设下标；不认识的键返回 -1。
    int PresetModeOf(const QString& key)
    {
        for (const auto& item : kPresetKeys)
        {
            if (key == QLatin1String(item.key))
            {
                return item.mode;
            }
        }
        return -1;
    }

    // DemoState：一段引导期间保存的原始状态（第一次演示前记下，恢复后清空）。
    struct DemoState
    {
        bool saved = false;             // 是否已记下原始状态。
        int comboIndex = -1;            // 引导前的下拉框选项。
        std::vector<char> hiddenColumns; // 引导前每一列是否隐藏。
        int horizontalScroll = 0;       // 引导前表格的横向滚动位置。
        int currentMode = -1;           // 当前演示的预设下标（光圈只圈这个预设特有的列）。
    };

    // kFocusRows：光圈从表头往下多圈的数据行数，让用户看到新列里的值。
    constexpr int kFocusRows = 6;
}

void ProcessDock::registerViewModeTourDemo()
{
    if (m_viewModeCombo == nullptr || m_processTable == nullptr)
    {
        return;
    }
    const auto state = std::make_shared<DemoState>(); // 本控件的演示状态。
    ks::ui::PageTourDemo demo; // 登记的演示回调。

    // focusColumns：某个预设特有、当前正在显示的列（去掉各预设都有的进程名与 PID）；
    // 光圈只圈这些列，用户一眼就能看到切换后多出来的是哪几列。
    const auto focusColumns = [this](const int mode)
    {
        std::vector<int> columns; // 特有列（逻辑下标）。
        if (mode < 0 || m_processTable == nullptr)
        {
            return columns;
        }
        const int columnCount = static_cast<int>(TableColumn::Count); // 列总数。
        for (const int column : defaultVisibleColumnsForViewMode(static_cast<ViewMode>(mode)))
        {
            if (column < 0 || column >= columnCount || column == static_cast<int>(TableColumn::Name)
                || column == static_cast<int>(TableColumn::Pid) || m_processTable->isColumnHidden(column))
            {
                continue;
            }
            columns.push_back(column);
        }
        return columns;
    };

    // show：切到指定预设。第一次演示前记下原始状态；下拉框改选项时屏蔽切换处理，列按预设默认列重铺。
    demo.show = [this, state, focusColumns](const QString& value)
    {
        const int mode = PresetModeOf(value); // 预设下标。
        if (mode < 0 || m_viewModeCombo == nullptr || m_processTable == nullptr)
        {
            return;
        }
        const int columnCount = static_cast<int>(TableColumn::Count); // 列总数。
        if (!state->saved)
        {
            state->comboIndex = m_viewModeCombo->currentIndex();
            state->hiddenColumns.assign(static_cast<std::size_t>(columnCount), 0);
            for (int column = 0; column < columnCount; ++column)
            {
                state->hiddenColumns[static_cast<std::size_t>(column)] = m_processTable->isColumnHidden(column) ? 1 : 0;
            }
            state->horizontalScroll = m_processTable->horizontalScrollBar() != nullptr ? m_processTable->horizontalScrollBar()->value() : 0;
            state->saved = true;
        }
        state->currentMode = mode;
        const int item = m_viewModeCombo->findData(mode); // 预设在下拉框里的位置。
        if (item >= 0)
        {
            m_viewModeComboUpdating = true;
            m_viewModeCombo->setCurrentIndex(item);
            m_viewModeComboUpdating = false;
        }
        // 只铺预设默认列：不叠加、不清空、不保存用户的逐列选择。
        for (int column = 0; column < columnCount; ++column)
        {
            m_processTable->setColumnHidden(column, true);
        }
        for (const int column : defaultVisibleColumnsForViewMode(static_cast<ViewMode>(mode)))
        {
            if (column < 0 || column >= columnCount)
            {
                continue;
            }
            // R0 扩展整轮不可用时，内核专属列与正常切换一样不显示。
            if (m_autoHideUnavailableR0Columns && processColumnGroupOf(static_cast<TableColumn>(column)) == ProcessColumnGroup::Kernel)
            {
                continue;
            }
            m_processTable->setColumnHidden(column, false);
        }
        hideProcessListDetailOnlyColumns();
        applyAdaptiveColumnWidths();

        // 列多时预设特有的列可能在表格右侧看不到：按显示顺序取最左边的一列，横向滚到它可见。
        const auto columns = focusColumns(mode); // 本预设特有的列。
        QHeaderView* const header = m_processTable->horizontalHeader(); // 水平表头。
        int firstColumn = -1; // 显示顺序最靠左的特有列。
        for (const int column : columns)
        {
            if (firstColumn < 0 || header->visualIndex(column) < header->visualIndex(firstColumn))
            {
                firstColumn = column;
            }
        }
        QAbstractItemModel* const model = m_processTable->model(); // 表格模型。
        if (firstColumn >= 0 && model != nullptr && model->rowCount() > 0)
        {
            const int topRow = (std::max)(m_processTable->rowAt(0), 0); // 当前可视区最上面一行（只做横向调整）。
            m_processTable->scrollTo(model->index(topRow, firstColumn), QAbstractItemView::EnsureVisible);
        }
        // 新显示的列（路径、命令行等）需要补数据，走正常的后台刷新。
        requestAsyncRefresh(false);
    };

    // restore：恢复引导前的下拉框选项与每一列的显隐；没有演示过时什么都不做。
    demo.restore = [this, state]()
    {
        if (!state->saved || m_viewModeCombo == nullptr || m_processTable == nullptr)
        {
            return;
        }
        if (state->comboIndex >= 0 && state->comboIndex < m_viewModeCombo->count())
        {
            m_viewModeComboUpdating = true;
            m_viewModeCombo->setCurrentIndex(state->comboIndex);
            m_viewModeComboUpdating = false;
        }
        const int columnCount = (std::min)(static_cast<int>(TableColumn::Count), static_cast<int>(state->hiddenColumns.size())); // 可恢复的列数。
        for (int column = 0; column < columnCount; ++column)
        {
            m_processTable->setColumnHidden(column, state->hiddenColumns[static_cast<std::size_t>(column)] != 0);
        }
        applyAdaptiveColumnWidths();
        if (m_processTable->horizontalScrollBar() != nullptr)
        {
            m_processTable->horizontalScrollBar()->setValue(state->horizontalScroll);
        }
        state->saved = false;
        state->hiddenColumns.clear();
        state->currentMode = -1;
        requestAsyncRefresh(false);
    };

    // area：光圈只圈这个预设特有、且在可视范围内的列，从表头往下带几行数据；
    // 不再从顶部下拉框一直圈到表头（那样会把工具栏、图表全罩进去，看不出变的是哪几列）。
    demo.area = [this, state, focusColumns](QWidget* host) -> QRect
    {
        if (m_processTable == nullptr || host == nullptr)
        {
            return QRect();
        }
        QHeaderView* const header = m_processTable->horizontalHeader(); // 水平表头。
        const QRect headerRect = ks::ui::spotlight::WidgetRectInHost(header, host); // 表头在宿主里的位置。
        if (headerRect.isEmpty())
        {
            return QRect();
        }
        // 特有列在表头里的可见横向范围（表头坐标）；一列都不可见时退回整条表头。
        int left = header->width(); // 可见范围左端。
        int right = 0; // 可见范围右端。
        for (const int column : focusColumns(state->currentMode))
        {
            const int x = header->sectionViewportPosition(column); // 该列在表头可视区里的左端。
            const int width = header->sectionSize(column); // 该列宽度。
            if (x + width <= 0 || x >= header->width())
            {
                continue;
            }
            left = (std::min)(left, (std::max)(x, 0));
            right = (std::max)(right, (std::min)(x + width, header->width()));
        }
        if (left >= right)
        {
            left = 0;
            right = header->width();
        }
        // 往下带几行数据，让新列里的值也在光圈里；不超过表格可视区。
        const QRect viewportRect = ks::ui::spotlight::WidgetRectInHost(m_processTable->viewport(), host); // 数据区。
        const int rowHeight = m_processTable->verticalHeader() != nullptr
            ? m_processTable->verticalHeader()->defaultSectionSize() : 24; // 行高。
        const int rowsHeight = viewportRect.isEmpty() ? 0 : (std::min)(viewportRect.height(), rowHeight * kFocusRows); // 数据行高度。
        return QRect(headerRect.left() + left, headerRect.top(), right - left, headerRect.height() + rowsHeight);
    };

    ks::ui::RegisterPageTourDemo(m_viewModeCombo, std::move(demo));

    // 判定图标一步（目标名 “ks_process_list_table#marker”）：只圈进程名列左侧一段（图标画在名字前）和前几行，
    // 不再圈住整张表。show/restore 不改任何显示。
    ks::ui::PageTourDemo markerDemo; // 判定图标的光圈范围。
    markerDemo.show = [](const QString&) {};
    markerDemo.restore = []() {};
    markerDemo.area = [this](QWidget* host) -> QRect
    {
        if (m_processTable == nullptr || host == nullptr)
        {
            return QRect();
        }
        QHeaderView* const header = m_processTable->horizontalHeader(); // 水平表头。
        const QRect headerRect = ks::ui::spotlight::WidgetRectInHost(header, host); // 表头在宿主里的位置。
        if (headerRect.isEmpty())
        {
            return QRect();
        }
        const int nameColumn = static_cast<int>(TableColumn::Name); // 进程名列。
        const int x = (std::max)(header->sectionViewportPosition(nameColumn), 0); // 进程名列可见左端。
        const int width = (std::min)(header->sectionSize(nameColumn), 280); // 只取名字前部：图标与名称。
        const QRect viewportRect = ks::ui::spotlight::WidgetRectInHost(m_processTable->viewport(), host); // 数据区。
        const int rowHeight = m_processTable->verticalHeader() != nullptr
            ? m_processTable->verticalHeader()->defaultSectionSize() : 24; // 行高。
        const int rowsHeight = viewportRect.isEmpty() ? 0 : (std::min)(viewportRect.height(), rowHeight * kFocusRows); // 数据行高度。
        return QRect(headerRect.left() + x, headerRect.top(), width, headerRect.height() + rowsHeight);
    };
    ks::ui::RegisterPageTourDemo(m_processTable, std::move(markerDemo));
}
