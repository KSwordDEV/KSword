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

#include <QComboBox>
#include <QHeaderView>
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
    };
}

void ProcessDock::registerViewModeTourDemo()
{
    if (m_viewModeCombo == nullptr || m_processTable == nullptr)
    {
        return;
    }
    const auto state = std::make_shared<DemoState>(); // 本控件的演示状态。
    ks::ui::PageTourDemo demo; // 登记的演示回调。

    // show：切到指定预设。第一次演示前记下原始状态；下拉框改选项时屏蔽切换处理，列按预设默认列重铺。
    demo.show = [this, state](const QString& value)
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
            state->saved = true;
        }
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
        state->saved = false;
        state->hiddenColumns.clear();
        applyAdaptiveColumnWidths();
        requestAsyncRefresh(false);
    };

    // area：光圈同时圈住下拉框和表头，用户能看到切换预设后表头的列跟着变。
    demo.area = [this](QWidget* host) -> QRect
    {
        if (m_viewModeCombo == nullptr || m_processTable == nullptr || host == nullptr)
        {
            return QRect();
        }
        const QRect comboRect = ks::ui::spotlight::WidgetRectInHost(m_viewModeCombo, host); // 下拉框。
        const QRect headerRect = ks::ui::spotlight::WidgetRectInHost(m_processTable->horizontalHeader(), host); // 表头。
        return headerRect.isEmpty() ? comboRect : comboRect.united(headerRect);
    };

    ks::ui::RegisterPageTourDemo(m_viewModeCombo, std::move(demo));
}
