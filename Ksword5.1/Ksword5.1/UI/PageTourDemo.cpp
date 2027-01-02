#include "PageTourDemo.h"

#include "SegmentedControl.h"
#include "SpotlightGeometry.h"

#include <QAbstractButton>
#include <QHeaderView>
#include <QObject>
#include <QPointer>
#include <QTableView>
#include <QWidget>

#include <algorithm>
#include <memory>
#include <utility>
#include <vector>

// ============================================================
// PageTourDemo.cpp
// 作用：切换演示的登记与查找。演示回调保存在目标控件的一个子对象里，随控件一起销毁，
//       不需要全局表，也不会在控件销毁后留下悬空回调。
// ============================================================

namespace ks::ui
{
namespace
{
    // kDemoHolderName：保存演示回调的子对象名，查找时按名字精确匹配。
    const char kDemoHolderName[] = "ks_page_tour_demo";

    // DemoHolder：挂在目标控件下的子对象，持有演示回调。
    class DemoHolder final : public QObject
    {
    public:
        // 构造：parent 为目标控件；demo 为登记的演示。
        DemoHolder(QObject* parent, PageTourDemo demo)
            : QObject(parent)
            , m_demo(std::move(demo))
        {
            setObjectName(QString::fromLatin1(kDemoHolderName));
        }

        // demo：登记的演示回调。
        const PageTourDemo& demo() const
        {
            return m_demo;
        }

        // replace：替换为新的演示回调。
        void replace(PageTourDemo demo)
        {
            m_demo = std::move(demo);
        }

    private:
        PageTourDemo m_demo; // 演示回调。
    };

    // FindHolder：取目标控件的直接子对象里的演示持有者。
    DemoHolder* FindHolder(const QWidget* target)
    {
        if (target == nullptr)
        {
            return nullptr;
        }
        for (QObject* const child : target->children())
        {
            if (child != nullptr && child->objectName() == QLatin1String(kDemoHolderName))
            {
                return dynamic_cast<DemoHolder*>(child);
            }
        }
        return nullptr;
    }

    // kFocusRows：列组演示的光圈从表头往下多圈的数据行数，让用户看到这组列里的值。
    constexpr int kFocusRows = 6;

    // ColumnPresetDemoState：A/B/C 列组演示在第一次切换前记下的页面状态。
    struct ColumnPresetDemoState
    {
        bool saved = false;                           // 是否已记下引导开始前的状态。
        int selectedIndex = -1;                       // 引导开始前选中的列组；-1 表示自定义列。
        std::vector<std::vector<bool>> hiddenColumns; // 每张表每列引导开始前是否隐藏。
    };

    // ColumnPresetIndex：
    // - 作用：把演示值 “a / b / c”（大小写均可）换成列组下标；
    // - 传出：0、1、2……；不是单个字母时返回 -1。
    int ColumnPresetIndex(const QString& value)
    {
        const QString letter = value.trimmed().toLower(); // 规范化后的演示值。
        if (letter.size() != 1)
        {
            return -1;
        }
        const char16_t code = letter.at(0).unicode(); // 字母的 UTF-16 码。
        if (code < u'a' || code > u'z')
        {
            return -1;
        }
        return static_cast<int>(code - u'a');
    }
}

void RegisterPageTourDemo(QWidget* const target, PageTourDemo demo)
{
    if (target == nullptr)
    {
        return;
    }
    if (DemoHolder* const existing = FindHolder(target))
    {
        existing->replace(std::move(demo));
        return;
    }
    new DemoHolder(target, std::move(demo));
}

const PageTourDemo* FindPageTourDemo(const QWidget* const target)
{
    const DemoHolder* const holder = FindHolder(target); // 演示持有者。
    return holder != nullptr ? &holder->demo() : nullptr;
}

void RegisterColumnPresetTourDemo(
    QWidget* const target,
    const QList<QAbstractButton*>& buttons,
    const QList<QTableView*>& tables,
    std::function<void()> markCustom)
{
    if (target == nullptr || buttons.isEmpty())
    {
        return;
    }

    // 按钮和表格都用 QPointer 保存：页面重建或表格先于目标销毁时，回调只会跳过失效对象。
    auto buttonList = std::make_shared<std::vector<QPointer<QAbstractButton>>>(); // 按 A、B、C 顺序的列组按钮。
    for (QAbstractButton* const button : buttons)
    {
        buttonList->push_back(button);
    }
    auto tableList = std::make_shared<std::vector<QPointer<QTableView>>>(); // 受列组影响的表格。
    for (QTableView* const table : tables)
    {
        tableList->push_back(table);
    }
    auto state = std::make_shared<ColumnPresetDemoState>(); // 引导开始前的页面状态。

    PageTourDemo demo;

    // show：第一次切换前记下当前列组和每列显隐，然后像用户一样按下对应字母按钮。
    demo.show = [buttonList, tableList, state](const QString& value)
    {
        const int index = ColumnPresetIndex(value); // 要演示的列组下标。
        if (index < 0 || index >= static_cast<int>(buttonList->size()))
        {
            return;
        }
        if (!state->saved)
        {
            state->selectedIndex = -1;
            for (int buttonIndex = 0; buttonIndex < static_cast<int>(buttonList->size()); ++buttonIndex)
            {
                const QPointer<QAbstractButton>& button = buttonList->at(static_cast<std::size_t>(buttonIndex));
                if (button && button->isChecked())
                {
                    state->selectedIndex = buttonIndex;
                    break;
                }
            }
            state->hiddenColumns.clear();
            for (const QPointer<QTableView>& table : *tableList)
            {
                std::vector<bool> hidden; // 这张表每列是否隐藏。
                if (table && table->horizontalHeader() != nullptr)
                {
                    const int columnCount = table->horizontalHeader()->count(); // 列数。
                    for (int column = 0; column < columnCount; ++column)
                    {
                        hidden.push_back(table->isColumnHidden(column));
                    }
                }
                state->hiddenColumns.push_back(std::move(hidden));
            }
            state->saved = true;
        }
        QAbstractButton* const button = buttonList->at(static_cast<std::size_t>(index)).data(); // 要按下的列组按钮。
        if (button != nullptr && button->isEnabled())
        {
            button->click();
        }
    };

    // restore：原来选中某个列组就重新按下它；随后逐列还原显隐，原来是自定义列时把按钮改回无选中。
    demo.restore = [buttonList, tableList, state, markCustom]()
    {
        if (!state->saved)
        {
            return;
        }
        if (state->selectedIndex >= 0 && state->selectedIndex < static_cast<int>(buttonList->size()))
        {
            QAbstractButton* const button = buttonList->at(static_cast<std::size_t>(state->selectedIndex)).data(); // 原来选中的按钮。
            if (button != nullptr && button->isEnabled())
            {
                button->click();
            }
        }
        for (std::size_t tableIndex = 0; tableIndex < tableList->size() && tableIndex < state->hiddenColumns.size(); ++tableIndex)
        {
            QTableView* const table = tableList->at(tableIndex).data(); // 要还原的表格。
            const std::vector<bool>& hidden = state->hiddenColumns[tableIndex]; // 这张表记下的显隐。
            // 引导期间列数变了（例如重新载入了数据）就不还原这张表，避免把新列错配到旧状态上。
            if (table == nullptr || table->horizontalHeader() == nullptr
                || table->horizontalHeader()->count() != static_cast<int>(hidden.size()))
            {
                continue;
            }
            for (int column = 0; column < static_cast<int>(hidden.size()); ++column)
            {
                table->setColumnHidden(column, hidden[static_cast<std::size_t>(column)]);
            }
        }
        if (state->selectedIndex < 0)
        {
            if (markCustom)
            {
                markCustom();
            }
            else
            {
                for (const QPointer<QAbstractButton>& button : *buttonList)
                {
                    if (button)
                    {
                        SetSegmentedButtonSelected(button, false);
                    }
                }
            }
        }
        state->saved = false;
        state->selectedIndex = -1;
        state->hiddenColumns.clear();
    };

    // area：光圈只圈当前可见表格里正在显示的列（表头 + 前几行数据），不再把字母按钮和整条表头合成一个大框
    //（按钮离表格远时会把中间的工具栏、状态栏全罩进去，看不出变的是哪几列）。
    demo.area = [buttonList, tableList](QWidget* host) -> QRect
    {
        for (const QPointer<QTableView>& table : *tableList)
        {
            if (!table || !table->isVisible() || table->horizontalHeader() == nullptr)
            {
                continue;
            }
            QHeaderView* const header = table->horizontalHeader(); // 水平表头。
            const QRect headerRect = spotlight::WidgetRectInHost(header, host); // 表头在宿主里的位置。
            if (headerRect.isEmpty())
            {
                continue;
            }
            // 正在显示的列在表头可视区里的横向范围；列没铺满表格时只圈到最后一列。
            int left = header->width(); // 可见范围左端。
            int right = 0; // 可见范围右端。
            for (int column = 0; column < header->count(); ++column)
            {
                if (table->isColumnHidden(column))
                {
                    continue;
                }
                const int x = header->sectionViewportPosition(column); // 该列左端。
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
            // 往下带前几行数据，不超过表格可视区。
            const QRect viewportRect = spotlight::WidgetRectInHost(table->viewport(), host); // 数据区。
            const int rowHeight = table->verticalHeader() != nullptr ? table->verticalHeader()->defaultSectionSize() : 24; // 行高。
            const int rowsHeight = viewportRect.isEmpty() ? 0 : (std::min)(viewportRect.height(), rowHeight * kFocusRows); // 数据行高度。
            return QRect(headerRect.left() + left, headerRect.top(), right - left, headerRect.height() + rowsHeight);
        }
        // 没有可见表格时退回圈住字母按钮。
        QRect area; // 按钮范围。
        for (const QPointer<QAbstractButton>& button : *buttonList)
        {
            if (button && button->isVisible())
            {
                area = area.united(spotlight::WidgetRectInHost(button, host));
            }
        }
        return area;
    };

    RegisterPageTourDemo(target, std::move(demo));
}

void SplitPageTourTarget(const QString& target, QString* const name, QString* const value)
{
    const qsizetype hash = target.indexOf(QLatin1Char('#')); // 分隔符位置。
    if (name != nullptr)
    {
        *name = hash < 0 ? target : target.left(hash);
    }
    if (value != nullptr)
    {
        *value = hash < 0 ? QString() : target.mid(hash + 1);
    }
}
}
