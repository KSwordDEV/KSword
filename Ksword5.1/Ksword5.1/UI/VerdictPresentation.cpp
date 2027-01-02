#include "VerdictPresentation.h"

#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QAbstractItemModel>
#include <QApplication>
#include <QFontMetrics>
#include <QHeaderView>
#include <QHelpEvent>
#include <QIcon>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QPolygonF>
#include <QStyle>
#include <QTableView>
#include <QTextDocument>
#include <QToolTip>

#include <algorithm>
#include <limits>

namespace ks::ui
{
    namespace
    {
        // 判定文字的水平内边距：与普通单元格文本对齐。
        constexpr int kVerdictTextPadding = 4;
        // 高危/可疑整行淡底色的透明度：只做区分，不影响文字对比度。
        constexpr int kVerdictRowTintAlpha = 30;
    }

    bool IsAttentionVerdict(const VerdictLevel level)
    {
        // 只有可疑与高危计入“需要关注”；提示（如无签名）、可信、无法检查、未检查都不计入。
        return level == VerdictLevel::Suspicious
            || level == VerdictLevel::Danger;
    }

    int VerdictSeverityRank(const VerdictLevel level)
    {
        // 枚举本身已按严重度递增排列，直接取整数值作为排序键。
        return static_cast<int>(level);
    }

    StatusRole VerdictStatusRole(const VerdictLevel level)
    {
        // 逐级映射到全局语义状态色；Trusted 用 Success，Notice 用 Info，
        // 避免把“提示”染成警告色造成过度紧张。
        switch (level)
        {
        case VerdictLevel::Danger:
            return StatusRole::Error;
        case VerdictLevel::Suspicious:
            return StatusRole::Warning;
        case VerdictLevel::Notice:
            return StatusRole::Info;
        case VerdictLevel::Trusted:
            return StatusRole::Success;
        case VerdictLevel::Unverifiable:
        case VerdictLevel::NotChecked:
        default:
            return StatusRole::Idle;
        }
    }

    QColor VerdictColor(const VerdictLevel level)
    {
        // 绘制路径只能用静态 QColor 访问器（*Color()），不能用 palette(...) 动态 token。
        switch (level)
        {
        case VerdictLevel::Danger:
            return KswordTheme::ErrorColor();
        case VerdictLevel::Suspicious:
            return KswordTheme::WarningColor();
        case VerdictLevel::Notice:
            return KswordTheme::InfoColor();
        case VerdictLevel::Trusted:
            return KswordTheme::SuccessColor();
        case VerdictLevel::Unverifiable:
        case VerdictLevel::NotChecked:
        default:
            return KswordTheme::TextSecondaryColor();
        }
    }

    QColor VerdictTextColor(const VerdictLevel level)
    {
        // 只有高危与可疑用醒目色；提示、可信、未检查都用次要文字色，避免整列花花绿绿。
        switch (level)
        {
        case VerdictLevel::Danger:
            return KswordTheme::ErrorColor();
        case VerdictLevel::Suspicious:
            return KswordTheme::WarningColor();
        default:
            return KswordTheme::TextSecondaryColor();
        }
    }

    QColor VerdictRowTint(const VerdictLevel level)
    {
        // 高危/可疑返回半透明判定色作整行底色；其它等级返回无效颜色，调用方据此清除底色。
        if (level != VerdictLevel::Danger && level != VerdictLevel::Suspicious)
        {
            return QColor();
        }
        QColor tint = VerdictColor(level);
        tint.setAlpha(kVerdictRowTintAlpha);
        return tint;
    }

    VerdictLevel VerdictLevelFromVariant(const QVariant& value)
    {
        // 模型未提供或给了越界整数时，统一视为“未检查”。
        bool converted = false;
        const int rawLevel = value.toInt(&converted);
        if (!converted
            || rawLevel < static_cast<int>(VerdictLevel::NotChecked)
            || rawLevel > static_cast<int>(VerdictLevel::Danger))
        {
            return VerdictLevel::NotChecked;
        }
        return static_cast<VerdictLevel>(rawLevel);
    }

    QString HiddenVerdictText()
    {
        // 源串词条“隐藏”的英文是按钮动词 Hide，名词用法改走语境词条 verdict.hidden（英文 Hidden）。
        // 中文界面下语境词条直接返回源串“隐藏”；词条键与源串写在调用处，语言包审计据此核对词条存在。
        return ks::i18n::contextText(QStringLiteral("verdict.hidden"), QStringLiteral("隐藏"));
    }

    QString HiddenVerdictSourceText()
    {
        // 与 HiddenVerdictText 中的源串保持一致。
        return QStringLiteral("隐藏");
    }

    QString HiddenVerdictContextKey()
    {
        // 与 HiddenVerdictText 中的词条键保持一致。
        return QStringLiteral("verdict.hidden");
    }

    QSize VerdictBadgeSizeHint(const QString& text, const QFont& font)
    {
        // 宽度 = 文本宽度 + 两侧内边距；高度与普通文本行一致。
        const QFontMetrics metrics(font);
        const int width = metrics.horizontalAdvance(text) + kVerdictTextPadding * 2;
        const int height = metrics.height() + 4;
        return QSize(width, height);
    }

    void PaintVerdictMarker(QPainter* painter, const QRect& cellRect, const VerdictLevel level)
    {
        // 可信与待检查不画：整列大部分行都是这两种，留空才能让需要留意的行一眼看出来。
        if (painter == nullptr || !cellRect.isValid()
            || level == VerdictLevel::Trusted || level == VerdictLevel::NotChecked)
        {
            return;
        }

        // markerRect：10px 见方的图标区域，画在单元格正中。
        constexpr qreal kMarkerSize = 10.0;
        const QPointF center = QRectF(cellRect).center(); // 单元格中心。
        const QRectF markerRect(center.x() - kMarkerSize / 2.0, center.y() - kMarkerSize / 2.0,
            kMarkerSize, kMarkerSize);
        const QColor color = VerdictColor(level); // 判定等级对应的主题色。

        painter->save();
        painter->setRenderHint(QPainter::Antialiasing, true);
        switch (level)
        {
        case VerdictLevel::Danger:
        {
            // 高危：实心菱形。
            QPolygonF diamond; // 菱形四个顶点。
            diamond << QPointF(center.x(), markerRect.top())
                    << QPointF(markerRect.right(), center.y())
                    << QPointF(center.x(), markerRect.bottom())
                    << QPointF(markerRect.left(), center.y());
            painter->setPen(Qt::NoPen);
            painter->setBrush(color);
            painter->drawPolygon(diamond);
            break;
        }
        case VerdictLevel::Suspicious:
            // 可疑：实心圆点。
            painter->setPen(Qt::NoPen);
            painter->setBrush(color);
            painter->drawEllipse(markerRect.adjusted(1.0, 1.0, -1.0, -1.0));
            break;
        case VerdictLevel::Notice:
            // 提示：空心圆环。
            painter->setPen(QPen(color, 2.0));
            painter->setBrush(Qt::NoBrush);
            painter->drawEllipse(markerRect.adjusted(1.5, 1.5, -1.5, -1.5));
            break;
        case VerdictLevel::Unverifiable:
        default:
            // 无法检查：灰色短横。
            painter->setPen(QPen(color, 2.0, Qt::SolidLine, Qt::RoundCap));
            painter->drawLine(QPointF(markerRect.left() + 1.0, center.y()),
                QPointF(markerRect.right() - 1.0, center.y()));
            break;
        }
        painter->restore();
    }

    void PaintVerdictBadge(QPainter* painter, const QRect& cellRect, const VerdictLevel level,
        const QString& text, const QFont& font)
    {
        if (painter == nullptr || !cellRect.isValid())
        {
            return;
        }

        if (text.isEmpty())
        {
            return;
        }

        // 朴素写法：只画着色文字，不画边框和底块；超出单元格时截断加省略号。
        painter->save();
        painter->setFont(font);
        const QFontMetrics metrics(font);
        const QRect textRect = cellRect.adjusted(kVerdictTextPadding, 0, -kVerdictTextPadding, 0);
        const QString shownText = metrics.elidedText(text, Qt::ElideRight, std::max(0, textRect.width()));
        painter->setPen(VerdictTextColor(level));
        painter->drawText(textRect, Qt::AlignLeft | Qt::AlignVCenter, shownText);
        painter->restore();
    }

    VerdictTableItem::VerdictTableItem()
        : QTableWidgetItem()
    {
        // 空单元格：判定文字与数据角色由页面随后设置。
    }

    VerdictTableItem::VerdictTableItem(const QString& verdictText)
        : QTableWidgetItem(verdictText)
    {
        // 文字单元格：判定等级与排序键由页面随后通过 setData 设置。
    }

    QTableWidgetItem* VerdictTableItem::clone() const
    {
        // 复制全部数据角色（文字、判定等级、排序键、底色等），类型保持 VerdictTableItem。
        return new VerdictTableItem(*this);
    }

    bool VerdictTableItem::operator<(const QTableWidgetItem& other) const
    {
        // 读取两侧排序键；没有设置或不是整数时 toInt 会把转换标志置为 false。
        bool leftConverted = false;
        bool rightConverted = false;
        const int leftRank = data(kVerdictSortRole).toInt(&leftConverted);
        const int rightRank = other.data(kVerdictSortRole).toInt(&rightConverted);
        if (!leftConverted || !rightConverted)
        {
            // 任一侧缺少排序键：退回默认的显示文字比较。
            return QTableWidgetItem::operator<(other);
        }

        // 严重度不同：按严重度升序比较，表头降序时高危排在最前。
        if (leftRank != rightRank)
        {
            return leftRank < rightRank;
        }

        // 严重度相同：按显示文字比较，让同一判定的行排在一起。
        return QTableWidgetItem::operator<(other);
    }

    VerdictBadgeDelegate::VerdictBadgeDelegate(QTableView* tableView, const VerdictBadgeStyle style)
        : QStyledItemDelegate(tableView)
        , m_tableView(tableView)
        , m_style(style)
    {
    }

    void VerdictBadgeDelegate::paint(QPainter* painter, const QStyleOptionViewItem& option,
        const QModelIndex& index) const
    {
        const QVariant levelData = index.data(kVerdictLevelRole);
        if (!levelData.isValid())
        {
            // 没有判定角色的单元格按普通文本绘制，避免误画空徽章。
            QStyledItemDelegate::paint(painter, option, index);
            return;
        }

        // 与全局表格委托一致：先清掉选中/焦点态绘制底色，保留交替行色与模型背景。
        QStyleOptionViewItem itemOption(option);
        initStyleOption(&itemOption, index);
        const bool rowSelected = (option.state & QStyle::State_Selected) != 0;
        itemOption.state &= ~QStyle::State_Selected;
        itemOption.state &= ~QStyle::State_HasFocus;
        itemOption.text.clear();
        itemOption.icon = QIcon();
        const QWidget* widget = option.widget;
        QStyle* style = widget != nullptr ? widget->style() : QApplication::style();
        style->drawControl(QStyle::CE_ItemViewItem, &itemOption, painter, widget);

        // 判定文字画在单元格内容区，与其他列文本对齐；Marker 样式只在单元格中央画小图标。
        const QRect contentRect = option.rect;
        if (m_style == VerdictBadgeStyle::Marker)
        {
            PaintVerdictMarker(painter, contentRect, VerdictLevelFromVariant(levelData));
        }
        else
        {
            PaintVerdictBadge(painter, contentRect, VerdictLevelFromVariant(levelData),
                index.data(Qt::DisplayRole).toString(), option.font);
        }

        if (rowSelected)
        {
            drawRowSelectionOutline(painter, option, index);
        }
    }

    QSize VerdictBadgeDelegate::sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const
    {
        // 基类尺寸与徽章尺寸取较大者，保证列宽自适应时徽章不被裁切。
        const QSize baseSize = QStyledItemDelegate::sizeHint(option, index);
        if (!index.data(kVerdictLevelRole).isValid())
        {
            return baseSize;
        }
        if (m_style == VerdictBadgeStyle::Marker)
        {
            // 小图标列只需要放下 10px 图标和两侧留白；判定文字不参与列宽。
            return QSize(22, baseSize.height());
        }
        const QSize badgeSize = VerdictBadgeSizeHint(index.data(Qt::DisplayRole).toString(), option.font);
        return QSize(std::max(baseSize.width(), badgeSize.width() + 8),
            std::max(baseSize.height(), badgeSize.height()));
    }

    bool VerdictBadgeDelegate::helpEvent(QHelpEvent* event, QAbstractItemView* view,
        const QStyleOptionViewItem& option, const QModelIndex& index)
    {
        // 只接管 Marker 样式的悬停提示；文字样式沿用单元格自己的提示。
        if (m_style != VerdictBadgeStyle::Marker || event == nullptr
            || event->type() != QEvent::ToolTip || !index.data(kVerdictLevelRole).isValid())
        {
            return QStyledItemDelegate::helpEvent(event, view, option, index);
        }

        // tipText：判定文字在前，原因在后；原因是富文本时换行拼接，避免破坏原有格式。
        const QString verdictText = index.data(Qt::DisplayRole).toString().trimmed(); // 判定短文字。
        const QString reasonText = index.data(Qt::ToolTipRole).toString().trimmed();  // 判定原因。
        QString tipText = verdictText;
        if (!reasonText.isEmpty() && reasonText != verdictText)
        {
            if (verdictText.isEmpty())
            {
                tipText = reasonText;
            }
            else if (Qt::mightBeRichText(reasonText))
            {
                tipText = verdictText.toHtmlEscaped() + QStringLiteral("<br/>") + reasonText;
            }
            else
            {
                tipText = verdictText + QStringLiteral(" — ") + reasonText;
            }
        }
        if (tipText.isEmpty())
        {
            QToolTip::hideText();
            event->ignore();
            return true;
        }
        QToolTip::showText(event->globalPos(), tipText, view);
        return true;
    }

    void UseVerdictMarkerColumn(QTableView* const table, const int column)
    {
        if (table == nullptr || column < 0)
        {
            return;
        }

        // 新委托随表格销毁；原来这一列的委托保留为表格子对象，页面若还持有指针也不会悬空。
        table->setItemDelegateForColumn(column, new VerdictBadgeDelegate(table, VerdictBadgeStyle::Marker));

        // 列宽：够放下表头文字即可，判定文字已经移到悬停提示里。
        QHeaderView* const header = table->horizontalHeader(); // 水平表头。
        if (header == nullptr || column >= header->count())
        {
            return;
        }
        const QString headerText = table->model() != nullptr
            ? table->model()->headerData(column, Qt::Horizontal, Qt::DisplayRole).toString()
            : QString(); // 表头文字。
        const int width = std::max(28, header->fontMetrics().horizontalAdvance(headerText) + 20); // 窄列宽度。
        header->setSectionResizeMode(column, QHeaderView::Fixed);
        header->resizeSection(column, width);
    }

    void VerdictBadgeDelegate::drawRowSelectionOutline(QPainter* painter, const QStyleOptionViewItem& option,
        const QModelIndex& index) const
    {
        if (painter == nullptr || m_tableView == nullptr || !index.isValid())
        {
            return;
        }
        QHeaderView* headerView = m_tableView->horizontalHeader();
        const QAbstractItemModel* model = index.model();
        if (headerView == nullptr || model == nullptr)
        {
            return;
        }

        // 找出首/末可见列的视觉序号，用于决定是否画左右竖边。
        int firstVisibleVisualIndex = std::numeric_limits<int>::max();
        int lastVisibleVisualIndex = std::numeric_limits<int>::min();
        const int columnCount = model->columnCount(index.parent());
        for (int columnIndex = 0; columnIndex < columnCount; ++columnIndex)
        {
            if (m_tableView->isColumnHidden(columnIndex))
            {
                continue;
            }
            const int visualIndex = headerView->visualIndex(columnIndex);
            if (visualIndex < 0)
            {
                continue;
            }
            firstVisibleVisualIndex = std::min(firstVisibleVisualIndex, visualIndex);
            lastVisibleVisualIndex = std::max(lastVisibleVisualIndex, visualIndex);
        }
        const int currentVisualIndex = headerView->visualIndex(index.column());
        if (currentVisualIndex < 0
            || firstVisibleVisualIndex == std::numeric_limits<int>::max()
            || lastVisibleVisualIndex == std::numeric_limits<int>::min())
        {
            return;
        }

        const QRect borderRect = option.rect.adjusted(0, 1, -1, -2);
        if (!borderRect.isValid())
        {
            return;
        }

        // 线宽与颜色和全局表格委托保持一致。
        painter->save();
        painter->setRenderHint(QPainter::Antialiasing, false);
        painter->setBrush(Qt::NoBrush);
        painter->setPen(QPen(KswordTheme::PrimaryBlueColor, 3.0));
        painter->drawLine(borderRect.topLeft(), borderRect.topRight());
        painter->drawLine(borderRect.bottomLeft(), borderRect.bottomRight());
        if (currentVisualIndex == firstVisibleVisualIndex)
        {
            painter->drawLine(borderRect.topLeft(), borderRect.bottomLeft());
        }
        if (currentVisualIndex == lastVisibleVisualIndex)
        {
            painter->drawLine(borderRect.topRight(), borderRect.bottomRight());
        }
        painter->restore();
    }

    // ============================================================
    // 以下为列表骨架铺开时追加的通用接口：全部是纯函数，不读主题、不读语言，
    // KernelResultTable 的行工厂与计数可以在工作线程调用。
    // ============================================================

    QString VerdictLevelSourceText(const VerdictLevel level)
    {
        // 输入：判定等级。
        // 处理：映射成通用判定短文字的中文源串（六个词条在语言包中都已存在），不在这里翻译。
        // 返回：中文源串；界面线程用 ks::i18n::sourceText 翻译，KernelDock 工作线程用 resultTexts 翻译。
        switch (level)
        {
        case VerdictLevel::Danger:
            return QStringLiteral("高危");
        case VerdictLevel::Suspicious:
            return QStringLiteral("可疑");
        case VerdictLevel::Notice:
            return QStringLiteral("提示");
        case VerdictLevel::Trusted:
            return QStringLiteral("可信");
        case VerdictLevel::Unverifiable:
            return QStringLiteral("无法检查");
        case VerdictLevel::NotChecked:
        default:
            return QStringLiteral("待检查");
        }
    }

    VerdictTableItem* MakeVerdictTableItem(const VerdictLevel level, const QString& text, const QString& toolTip)
    {
        // 输入：判定等级、已翻译的判定短文字与可选悬停说明。
        // 处理：新建只读判定单元格，写入显示文字、判定等级与严重度排序键；不碰主题与语言。
        // 返回：新分配的单元格，所有权交给调用方。
        auto* const item = new VerdictTableItem(text); // item：新建的判定单元格。
        item->setFlags(item->flags() & ~Qt::ItemIsEditable);
        item->setData(kVerdictLevelRole, static_cast<int>(level));
        item->setData(kVerdictSortRole, VerdictSeverityRank(level));

        // 悬停说明只在非空时写入，避免给每个单元格挂一个空的提示角色。
        if (!toolTip.isEmpty())
        {
            item->setToolTip(toolTip);
        }
        return item;
    }

    VerdictLevel VerdictLevelOfCell(const QTableWidgetItem* const cell)
    {
        // 输入：判定单元格（可为空）。
        // 处理：读取 kVerdictLevelRole；单元格为空、没有该角色或值越界时统一视为“未检查”。
        // 返回：判定等级。
        if (cell == nullptr)
        {
            return VerdictLevel::NotChecked;
        }
        return VerdictLevelFromVariant(cell->data(kVerdictLevelRole));
    }

    VerdictCellFilter MakeAllVerdictCellFilter()
    {
        // 输入：无。处理：谓词留空，表示接受全部行。返回：id 为 "all" 的筛选。
        VerdictCellFilter filter;                          // filter：要返回的“全部”筛选。
        filter.id = QString::fromLatin1(kVerdictFilterAll);
        return filter;
    }

    VerdictCellFilter MakeAttentionVerdictCellFilter()
    {
        // 输入：无。
        // 处理：谓词按 IsAttentionVerdict 判断（只有可疑与高危计入），与首页及其它列表页同一条规则。
        // 返回：id 为 "attention" 的筛选；谓词不捕获任何状态，可在工作线程调用。
        VerdictCellFilter filter; // filter：要返回的“需关注”筛选。
        filter.id = QString::fromLatin1(kVerdictFilterAttention);
        filter.accepts = [](const QTableWidgetItem* verdictCell)
        {
            return IsAttentionVerdict(VerdictLevelOfCell(verdictCell));
        };
        return filter;
    }

    VerdictCellFilter MakeLevelVerdictCellFilter(const QString& id, const VerdictLevel level)
    {
        // 输入：筛选 id 与要接受的判定等级。
        // 处理：谓词按值捕获等级，只接受判定单元格等级恰好相同的行。
        // 返回：对应的筛选；谓词是纯函数，可在工作线程调用。
        VerdictCellFilter filter; // filter：要返回的单一等级筛选。
        filter.id = id;
        filter.accepts = [level](const QTableWidgetItem* verdictCell)
        {
            return VerdictLevelOfCell(verdictCell) == level;
        };
        return filter;
    }

    const VerdictCellFilter* FindVerdictCellFilter(const QVector<VerdictCellFilter>& filters, const QString& id)
    {
        // 输入：页面的全部筛选与要查找的 id。
        // 处理：按顺序比较 id；遍历常量容器不会触发隐式共享的深拷贝，返回的指针指向容器内部元素。
        // 返回：找到的筛选；找不到时返回 nullptr，调用方按“全部”处理。
        for (const VerdictCellFilter& filter : filters)
        {
            if (filter.id == id)
            {
                return &filter;
            }
        }
        return nullptr;
    }
}
