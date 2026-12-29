#include "VerdictPresentation.h"

#include "../theme.h"

#include <QAbstractItemModel>
#include <QApplication>
#include <QFontMetrics>
#include <QHeaderView>
#include <QIcon>
#include <QPainter>
#include <QPainterPath>
#include <QPen>
#include <QStyle>
#include <QTableView>

#include <algorithm>
#include <limits>

namespace ks::ui
{
    namespace
    {
        // 徽章几何常量：水平内边距、最小高度与圆角半径，所有页面一致。
        constexpr int kBadgeHorizontalPadding = 8;
        constexpr int kBadgeVerticalMargin = 3;
        constexpr int kBadgeMinimumHeight = 18;
        constexpr qreal kBadgeRadius = 9.0;
        // 无文本时绘制的小圆点直径。
        constexpr int kBadgeDotDiameter = 8;
        // 徽章底色透明度：只做淡色衬底，文字仍按判定色绘制，保证对比度。
        constexpr int kBadgeFillAlpha = 38;
    }

    bool IsAttentionVerdict(const VerdictLevel level)
    {
        // Notice 起算“需要关注”；NotChecked/Unverifiable/Trusted 不计入。
        return level == VerdictLevel::Notice
            || level == VerdictLevel::Suspicious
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

    QSize VerdictBadgeSizeHint(const QString& text, const QFont& font)
    {
        // 宽度 = 文本宽度 + 两侧内边距；高度至少 18px，并随字体放大。
        const QFontMetrics metrics(font);
        const int textWidth = text.isEmpty() ? kBadgeDotDiameter : metrics.horizontalAdvance(text);
        const int width = textWidth + kBadgeHorizontalPadding * 2;
        const int height = std::max(kBadgeMinimumHeight, metrics.height() + 2) + kBadgeVerticalMargin * 2;
        return QSize(width, height);
    }

    void PaintVerdictBadge(QPainter* painter, const QRect& cellRect, const VerdictLevel level,
        const QString& text, const QFont& font)
    {
        if (painter == nullptr || !cellRect.isValid())
        {
            return;
        }

        // accent：本次判定的主色；fill：淡色衬底，只作区分不承担对比度。
        const QColor accent = VerdictColor(level);
        QColor fill = accent;
        fill.setAlpha(kBadgeFillAlpha);

        painter->save();
        painter->setRenderHint(QPainter::Antialiasing, true);
        painter->setFont(font);

        const QFontMetrics metrics(font);
        if (text.isEmpty())
        {
            // 没有文本时只画一个居左的小圆点，仍能一眼看出等级。
            const int diameter = kBadgeDotDiameter;
            const QRect dotRect(cellRect.left() + kBadgeHorizontalPadding,
                cellRect.center().y() - diameter / 2, diameter, diameter);
            painter->setPen(Qt::NoPen);
            painter->setBrush(accent);
            painter->drawEllipse(dotRect);
            painter->restore();
            return;
        }

        // 徽章按文本宽度收紧，超出单元格时截断并加省略号。
        const int availableWidth = std::max(0, cellRect.width() - 4);
        const int maximumTextWidth = std::max(0, availableWidth - kBadgeHorizontalPadding * 2);
        const QString shownText = metrics.elidedText(text, Qt::ElideRight, maximumTextWidth);
        const int badgeWidth = std::min(availableWidth,
            metrics.horizontalAdvance(shownText) + kBadgeHorizontalPadding * 2);
        const int badgeHeight = std::min(cellRect.height() - 2,
            std::max(kBadgeMinimumHeight, metrics.height() + 2));
        const QRect badgeRect(cellRect.left() + 2,
            cellRect.center().y() - badgeHeight / 2 + 1, badgeWidth, badgeHeight);

        QPainterPath path;
        path.addRoundedRect(QRectF(badgeRect).adjusted(0.5, 0.5, -0.5, -0.5), kBadgeRadius, kBadgeRadius);
        painter->setPen(QPen(accent, 1.0));
        painter->setBrush(fill);
        painter->drawPath(path);

        painter->setPen(accent);
        painter->drawText(badgeRect, Qt::AlignCenter, shownText);
        painter->restore();
    }

    VerdictBadgeDelegate::VerdictBadgeDelegate(QTableView* tableView)
        : QStyledItemDelegate(tableView)
        , m_tableView(tableView)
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

        // 徽章画在单元格内容区，左右各留 4px 与其他列文本对齐。
        const QRect contentRect = option.rect.adjusted(4, 0, -4, 0);
        PaintVerdictBadge(painter, contentRect, VerdictLevelFromVariant(levelData),
            index.data(Qt::DisplayRole).toString(), option.font);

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
        const QSize badgeSize = VerdictBadgeSizeHint(index.data(Qt::DisplayRole).toString(), option.font);
        return QSize(std::max(baseSize.width(), badgeSize.width() + 8),
            std::max(baseSize.height(), badgeSize.height()));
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
}
