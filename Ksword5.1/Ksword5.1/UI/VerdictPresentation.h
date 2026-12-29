#pragma once

// ============================================================
// VerdictPresentation.h
// 作用：
// 1) 给首页体检与各列表页提供同一套“判定等级”，取代各页自带的
//    StatusRole / FieldNode::Status / integrity::Tier / StartupRiskLevel 混用；
// 2) 提供判定徽章的绘制函数与表格列委托，让“可信 / 可疑 / 无签名”等
//    短判定在所有页面长得一样；
// 3) 只负责呈现：判定由页面按自己的数据算出，组件不推断业务含义。
// ============================================================

#include "ThemeStatusRole.h"

#include <QColor>
#include <QFont>
#include <QPointer>
#include <QRect>
#include <QSize>
#include <QString>
#include <QStyledItemDelegate>
#include <QVariant>

class QPainter;
class QTableView;

namespace ks::ui
{
    // VerdictLevel 作用：判定等级，数值越大越需要关注。
    // - NotChecked：还没检查（待检查、尚未采集）；
    // - Unverifiable：检查了但无法得出结论（权限受限、路径缺失、查询失败）；
    // - Trusted：可信、正常；
    // - Notice：值得留意但不一定有问题（无签名、测试签名已开启）；
    // - Suspicious：可疑，需要人工确认；
    // - Danger：高危，强烈建议处理（隐藏对象、隐藏钩子等）。
    enum class VerdictLevel : int
    {
        NotChecked = 0,
        Unverifiable,
        Trusted,
        Notice,
        Suspicious,
        Danger
    };

    // kVerdictLevelRole 作用：模型用这个数据角色提供判定等级（int）。
    // 判定短文本仍走 DisplayRole，原因走 ToolTipRole，排序走 kVerdictSortRole。
    inline constexpr int kVerdictLevelRole = Qt::UserRole + 4090;

    // kVerdictSortRole 作用：按严重度排序时使用的整数键（Danger 最大）。
    inline constexpr int kVerdictSortRole = Qt::UserRole + 4091;

    // IsAttentionVerdict 作用：判断该等级是否计入“需要关注”。
    // 入参 level：判定等级；返回 true 表示 Notice/Suspicious/Danger。
    bool IsAttentionVerdict(VerdictLevel level);

    // VerdictSeverityRank 作用：返回用于排序的严重度整数，Danger 最大、NotChecked 最小。
    int VerdictSeverityRank(VerdictLevel level);

    // VerdictStatusRole 作用：把判定等级映射成全局语义状态色，供 QLabel 使用 ApplyStatusRole。
    StatusRole VerdictStatusRole(VerdictLevel level);

    // VerdictColor 作用：返回徽章前景/描边使用的颜色。
    // 注意：这是绘制路径，必须在绘制时调用（取当前主题的静态颜色），不要缓存到成员里。
    QColor VerdictColor(VerdictLevel level);

    // VerdictTextColor 作用：判定文字颜色；高危红、可疑橙，其余用次要文字色。绘制时调用，不要缓存。
    QColor VerdictTextColor(VerdictLevel level);

    // VerdictRowTint 作用：高危/可疑行的整行淡底色；其它等级返回无效 QColor，表示不着底色。
    // 调用方式：页面给该行所有单元格设置 Qt::BackgroundRole；主题切换后需重新设置。
    QColor VerdictRowTint(VerdictLevel level);

    // VerdictLevelFromVariant 作用：从模型数据读取判定等级，非法值回退 NotChecked。
    VerdictLevel VerdictLevelFromVariant(const QVariant& value);

    // PaintVerdictBadge 作用：在单元格矩形内以着色文字绘制判定（不画边框和底块）。
    // 入参 painter：目标画笔；cellRect：单元格矩形；level：判定等级；text：判定短文本；
    // 入参 font：单元格字体。
    // 调用方式：列委托或页面自有委托在 paint 中直接调用；文本为空时不绘制。
    void PaintVerdictBadge(QPainter* painter, const QRect& cellRect, VerdictLevel level,
        const QString& text, const QFont& font);

    // VerdictBadgeSizeHint 作用：返回判定文字需要的最小尺寸，供委托 sizeHint 使用。
    QSize VerdictBadgeSizeHint(const QString& text, const QFont& font);

    // ============================================================
    // VerdictBadgeDelegate
    // 作用：把某一列的单元格画成着色的判定文字。
    // 调用方式：table->setItemDelegateForColumn(column, new VerdictBadgeDelegate(table));
    // 说明：保留全局表格选中风格（不铺系统高亮，画整行主题色边框），
    //      模型需要在该列提供 kVerdictLevelRole；没有该角色的单元格按普通文本绘制。
    // ============================================================
    class VerdictBadgeDelegate final : public QStyledItemDelegate
    {
    public:
        explicit VerdictBadgeDelegate(QTableView* tableView);

        void paint(QPainter* painter, const QStyleOptionViewItem& option,
            const QModelIndex& index) const override;
        QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override;

    private:
        // drawRowSelectionOutline 作用：与全局表格委托一致地绘制 3px 主题色选中边框。
        void drawRowSelectionOutline(QPainter* painter, const QStyleOptionViewItem& option,
            const QModelIndex& index) const;

        QPointer<QTableView> m_tableView; // 所属表格：用于判断首/末可见列，绘制整行边框。
    };
}
