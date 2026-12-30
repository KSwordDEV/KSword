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
#include <QTableWidgetItem>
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
    // 这是首页体检与各列表页“需关注”计数、筛选共用的唯一规则。
    // 入参 level：判定等级；返回 true 只表示 Suspicious 或 Danger。
    // Notice（如无签名）、Trusted、Unverifiable、NotChecked 都返回 false。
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

    // HiddenVerdictText 作用：返回“隐藏”作判定名、筛选名、计数标签（名词）时的当前语言文字。
    // 中文显示“隐藏”，英文显示 Hidden；按钮、菜单上的动词“隐藏”（英文 Hide）不要调用这个函数。
    // 调用方式：只能在界面线程调用；返回当前语言文字，语言切换后需要重新调用。
    QString HiddenVerdictText();

    // HiddenVerdictSourceText 作用：返回“隐藏”判定名的中文源串。
    // 调用方式：与 HiddenVerdictContextKey 成对交给需要自行重新翻译的控件（如筛选条的标题源串）。
    QString HiddenVerdictSourceText();

    // HiddenVerdictContextKey 作用：返回“隐藏”判定名的语境词条键（verdict.hidden）。
    // ks::i18n::contextText(本函数返回值, HiddenVerdictSourceText()) 与 HiddenVerdictText() 结果相同。
    QString HiddenVerdictContextKey();

    // PaintVerdictBadge 作用：在单元格矩形内以着色文字绘制判定（不画边框和底块）。
    // 入参 painter：目标画笔；cellRect：单元格矩形；level：判定等级；text：判定短文本；
    // 入参 font：单元格字体。
    // 调用方式：列委托或页面自有委托在 paint 中直接调用；文本为空时不绘制。
    void PaintVerdictBadge(QPainter* painter, const QRect& cellRect, VerdictLevel level,
        const QString& text, const QFont& font);

    // VerdictBadgeSizeHint 作用：返回判定文字需要的最小尺寸，供委托 sizeHint 使用。
    QSize VerdictBadgeSizeHint(const QString& text, const QFont& font);

    // ============================================================
    // VerdictTableItem
    // 作用：判定列的表格单元格；点击表头排序时按严重度比较，而不是按判定文字的字典序。
    // 调用方式：
    //   auto* item = new VerdictTableItem(verdictText);
    //   item->setData(kVerdictLevelRole, static_cast<int>(level));
    //   item->setData(kVerdictSortRole, VerdictSeverityRank(level));
    //   table->setItem(row, column, item);
    // 规则：
    // - 两侧都有整数 kVerdictSortRole 时按它比较，数值越大越严重；
    // - 严重度相同时按显示文字比较，让同一判定的行排在一起；
    // - 任一侧没有排序键时退回 QTableWidgetItem 的默认比较。
    // ============================================================
    class VerdictTableItem final : public QTableWidgetItem
    {
    public:
        // 默认构造：文字为空的单元格，类型沿用 QTableWidgetItem::Type。
        VerdictTableItem();

        // 文字构造：入参 verdictText 为已翻译的判定短文字。
        explicit VerdictTableItem(const QString& verdictText);

        // clone 作用：表格按原型复制单元格时保留本类型，排序规则随之保留。
        // 返回：新分配的副本，所有权交给调用方（通常是 QTableWidget）。
        QTableWidgetItem* clone() const override;

        // operator< 作用：按严重度比较两个单元格。
        // 入参 other：参与比较的另一单元格；返回 true 表示升序时本单元格排在 other 之前。
        bool operator<(const QTableWidgetItem& other) const override;
    };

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
