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
#include <QVector>

#include <functional>

class QAbstractItemView;
class QHelpEvent;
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

    // VerdictBadgeStyle 作用：判定列的绘制方式。
    // - Text：着色判定文字（默认）；
    // - Marker：只在需要留意的行画一个小图标，可信与待检查的行留空；判定文字和原因放进悬停提示。
    //   高危＝菱形，可疑＝实心圆点，提示＝空心圆环，无法检查＝灰色短横。
    enum class VerdictBadgeStyle : int
    {
        Text = 0,
        Marker
    };

    // PaintVerdictMarker 作用：在单元格中央画判定小图标（规则见 VerdictBadgeStyle::Marker）。
    // 入参 painter：目标画笔；cellRect：单元格矩形；level：判定等级。可信与待检查不绘制。
    void PaintVerdictMarker(QPainter* painter, const QRect& cellRect, VerdictLevel level);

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
    class VerdictTableItem : public QTableWidgetItem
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
        // 入参 tableView：所属表格；style：Text 画判定文字，Marker 只画小图标（见 VerdictBadgeStyle）。
        explicit VerdictBadgeDelegate(QTableView* tableView, VerdictBadgeStyle style = VerdictBadgeStyle::Text);

        void paint(QPainter* painter, const QStyleOptionViewItem& option,
            const QModelIndex& index) const override;
        QSize sizeHint(const QStyleOptionViewItem& option, const QModelIndex& index) const override;

        // helpEvent 作用：Marker 样式下悬停提示同时给出判定文字和原因（单元格里已经看不到文字）。
        bool helpEvent(QHelpEvent* event, QAbstractItemView* view,
            const QStyleOptionViewItem& option, const QModelIndex& index) override;

    private:
        // drawRowSelectionOutline 作用：与全局表格委托一致地绘制 3px 主题色选中边框。
        void drawRowSelectionOutline(QPainter* painter, const QStyleOptionViewItem& option,
            const QModelIndex& index) const;

        QPointer<QTableView> m_tableView; // 所属表格：用于判断首/末可见列，绘制整行边框。
        VerdictBadgeStyle m_style = VerdictBadgeStyle::Text; // 绘制方式。
    };

    // UseVerdictMarkerColumn 作用：把判定列改成窄的小图标列。
    // - 大部分行是“可信”的完整列表页用它：可信行留空，只有需要留意的行出现图标，
    //   判定文字与原因在悬停提示里，排序、筛选仍按判定等级；
    // - 入参 table：表格；column：判定列（模型里须提供 kVerdictLevelRole）；
    // - 调用时机：列已创建之后（会按表头文字宽度把该列设为固定窄宽）；列的位置由页面决定，
    //   通常紧挨在名称列前面。
    void UseVerdictMarkerColumn(QTableView* table, int column);

    // ============================================================
    // 以下为列表骨架铺开时追加的通用接口（纯函数，不读主题、不读语言，工作线程可调用）。
    // ============================================================

    // kVerdictFilterAll / kVerdictFilterAttention / kVerdictFilterUnverifiable 作用：
    // 各列表页与首页跳转共用的筛选 id（“全部”“需关注”“无法检查”）。
    // 页面专有筛选 id 由页面自行定义，命名沿用小写加下划线（如 "invalid_signature"）。
    inline constexpr char kVerdictFilterAll[] = "all";
    inline constexpr char kVerdictFilterAttention[] = "attention";
    inline constexpr char kVerdictFilterUnverifiable[] = "unverifiable";

    // VerdictLevelSourceText 作用：返回判定等级的通用短文字中文源串（未翻译）。
    // - NotChecked→“待检查”、Unverifiable→“无法检查”、Trusted→“可信”、
    //   Notice→“提示”、Suspicious→“可疑”、Danger→“高危”；
    // - 调用方式：界面线程用 ks::i18n::sourceText(返回值) 翻译；
    //   KernelDock 工作线程用 resultTexts->sourceText(返回值) 翻译；
    // - 页面有更具体的判定名（如“签名无效”“隐藏”）时用页面自己的文字，不必调用本函数。
    QString VerdictLevelSourceText(VerdictLevel level);

    // MakeVerdictTableItem 作用：新建一个只读的判定单元格。
    // - 写入 DisplayRole=text、kVerdictLevelRole=int(level)、kVerdictSortRole=VerdictSeverityRank(level)，
    //   toolTip 非空时写入 ToolTipRole；
    // - 不访问主题与语言，可在工作线程调用（KernelResultTable 的行工厂）；
    // - 返回：新分配的单元格，所有权交给调用方（setItem 或 KernelResultValues::setItem）。
    VerdictTableItem* MakeVerdictTableItem(VerdictLevel level, const QString& text,
        const QString& toolTip = QString());

    // VerdictLevelOfCell 作用：读取判定单元格上的判定等级；cell 为空或没有该角色时返回 NotChecked。
    VerdictLevel VerdictLevelOfCell(const QTableWidgetItem* cell);

    // ============================================================
    // VerdictCellFilter
    // 作用：一个筛选标签对应的“判定单元格谓词”。
    // - id：与 ResultFilterBar 的筛选 id 相同；
    // - accepts：入参为该行的判定单元格（可能为空），返回 true 表示该行属于这个筛选；
    //   accepts 为空表示接受全部行。
    // 约定：
    // - 谓词必须是纯函数，只按值捕获，只读单元格数据角色；
    //   KernelResultTable 会在工作线程上对整张源表调用它来统计计数；
    // - 页面专有筛选（如“签名无效”）读取页面写在判定单元格上的附加角色
    //   （做法同 DriverDock 的 ModuleVerdictKindRole），不要去读别的列。
    // ============================================================
    struct VerdictCellFilter
    {
        QString id;                                                   // id：筛选 id。
        std::function<bool(const QTableWidgetItem* verdictCell)> accepts; // accepts：行谓词，空表示全部。
    };

    // MakeAllVerdictCellFilter 作用：返回 id 为 "all"、接受全部行的筛选。
    VerdictCellFilter MakeAllVerdictCellFilter();

    // MakeAttentionVerdictCellFilter 作用：返回 id 为 "attention"、按 IsAttentionVerdict 判断的筛选。
    VerdictCellFilter MakeAttentionVerdictCellFilter();

    // MakeLevelVerdictCellFilter 作用：返回只接受指定判定等级的筛选（如 "unverifiable" 对应 Unverifiable）。
    // 入参 id：筛选 id；level：要接受的等级。
    VerdictCellFilter MakeLevelVerdictCellFilter(const QString& id, VerdictLevel level);

    // FindVerdictCellFilter 作用：按 id 查找筛选；找不到时返回 nullptr（调用方按“全部”处理）。
    // 返回的指针指向 filters 内部元素，filters 改变后失效。
    const VerdictCellFilter* FindVerdictCellFilter(const QVector<VerdictCellFilter>& filters, const QString& id);
}
