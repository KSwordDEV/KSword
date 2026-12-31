#pragma once

#include "../ArkDriverClient/ArkDriverTypes.h"
#include "../UI/KernelAddressMenuActions.h"
#include "../UI/VerdictPresentation.h"

#include <QDateTime>
#include <QString>
#include <QVector>
#include <QWidget>

#include <cstdint>
#include <vector>

class QLineEdit;
class QPoint;
class QPushButton;
class QTableWidget;
class QVBoxLayout;

namespace ks::ui
{
    class CollectionSummaryLine;
    class ResultFilterBar;
    class VerdictGuidanceStrip;
}

namespace ks::ui
{
    class InlineProgressStrip; // 页内进度行（工具栏下方），定义见 UI/InlineProgressStrip.h。
}

// KernelObjectTypeProcedureTab：
// - 逐个对象类型读取 OBJECT_TYPE 里嵌着的八个方法指针（Dump/Open/Close/Delete/Parse/Security/QueryName/OkayToClose），
//   并核对每个指针的归属模块与所在节（本版本不做入口跳板/内联绕行检查——协议里的 DETOUR 字段是预留的，恒为 0）；
// - 这些指针被改掉时，对象类型表和类型对象地址都毫无变化，只核对一级地址的检测看不到，所以带 HIDDEN_HOOK 位的行
//   在判定列标为“隐藏行为”并加高危整行淡底色；
// - 方法指针块的偏移不在任何偏移表里，R0 靠运行时自验证发现它；验证没通过（layoutState 不是 VALIDATED）时，
//   本页如实显示“检查未启用（这不代表没有 Hook）”，行只作参考，绝不给出“被劫持”或“干净”的结论；
// - 全部为只读证据，支持文本筛选与行/全表复制，不提供任何修改入口。
// - 接入统一列表骨架（判定实现见 KernelObjectTypeProcedureTab.Verdict.cpp）：判定列、带计数筛选标签、
//   被标出行的“原因 / 建议”说明条与页底采集摘要行；整行底色与主题刷新交给 VerdictTableSupport。
class KernelObjectTypeProcedureTab final : public QWidget
{
public:
    explicit KernelObjectTypeProcedureTab(QWidget* parent = nullptr);
    ~KernelObjectTypeProcedureTab() override = default;

    // requestInitialRefresh：
    // - 仅在用户首次切入本子页时发起 R0 查询；
    // - 重复调用保持幂等，不影响工具栏的手动刷新。
    void requestInitialRefresh();

    // applyVerdictFilter：
    // - 作用：带筛选跳转（KernelDock::applyNavigationFilter 的 "object.procedures"）切换判定筛选标签；
    // - 调用方式：页面已创建后由 Dock 按 objectName "ksKernelObjectTypeProcedureTab" 找到本页再调用；
    // - 入参 filterId：筛选 id（all / attention / hidden_hook / unverifiable）；
    // - 返回：id 不认识时返回 false，且不清空搜索词；认识时先清空非空搜索词再切换标签，切换成功返回 true；
    // - 不发起新的 R0 查询（首刷由惰性页面工厂负责）。
    bool applyVerdictFilter(const QString& filterId);

private:
    struct ProcedureRow
    {
        std::uint32_t typeIndex = 0;
        QString typeName;
        std::uint32_t procedureKind = 0;       // KSWORD_ARK_OBJTYPE_PROC_*。
        std::uint32_t riskFlags = 0;           // 驱动原始上报值；显示时经 effectiveRisk 收口。
        std::uint32_t entryFlags = 0;          // KSWORD_ARK_OBJTYPE_ENTRY_FLAG_*。
        std::int32_t lastStatus = 0;
        std::uint64_t slotAddress = 0;
        std::uint64_t targetAddress = 0;
        std::uint64_t detourTargetAddress = 0;
        QString ownerModule;
        QString sectionName;
    };

    struct Snapshot
    {
        std::vector<ProcedureRow> rows;
        bool queryFailed = false;              // true 表示 IOCTL 本身失败（含驱动缺入口）。
        bool unsupported = false;
        QString ioMessage;                     // 诊断串，放进状态标签的 tooltip。
        std::uint32_t layoutState = KSWORD_ARK_OBJTYPE_LAYOUT_UNAVAILABLE;
        std::uint32_t procedureBlockOffset = 0;
        std::uint32_t layoutAnchorTypes = 0;
        std::uint32_t layoutAnchorAgree = 0;
        std::uint32_t layoutReason = 0;        // KSWORD_ARK_OBJTYPE_LAYOUT_REASON_*：没验证过时为什么。
        std::uint32_t typeCount = 0;           // 按 typeIndex 去重后的类型数。
        bool truncated = false;
        bool skippedTypes = false;             // 有对象类型的表槽读失败被跳过：结果不完整。
    };

    // kVerdictColumn：判定列的逻辑列号；追加在最后一列，显示时移到“方法”右侧。
    static constexpr int kVerdictColumn = 9;

    void initializeUi();
    void refreshAsync();
    void applySnapshot(Snapshot snapshot);
    void populateTable();
    void applyFilter();
    void showCopyMenu(const QPoint& position);

    // ---- 判定骨架（实现在 KernelObjectTypeProcedureTab.Verdict.cpp）----

    // createVerdictFilterBar：
    // - 作用：创建判定筛选标签（全部 / 需关注 / 隐藏行为 / 无法检查），连接筛选变化到 applyFilter；
    // - 调用方式：initializeUi 搭工具栏时调用一次，把返回的控件加入工具栏；
    // - 返回：筛选标签控件，父对象为本页。
    QWidget* createVerdictFilterBar();
    // installVerdictPanels：
    // - 作用：给判定列装着色文字委托、移动显示位置、挂主题切换重新着色，
    //   并在表格下方加入说明条与采集摘要行；
    // - 调用方式：initializeUi 在表格加入根布局之后调用一次；
    // - 入参 rootLayout：本页根布局。
    void installVerdictPanels(QVBoxLayout* rootLayout);
    // applyProcedureVerdict：
    // - 作用：按一行记录写判定单元格、整行判定底色与每格悬停说明；
    // - 调用方式：populateTable 填完该行全部单元格后调用（本页填表时不开启排序）；
    // - 入参 tableRow：表格行号；row：该行对应的记录。
    void applyProcedureVerdict(int tableRow, const ProcedureRow& row);
    // verdictRowVisible：
    // - 作用：判断某行是否属于当前判定筛选标签；
    // - 调用方式：applyFilter 与文字匹配结果叠加；
    // - 入参 tableRow：表格行号；返回 true 表示判定筛选接受该行。
    bool verdictRowVisible(int tableRow) const;
    // refreshVerdictSummary：
    // - 作用：刷新筛选标签计数（按全部行统计，不受文字搜索影响）与页底采集摘要行；
    // - 调用方式：applyFilter 末尾、刷新开始时调用。
    void refreshVerdictSummary();
    // refreshVerdictGuidance：
    // - 作用：按当前选中行刷新“原因 / 建议”说明条；正常行与未选中时整条隐藏；
    // - 调用方式：表格选中变化与重新填表后调用。
    void refreshVerdictGuidance();
    // layoutDiagnosticText：
    // - 作用：生成“布局未通过运行时自验证”的完整说明（结论 + 原因 + 锚点统计）；
    // - 调用方式：摘要行悬停说明与说明条“原因”行共用；
    // - 返回：当前语言的说明文字。
    QString layoutDiagnosticText() const;
    // procedureRowAt：
    // - 作用：按表格行号取回与该行显示一致的记录；
    // - 调用方式：右键跳转、双击与说明条共用，表头排序后行号仍有效；
    // - 入参 tableRow：表格可视行号；
    // - 返回：记录指针；行号无效、下标越界或显示文字与记录对不上时返回 nullptr。
    //   指针指向 m_rows 内部元素，下一次 applySnapshot 之后失效。
    const ProcedureRow* procedureRowAt(int tableRow) const;

    // buildJumpTarget：
    // - 作用：把表格某一行冻结成“反汇编此处 / 在驱动页定位模块”的跳转目标；
    // - 调用方式：右键菜单弹出前、双击行时调用，菜单点击后不再读取表格；
    // - 入参 tableRow：表格可视行号，-1 表示点在空白处；
    // - 返回：每行对应一个 Procedure，地址取目标地址列，模块取归属模块，说明里写明类型名和方法名；
    //   行无效或与 m_rows 对不上时 address=0、模块为空。
    ks::ui::KernelAddressJumpTarget buildJumpTarget(int tableRow) const;
    // openDisassemblyForRow：
    // - 作用：双击结果行时只读打开该行方法指针目标地址的反汇编；
    // - 入参 tableRow：被双击的表格行号；空指针、读取失败或核对不通过时什么都不做。
    void openDisassemblyForRow(int tableRow);
    bool layoutVerified() const;
    std::uint32_t effectiveRisk(const ProcedureRow& row) const;
    QString stateText(const ProcedureRow& row) const;
    QString rowDetailText(const ProcedureRow& row) const;
    static QString methodText(std::uint32_t procedureKind);
    static QString hex64(std::uint64_t value);
    static QString hex32(std::uint32_t value);
    static QString tableRowText(QTableWidget* table, int row, bool includeHeader);

    QTableWidget* m_table = nullptr;
    QPushButton* m_refreshButton = nullptr;
    QLineEdit* m_filterEdit = nullptr;
    QPushButton* m_clearFilterButton = nullptr;
    ks::ui::InlineProgressStrip* m_progressStrip = nullptr; // m_progressStrip：工具栏下方的读取进度行（单次 R0 查询，忙碌滑块），跨多次刷新复用。
    ks::ui::ResultFilterBar* m_verdictFilterBar = nullptr;        // m_verdictFilterBar：带计数的判定筛选标签。
    ks::ui::VerdictGuidanceStrip* m_guidanceStrip = nullptr;      // m_guidanceStrip：选中被标出行时的“原因 / 建议”说明条。
    ks::ui::CollectionSummaryLine* m_summaryLine = nullptr;       // m_summaryLine：采集摘要行，浮在结果表底部（覆盖层），本页唯一的采集状态显示。
    QVector<ks::ui::VerdictCellFilter> m_verdictFilters;          // m_verdictFilters：与筛选标签一一对应的判定单元格谓词。
    QDateTime m_sampledAt;                                        // m_sampledAt：最近一次收到查询结果的时间。
    std::vector<ProcedureRow> m_rows;
    bool m_hasResult = false;                  // false 表示还没有收到过任何查询结果。
    bool m_queryFailed = false;
    bool m_unsupported = false;
    QString m_ioMessage;
    std::uint32_t m_layoutState = KSWORD_ARK_OBJTYPE_LAYOUT_UNAVAILABLE;
    std::uint32_t m_procedureBlockOffset = 0;
    std::uint32_t m_layoutAnchorTypes = 0;
    std::uint32_t m_layoutAnchorAgree = 0;
    std::uint32_t m_layoutReason = 0;
    std::uint32_t m_typeCount = 0;
    bool m_truncated = false;
    bool m_skippedTypes = false;
    bool m_refreshRunning = false;
    bool m_initialRefreshRequested = false;
};
