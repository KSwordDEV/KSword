#pragma once

// ============================================================
// DriverDock.IntegrityVerdict.h
// 作用：驱动›驱动完整性、驱动›Module Cross-View 两页接入统一列表骨架的实现入口：
// - 判定列（高危 / 可疑 / 提示 / 无法检查 / 正常）、带计数的筛选标签、
//   被标出证据的“原因 / 建议”说明条、页底采集摘要行，以及首页体检带筛选跳转；
// - 两页读同一份完整性查询结果（DriverDock::m_driverIntegrityCache），判定规则、
//   右键菜单、采集中 / 失败状态都共用这里的一份实现；
// - DriverIntegrityVerdictPages 是 DriverDock 的友元，只含静态函数：DriverDock.h 已超过 1000 行，
//   新增逻辑与页面状态放在这里，DriverDock 只持有一个状态指针（m_integrityVerdictState）。
// 实现位置：两页共用部分与完整性页在 DriverDock.IntegrityVerdict.cpp，
//          Cross-View 页（建页、按缓存重建表格、证据文字工具）在 DriverDock.CrossViewVerdict.cpp。
// 本头文件只用前置声明，DriverDock.Ui.cpp 等独立编译的文件包含它不会引入额外依赖。
// ============================================================

#include "../UI/ThemeStatusRole.h"

#include <QDateTime>
#include <QString>
#include <QtGlobal>

#include <cstdint>

class DriverDock;
class QPoint;
class QTableWidget;
class QVBoxLayout;
class QWidget;

namespace ksword::ark
{
    struct DriverIntegrityEvidenceEntry;
}

namespace ks::ui
{
    class CollectionSummaryLine;
    class ResultFilterBar;
    class VerdictGuidanceStrip;
}

// DriverIntegrityVerdictState：两页的骨架控件与采集状态，由 DriverDock::m_integrityVerdictState 持有。
// 控件由各自页面的 Qt 父子树释放，这里只保存指针。
struct DriverIntegrityVerdictState
{
    ks::ui::ResultFilterBar* integrityFilterBar = nullptr;          // integrityFilterBar：完整性页判定筛选标签（带计数）。
    ks::ui::VerdictGuidanceStrip* integrityGuidanceStrip = nullptr; // integrityGuidanceStrip：完整性页选中被标出证据时的说明条。
    ks::ui::CollectionSummaryLine* integritySummaryLine = nullptr;  // integritySummaryLine：完整性页采集摘要行，浮在证据表底部（覆盖层）。
    ks::ui::ResultFilterBar* crossViewFilterBar = nullptr;          // crossViewFilterBar：Cross-View 页判定筛选标签（带计数）。
    ks::ui::VerdictGuidanceStrip* crossViewGuidanceStrip = nullptr; // crossViewGuidanceStrip：Cross-View 页说明条。
    ks::ui::CollectionSummaryLine* crossViewSummaryLine = nullptr;  // crossViewSummaryLine：Cross-View 页采集摘要行，浮在结果表底部（覆盖层）。
    QDateTime queryStartedAt;            // queryStartedAt：最近一次查询的开始时间，查询结束时据此算出用时。
    QDateTime sampledAt;                 // sampledAt：当前结果的查询完成时间；摘要行“采集于”使用。
    qint64 elapsedMs = -1;               // elapsedMs：当前结果的查询用时（毫秒）；未知时为 -1，摘要行不显示。
    bool hasResult = false;              // hasResult：是否已有一次查询返回（成功或失败）；没有时摘要行显示空闲提示。
    bool resultCpuOnly = false;          // resultCpuOnly：当前结果是否来自“只查 CPU”；Cross-View 页据此说明没有模块对比结果。
    std::uint64_t integrityTableRevision = 0; // integrityTableRevision：完整性表上次重建所用的缓存代次，换了缓存就不再选回旧下标。
    std::uint64_t crossViewTableRevision = 0; // crossViewTableRevision：Cross-View 表上次重建所用的缓存代次。
};

// DriverIntegrityVerdictPage：两页的标识，共用函数按它取对应页面的控件与筛选规则。
enum class DriverIntegrityVerdictPage : int
{
    Integrity = 0, // Integrity：驱动完整性页（全部证据）。
    CrossView      // CrossView：Module Cross-View 页（六类模块来源证据）。
};

// ============================================================
// DriverIntegrityVerdictPages
// 作用：两页列表骨架的全部实现，静态函数，不创建实例。
// 调用方式：DriverDock 在建页、查询开始 / 结束、按缓存重建表格、语言切换与带筛选跳转时调用；
//          全部函数只能在界面线程调用（会读主题、语言或操作控件）。
// ============================================================
class DriverIntegrityVerdictPages final
{
public:
    DriverIntegrityVerdictPages() = delete;

    // ---------------- 两页共用（DriverDock.IntegrityVerdict.cpp） ----------------

    // state 作用：返回 dock 的两页状态；第一次调用时创建。入参 dock：驱动页；返回：状态引用。
    static DriverIntegrityVerdictState& state(DriverDock& dock);

    // entryMatchesFilter 作用：判断一条证据是否属于该页当前选中的筛选标签。
    // 调用方式：两页按缓存重建表格时逐条调用；计数另按全部缓存统计，不受它影响。
    // 入参 dock：驱动页；page：哪一页；entry：完整性证据。返回：true 表示该证据进表。
    static bool entryMatchesFilter(DriverDock& dock, DriverIntegrityVerdictPage page,
        const ksword::ark::DriverIntegrityEvidenceEntry& entry);

    // applyEvidenceVerdict 作用：给一行写判定单元格并按判定设置整行淡底色（只有高危 / 可疑着色）；
    // 每个单元格的悬停说明设为风险位解释（带隐藏行为时说明成因），风险位为 0 时清空。
    // 调用方式：该行其它单元格写完后调用，调用前暂停表格排序。
    // 入参 table/rowIndex/verdictColumn：表格、行号与判定列；entry：该行证据。
    static void applyEvidenceVerdict(QTableWidget* table, int rowIndex, int verdictColumn,
        const ksword::ark::DriverIntegrityEvidenceEntry& entry);

    // captureSelectedCacheIndex 作用：表格重建前读取当前选中证据的缓存下标。
    // 返回：缓存下标；没有选中行，或表格上次重建后缓存已被新查询替换时返回 -1。
    static qint64 captureSelectedCacheIndex(DriverDock& dock, DriverIntegrityVerdictPage page);

    // restoreSelectedCacheIndex 作用：表格填完后（重新开启排序前）选回缓存下标为 cacheIndex 的行，
    // 找不到时 selectFirstRow 为 true 则选中第一行；同时记录本次重建所用的缓存代次。
    static void restoreSelectedCacheIndex(DriverDock& dock, DriverIntegrityVerdictPage page,
        qint64 cacheIndex, bool selectFirstRow);

    // refreshPageViews 作用：按全部缓存重算该页筛选计数，刷新页底摘要行与说明条。
    // 调用方式：表格重建末尾、查询开始与带筛选跳转后调用；不改表格内容。
    static void refreshPageViews(DriverDock& dock, DriverIntegrityVerdictPage page);

    // refreshPageGuidance 作用：按该页当前选中行刷新“原因 / 建议”说明条；正常行或未选中时隐藏。
    static void refreshPageGuidance(DriverDock& dock, DriverIntegrityVerdictPage page);

    // onFilterChanged 作用：筛选标签变化后按缓存重建该页表格（重建末尾刷新计数、摘要与说明条）。
    static void onFilterChanged(DriverDock& dock, DriverIntegrityVerdictPage page);

    // installEvidenceMenu 作用：给两页的证据表安装同一套右键菜单：
    // “复制当前行”，以及按该行证据冻结目标的“反汇编此处”“在驱动页定位模块”。
    static void installEvidenceMenu(DriverDock& dock, QTableWidget* table);

    // showEvidenceMenu 作用：在 localPosition（表格视口坐标）弹出证据右键菜单并执行所选动作。
    static void showEvidenceMenu(DriverDock& dock, QTableWidget* table, const QPoint& localPosition);

    // noteQueryStarted 作用：完整性查询开始时调用：两页草稿提示作废并隐藏，页底摘要行显示采集中。
    // 调用方式：DriverDock::m_integrityQuerying 置 true 之后调用。
    static void noteQueryStarted(DriverDock& dock);

    // noteQueryFinished 作用：查询结果写入缓存后、重建表格前调用，记录采集时间与查询范围。
    // 入参 cpuOnly：本次是否只查 CPU 证据。
    static void noteQueryFinished(DriverDock& dock, bool cpuOnly);

    // setHint 作用：写该页工具栏的草稿 / 输入提示（已填入目标、输入有误等）；文字为空时隐藏标签。
    // 入参 text：已翻译的提示；role：语义状态色（Info 草稿、Warning 需先操作、Error 输入有误）。
    static void setHint(DriverDock& dock, DriverIntegrityVerdictPage page, const QString& text,
        ks::ui::StatusRole role);

    // applyNavigationFilter 作用：带筛选跳转到该页时切换判定筛选标签并刷新计数与摘要。
    // 两页没有页内搜索框，标题栏表格搜索归全局所有，这里不改。
    // 返回：认识该 id 并已切换为 true；不认识的 id 返回 false，页面保持原样。
    static bool applyNavigationFilter(DriverDock& dock, DriverIntegrityVerdictPage page, const QString& filterId);

    // initializeIntegrityPage 作用：完整性页建表后调用一次：判定列委托、筛选标签、说明条、摘要行与右键菜单。
    static void initializeIntegrityPage(DriverDock& dock);

    // ---------------- Cross-View 页（DriverDock.CrossViewVerdict.cpp） ----------------

    // initializeCrossViewPage 作用：Cross-View 页建表后调用一次：骨架控件与右键菜单，并按缓存首次建表。
    static void initializeCrossViewPage(DriverDock& dock);

    // isCrossViewClass 作用：判断证据类别是否投影到 Cross-View 页
    // （ModuleView / PsLoadedModules / DriverObject / DriverSection / DeviceChain / Service）。
    static bool isCrossViewClass(std::uint32_t evidenceClass);

private:
    // installPageSkeleton 作用：两页共用的骨架搭建：判定列委托与显示位置、主题切换重新着色、右键菜单、
    // 工具栏下方的筛选行、表格下方的说明条与摘要行，以及筛选 / 选中信号。
    // 入参 pageWidget/pageLayout：页面容器与根布局（第 0 项是工具栏）；table/verdictColumn：证据表与判定列。
    static void installPageSkeleton(DriverDock& dock, DriverIntegrityVerdictPage page, QWidget* pageWidget,
        QVBoxLayout* pageLayout, QTableWidget* table, int verdictColumn);

    // pageTable 作用：返回该页的证据表；页面尚未创建时返回 nullptr。
    static QTableWidget* pageTable(DriverDock& dock, DriverIntegrityVerdictPage page);

    // entryOfRow 作用：按表格第 0 列保存的缓存下标取该行证据；下标无效时返回 nullptr。
    // 返回的指针指向 dock 的完整性缓存，缓存被替换后失效，调用方不要长期保存。
    static const ksword::ark::DriverIntegrityEvidenceEntry* entryOfRow(DriverDock& dock,
        const QTableWidget* table, int rowIndex);
};
