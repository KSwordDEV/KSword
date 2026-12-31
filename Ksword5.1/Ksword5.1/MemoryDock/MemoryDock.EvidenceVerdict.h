#pragma once

// ============================================================
// MemoryDock.EvidenceVerdict.h
// 作用：内存›内核可执行页、内核内存证据、进程内存证据三页的列表骨架界面胶水：
// - 判定列委托与显示位置、带计数筛选标签（默认“风险项”）、被标出行的“原因 / 建议”说明条、
//   页底采集摘要行（本页唯一的采集状态显示），以及首页/目录带筛选跳转；
// - EvidenceVerdictPanel 是 MemoryDock 的友元，直接读写三页的缓存、表格与筛选输入框，
//   这样新逻辑集中在新文件里，不再扩大已超长的 MemoryDock.h；
// - 全部函数只能在界面线程调用（会读主题、语言或操作控件）。
// 判定规则本身在 MemoryEvidenceVerdict.h（纯函数）。
// ============================================================

#include "MemoryDock.h"

#include <QString>
#include <QStringList>

class QBoxLayout;
class QWidget;

namespace ksword::memory_dock
{
    class EvidenceVerdictPanel final
    {
    public:
        // 只提供静态函数，不允许实例化。
        EvidenceVerdictPanel() = delete;

        // initialize 作用：页面构建末尾接入判定骨架。
        // - 调用方式：表格、结果区布局都已创建、表格已调用 initializeCoreProjection 之后调用一次；
        // - 入参 dock：所属 MemoryDock；page：哪一页；pageWidget：新控件的父控件；table：结果表；
        //   verdictColumn：判定列的逻辑列号（在列枚举最后），显示时移到第 1 列；
        //   filterLayout/filterInsertIndex：筛选标签插入的布局与位置（负数表示追加在末尾）；
        //   bottomLayout：说明条与摘要行追加的布局（结果表下方）；
        // - 默认筛选“风险项”在连接信号之前选中，不会触发一次多余的投影。
        static void initialize(
            MemoryDock& dock,
            EvidencePage page,
            QWidget* pageWidget,
            MemoryTableView* table,
            int verdictColumn,
            QBoxLayout* filterLayout,
            int filterInsertIndex,
            QBoxLayout* bottomLayout);

        // currentFilterId 作用：返回某页当前选中的判定筛选 id；筛选条尚未创建时返回默认“风险项”。
        // 调用方式：各页 capture*Projection 把它写进 CoreProjectionData::verdictFilter。
        static QString currentFilterId(const MemoryDock& dock, EvidencePage page);

        // beginCollecting 作用：一次刷新开始（页面的刷新进行中标志已置位）：清除上次的失败原因，摘要行显示采集中。
        static void beginCollecting(MemoryDock& dock, EvidencePage page);

        // commitFailure 作用：记录一次失败并刷新摘要行。
        // - failureTemplate：失败原因中文源串；failureArguments：依次填入 %1、%2 的源串（数字直接传数字文本）；
        // - keepResult：true 表示表格里仍是上一次的结果（如参数无效没有发起采集），计数保留；
        //   false 表示结果已清空（驱动查询失败），计数一并清零。
        static void commitFailure(
            MemoryDock& dock,
            EvidencePage page,
            const QString& failureTemplate,
            const QStringList& failureArguments,
            bool keepResult);

        // commitResult 作用：记录一次成功结果（计数、耗时、不完整事实，采集时间取当前时间）并刷新摘要与说明条。
        static void commitResult(
            MemoryDock& dock,
            EvidencePage page,
            const EvidenceVerdictTally& tally,
            qint64 elapsedMs,
            const EvidencePartialFacts& partial);

        // refreshSummary 作用：按当前状态重写筛选标签计数与页底摘要行（含悬停说明）。
        static void refreshSummary(MemoryDock& dock, EvidencePage page);

        // refreshGuidance 作用：按结果表当前行重写说明条；正常行、诊断行或结果已过期时隐藏说明条。
        static void refreshGuidance(MemoryDock& dock, EvidencePage page);

        // onProjectionPublished 作用：结果表投影发布后刷新摘要行的显示行数与说明条；非证据页的投影直接返回。
        // 调用方式：MemoryDock::publishCoreProjection 末尾调用（模型重置不会发出 currentChanged）。
        static void onProjectionPublished(MemoryDock& dock, MemoryDock::CoreKind kind);

        // onProjectionFailed 作用：结果表后台投影失败时在摘要行提示刷新重试；非证据页直接返回。
        static void onProjectionFailed(MemoryDock& dock, MemoryDock::CoreKind kind);

        // reset 作用：清空某页的判定状态（计数归零、摘要行回到空闲、说明条隐藏），用于分离进程等场景。
        static void reset(MemoryDock& dock, EvidencePage page);

        // applyNavigationFilter 作用：首页/目录带筛选跳转的实现（MemoryDock::applyNavigationFilter 转调）。
        // - pageId 不是三页之一、页面尚未创建（内嵌进程详情不创建这些页）或 filterId 不属于该页时返回 false，
        //   此时不清空文字过滤；
        // - 否则先清空该页的文字过滤，再切换判定筛选，返回 setCurrentFilter 的结果。
        static bool applyNavigationFilter(MemoryDock& dock, const QString& pageId, const QString& filterId);

    private:
        // stateOf 作用：取某页的判定状态（MemoryDock::m_evidenceVerdict 的元素）。
        static EvidenceVerdictState& stateOf(MemoryDock& dock, EvidencePage page);

        // kindForPage 作用：判定页 → 结果表投影种类。
        static MemoryDock::CoreKind kindForPage(EvidencePage page);

        // pageForKind 作用：结果表投影种类 → 判定页；不是三页之一时返回 false。
        static bool pageForKind(MemoryDock::CoreKind kind, EvidencePage& pageOut);

        // tableOf 作用：某页的结果表；页面尚未创建时为空。
        static MemoryTableView* tableOf(const MemoryDock& dock, EvidencePage page);

        // refreshInProgress 作用：某页是否正在采集（读取页面已有的原子标志）。
        static bool refreshInProgress(const MemoryDock& dock, EvidencePage page);

        // visibleRowCount 作用：某页结果表当前显示的行数；投影不是当前结果时返回 -1（摘要行不显示这一段）。
        static int visibleRowCount(const MemoryDock& dock, EvidencePage page);

        // idleText 作用：某页尚无结果时的提示（已翻译）；进程页未附加进程时提示先附加。
        static QString idleText(const MemoryDock& dock, EvidencePage page);

        // summaryToolTip 作用：摘要行悬停说明（驱动报告的总数、模块数或采集范围，已翻译）。
        static QString summaryToolTip(const EvidenceVerdictState& state, EvidencePage page, int shown);

        // guidanceFor 作用：读取结果表当前行，给出说明条的判定等级、原因与建议（已翻译）。
        // 返回 false 表示当前行不需要说明（未选中、诊断行、结果过期或正常行）。
        static bool guidanceFor(
            MemoryDock& dock,
            EvidencePage page,
            ks::ui::VerdictLevel& levelOut,
            QString& whyOut,
            QString& adviceOut);
    };

    // 以下三个函数由各页 .cpp 实现（页面自己的字段文字函数在那里），说明条“原因”行直接引用已采集的字段。
    // 调用方式：只在界面线程调用；返回已翻译、可含换行的原因文字。

    // KernelExecutableGuidanceReason 作用：内核可执行页的原因：风险标志、权限、Owner 与模块路径。
    QString KernelExecutableGuidanceReason(const ksword::ark::KernelExecutableMemoryPageEntry& entry);

    // KernelEvidenceGuidanceReason 作用：内核内存证据的原因：风险、Owner 与 PTE 权限、评分与置信度。
    QString KernelEvidenceGuidanceReason(
        const ksword::ark::KernelMemoryEvidenceEntry& entry,
        const KernelEvidenceVerdict& verdict);

    // ProcessEvidenceGuidanceReason 作用：进程内存证据的原因：风险文字（或工作集查询失败）、保护/类型/状态/区域基址。
    QString ProcessEvidenceGuidanceReason(
        const MemoryDock::ProcessMemoryEvidenceEntry& entry,
        ProcessEvidenceVerdictKind kind);
}
