#pragma once

// ============================================================
// KernelDockVerdictUi.h
// 作用：
// 1) Inline Hook、IAT/EAT、回调列表三页接入统一列表骨架（判定列、带计数筛选标签、
//    被标出行的“原因 / 建议”说明条、页底采集摘要行、首页带筛选跳转）时共用的状态与入口；
// 2) KernelDock.h 已超过 1000 行：三页的判定控件与采集状态不放进 KernelDock 成员，
//    而是挂在各页页面控件下的 KernelVerdictPageState 子对象上，由友元类 KernelDockVerdictAccess 读写；
// 3) 判定规则本身在 KernelHookVerdict / KernelCallbackVerdict（纯函数，工作线程可调用）。
// 线程：kernelSourceText 与 AppendKernelVerdictTallyFilters 可在工作线程调用，其余只能在界面线程调用。
// ============================================================

#include "KernelResultModel.h"
#include "../UI/CollectionSummaryLine.h"
#include "../UI/ResultFilterBar.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/VerdictGuidanceStrip.h"
#include "../UI/VerdictPresentation.h"

#include <QDateTime>
#include <QElapsedTimer>
#include <QHash>
#include <QObject>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <QTabWidget>
#include <QVector>

#include <cstdint>
#include <functional>

class KernelDock;
class QEvent;
class QHBoxLayout;
class QLabel;
class QLineEdit;
class QWidget;

namespace ksword::kernel_dock_internal
{
    // kernelSourceText 作用：按中文源串取当前语言文字，工作线程与界面线程都可调用。
    // - 调用方式：行工厂（KernelResultTable 工作线程）里 resultTexts 已由 ResultTextScope 设好，取冻结的语言快照；
    //   界面线程上 resultTexts 为空，退回 ks::i18n::sourceText；
    // - 入参 sourceText：中文源串；返回：当前语言下的文字。
    inline QString kernelSourceText(const QString& sourceText)
    {
        return resultTexts != nullptr ? resultTexts->sourceText(sourceText) : ks::i18n::sourceText(sourceText);
    }

    // 计数专用筛选 id：只交给 KernelResultTable 统计“高危 / 可疑 / 提示 / 无法检查”行数，不出现在筛选标签上。
    // 首页带筛选跳转只接受筛选标签上的 id，这四个 id 不会被选中。
    inline constexpr char kKernelVerdictTallyDanger[] = "tally_danger";
    inline constexpr char kKernelVerdictTallySuspicious[] = "tally_suspicious";
    inline constexpr char kKernelVerdictTallyNotice[] = "tally_notice";
    inline constexpr char kKernelVerdictTallyUnverifiable[] = "tally_unverifiable";

    // AppendKernelVerdictTallyFilters 作用：在页面筛选定义后追加上面四个计数专用筛选（按判定等级匹配）。
    // - 调用方式：各页构造 VerdictCellFilter 列表时最后调用一次；纯函数，工作线程可调用；
    // - 入参 filters：要追加的筛选列表（就地修改）；无返回值。
    void AppendKernelVerdictTallyFilters(QVector<ks::ui::VerdictCellFilter>& filters);

    // KernelVerdictBreakdownTexts 作用：把计数专用筛选的结果拼成摘要行分项（“高危 N”“可疑 N”“提示 N”“无法检查 N”）。
    // - 调用方式：界面线程，传入 KernelResultTable::verdictFilterCounts()；只输出计数非 0 的分项；
    // - 入参 counts：筛选 id → 行数；返回：已翻译的分项文字，按严重度从高到低。
    QStringList KernelVerdictBreakdownTexts(const QHash<QString, int>& counts);

    // FormatKernelVerdictAddress 作用：把内核地址格式化成与表格地址列相同的 16 位十六进制文字。
    // - 调用方式：说明条拼“原因”时使用；纯函数；
    // - 入参 address：地址；返回：形如 0X00000000FFFFF800 的文字（与原表格格式一致）。
    QString FormatKernelVerdictAddress(std::uint64_t address);

    // ShowKernelActionFeedback 作用：在操作回执标签上显示复制、移除等操作结果；文字为空时隐藏标签。
    // - 调用方式：回调遍历页的复制/打开目录/安全移除等动作代替原 setText 调用；采集状态不再写这里（改由摘要行显示）；
    // - 入参 label：回执标签（可为空）；text：已翻译的回执文字；
    //   role：按回执含义选语义状态色——失败用 Error，完成/已打开用 Success，复制、取消等中性回执用默认 Info；
    // - 无返回值。
    void ShowKernelActionFeedback(QLabel* label, const QString& text, ks::ui::StatusRole role = ks::ui::StatusRole::Info);

    // KernelVerdictGuidance 作用：选中行的说明条内容（判定等级、原因、建议）。
    struct KernelVerdictGuidance
    {
        ks::ui::VerdictLevel level = ks::ui::VerdictLevel::NotChecked; // level：判定等级，决定原因行颜色。
        QString why;    // why：为什么被标出（已翻译，引用已采集的字段）；为空时说明条隐藏。
        QString advice; // advice：建议怎么处理（已翻译），只提页面真实存在的右键菜单项；可为空。
    };
}

// KernelVerdictPage 作用：接入统一列表骨架的三个内核审计页。
enum class KernelVerdictPage : int
{
    InlineHook = 0, // InlineHook：内核审计与回调 › Inline Hook。
    IatEatHook,     // IatEatHook：内核审计与回调 › IAT/EAT。
    CallbackEnum    // CallbackEnum：内核审计与回调 › 回调遍历（筛选只作用于回调列表）。
};

// KernelVerdictCollectReport 作用：一次采集完成时页面交给摘要行的回执（界面线程填写）。
struct KernelVerdictCollectReport
{
    bool scanNotExecuted = false;     // scanNotExecuted：R0 整体状态为读取失败，扫描没有进行（按失败显示）。
    QString lastStatusText;           // lastStatusText：R0 LastStatus 的十六进制文字，失败原因与悬停说明里引用。
    std::uint64_t moduleCount = 0;    // moduleCount：R0 扫描的模块数（Inline/IAT 页，写进悬停说明）。
    std::uint64_t totalCount = 0;     // totalCount：R0 统计到的命中总数（Inline/IAT 页）。
    std::uint64_t returnedCount = 0;  // returnedCount：本次实际返回的条目数；Inline/IAT 页小于 totalCount 表示被上限截断。
    bool truncated = false;           // truncated：回调页响应带截断标志。
    std::uint32_t protocolVersion = 0;    // protocolVersion：回调页响应协议版本；低于当前版本表示没有快照一致性校验。
    bool snapshotConsistent = false;      // snapshotConsistent：回调页快照最终校验是否一致。
    std::uint32_t snapshotPageCount = 0;  // snapshotPageCount：回调页成功接收的数据页数（写进悬停说明）。
    std::uint32_t snapshotRetryCount = 0; // snapshotRetryCount：回调页检测到并发变化后的重试次数（写进悬停说明）。
    std::uint64_t snapshotHash = 0;       // snapshotHash：回调页全量有序回调集合哈希（写进悬停说明）。
};

// ============================================================
// KernelVerdictPageState
// 作用：一页的判定控件指针与采集状态；作为该页页面控件的子对象创建，随页面一起释放。
// 调用方式：只由 KernelDockVerdictAccess 创建与读写；按 objectName 从页面控件下找回。
// ============================================================
class KernelVerdictPageState final : public QObject
{
public:
    // 构造函数 作用：创建状态对象并挂到页面控件下，同时监听页面的语言切换事件。
    // - 入参 page：所属页面控件（父对象，负责释放）；stateName：写入 objectName，用于找回本对象。
    KernelVerdictPageState(QWidget* page, const QString& stateName);

    QPointer<ks::ui::ResultFilterBar> filterBar;           // filterBar：带计数的判定筛选标签。
    QPointer<ks::ui::VerdictGuidanceStrip> guidanceStrip;  // guidanceStrip：被标出行的“原因 / 建议”说明条。
    QPointer<ks::ui::CollectionSummaryLine> summaryLine;   // summaryLine：采集摘要行，浮在结果表底部（覆盖层），本页唯一的采集状态显示。
    QPointer<QTabWidget> resultTabs;                       // resultTabs：回调页“回调列表 / Minifilter 回调树”页签；其它页为空。
    QStringList filterIds;                                 // filterIds：筛选标签上的 id，首页带筛选跳转只接受这些 id。
    bool collected = false;                                // collected：至少完成过一次采集。
    bool collecting = false;                               // collecting：采集正在进行。
    bool failed = false;                                   // failed：最近一次采集失败（含 R0 扫描没有进行）。
    QString failedReason;                                  // failedReason：失败原因（已翻译）。
    QString failedReasonSource;                            // failedReasonSource：固定失败原因（后台任务异常）的中文源串，语言切换后据此重新翻译；驱动返回的错误全文为空。
    bool failedDriverOpen = false;                         // failedDriverOpen：最近一次失败是连驱动设备都打不开（没有运行 / 没有权限等），语言切换后按错误码重新生成原因。
    unsigned long failedDriverWin32Error = 0UL;            // failedDriverWin32Error：打不开驱动设备时的 Win32 错误码，写在原因末尾的括号里。
    QString statusToolTip;                                 // statusToolTip：最近一次成功采集的旧状态全文。
    bool statusFromReport = false;                         // statusFromReport：最近一次采集结束于 markCollected，悬停说明与“扫描没有进行”原因可按 report 重写。
    QDateTime sampledAt;                                   // sampledAt：最近一次采集完成时间。
    qint64 elapsedMs = -1;                                 // elapsedMs：最近一次采集耗时（毫秒），未知时为 -1。
    QElapsedTimer collectTimer;                            // collectTimer：采集开始时启动，用来计算耗时。
    KernelVerdictCollectReport report;                     // report：最近一次采集回执（截断、快照校验等）。
    std::function<void()> languageRefresh;                 // languageRefresh：语言切换后重写摘要行与说明条。

protected:
    // eventFilter 作用：页面收到 LanguageChange 时合并到下一轮事件循环调用一次 languageRefresh。
    // - 入参 watched：被监听对象（页面控件）；event：事件；返回：始终 false，不拦截事件。
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    bool m_languageRefreshQueued = false; // m_languageRefreshQueued：语言刷新已排队，避免同一轮多次重写。
};

// ============================================================
// KernelDockVerdictAccess
// 作用：三页判定骨架的全部入口；KernelDock 声明其为友元，以便读取页面控件、结果表与快照行。
// 调用方式：页面初始化末尾调用 initialize*Page；采集开始/失败/完成分别调用 markCollecting / markFailed /
//          markCollected；KernelDock::applyNavigationFilter 调用 applyNavigationFilter。
// 实现：通用部分与 Inline/IAT 在 KernelDock.HookVerdict.cpp，回调页在 KernelDock.CallbackVerdict.cpp。
// ============================================================
class KernelDockVerdictAccess final
{
public:
    // initializeInlineHookPage 作用：给 Inline Hook 页接入判定列、筛选标签（工具栏下方单独一行）、说明条与摘要行。
    // - 调用方式：initializeInlineHookTab 末尾调用一次，须在第一次 prepare（首次扫描）之前；重复调用直接返回；
    // - 入参 dock：内核 Dock；verdictColumn：判定列逻辑列号（列枚举最后一项）。
    static void initializeInlineHookPage(KernelDock& dock, int verdictColumn);

    // initializeIatEatHookPage 作用：给 IAT/EAT 页接入判定骨架，布局同 Inline Hook 页。
    // - 调用方式：initializeIatEatHookTab 末尾调用一次；入参同上。
    static void initializeIatEatHookPage(KernelDock& dock, int verdictColumn);

    // initializeCallbackEnumPage 作用：给回调遍历页接入判定骨架；筛选标签放在搜索框右侧，
    //   说明条与摘要行插在结果区与手动移除面板之间；Minifilter 回调树为当前页签时隐藏筛选标签。
    // - 调用方式：initializeCallbackEnumTab 在创建两个结果页签之后调用一次；
    // - 入参 dock：内核 Dock；verdictColumn：判定列逻辑列号；resultTabs：回调列表 / Minifilter 树页签控件。
    static void initializeCallbackEnumPage(KernelDock& dock, int verdictColumn, QTabWidget* resultTabs);

    // markCollecting 作用：采集开始，摘要行显示“正在采集”，并开始计时。
    // - 调用方式：各页刷新函数通过互斥检查后立即调用；入参 dock / page：目标页。
    static void markCollecting(KernelDock& dock, KernelVerdictPage page);

    // markFailed 作用：采集失败（IOCTL 失败、驱动未加载、后台任务异常），摘要行显示失败与原因。
    // - 调用方式：刷新回调的失败分支与表格 preparationFailed 中调用；
    // - 入参 reason：已翻译的单行原因。
    static void markFailed(KernelDock& dock, KernelVerdictPage page, const QString& reason);

    // markCollected 作用：采集完成并已发布到表格，记录采集时间、耗时与回执，刷新摘要行与说明条。
    // - 调用方式：刷新成功后表格重建的 onReady 回调中调用（此时表格已是本次结果）；
    // - 入参 report：本次采集回执；report.scanNotExecuted 为真时按失败显示。
    static void markCollected(KernelDock& dock, KernelVerdictPage page, const KernelVerdictCollectReport& report);

    // scanFailureReason 作用：把刷新失败信息压成摘要行的单行原因。
    // - 入参 deviceOpenFailed：是否连驱动设备都打不开；win32Error：对应 Win32 错误码；
    //   errorText：原详情区错误全文（多行）；
    // - 返回：打不开驱动设备时为共享的驱动不可用说明（驱动没有运行 / 没有权限等，错误码在末尾括号里），
    //   否则为错误全文的第一行。
    static QString scanFailureReason(bool deviceOpenFailed, unsigned long win32Error, const QString& errorText);

    // markScanFailed 作用：扫描请求失败时按 scanFailureReason 写摘要行原因，记下驱动状态供语言切换重写，
    //   并更新本页“加载驱动”入口（只在驱动没有运行时显示）。
    // - 调用方式：三页刷新回调的失败分支调用，代替 markFailed(scanFailureReason(...)) 组合；
    // - 入参 dock / page：目标页；deviceOpenFailed / win32Error：IoResult 的两个关键字段；
    //   errorText：详情区错误全文（多行）。
    static void markScanFailed(KernelDock& dock, KernelVerdictPage page, bool deviceOpenFailed,
        unsigned long win32Error, const QString& errorText);

    // addDriverStartButton 作用：在页面工具栏末尾放一个默认隐藏的“加载驱动”按钮，驱动启动后自动重新扫描本页。
    // - 调用方式：各页 initialize*Tab 在 NormalizeToolbarRow 之前调用一次（工具栏统一度量只登记当时已有的控件）；
    // - 入参 dock / page：目标页；toolLayout：页面工具栏行（为空或页面尚未创建时不做任何事）。
    static void addDriverStartButton(KernelDock& dock, KernelVerdictPage page, QHBoxLayout* toolLayout);

    // applyNavigationFilter 作用：首页带筛选跳转到本页后清空搜索词并切换判定筛选；
    //   回调页当前显示 Minifilter 回调树且筛选不是“全部”时，先切回回调列表（筛选只作用于回调列表）。
    // - 调用方式：KernelDock::applyNavigationFilter 按页 id 分派后调用；
    // - 入参 filterId：筛选 id；返回：识别并应用了筛选为 true，未知 id 返回 false 且不清空搜索词。
    static bool applyNavigationFilter(KernelDock& dock, KernelVerdictPage page, const QString& filterId);

private:
    // pageWidget 作用：返回目标页的页面控件（尚未创建时为空）。
    static QWidget* pageWidget(const KernelDock& dock, KernelVerdictPage page);

    // pageTable 作用：返回目标页的结果表（回调页为回调列表）。
    static KernelResultTable* pageTable(const KernelDock& dock, KernelVerdictPage page);

    // pageSearchEdit 作用：返回目标页的本地文字筛选框。
    static QLineEdit* pageSearchEdit(const KernelDock& dock, KernelVerdictPage page);

    // pageState 作用：从页面控件下找回本页状态对象；页面或骨架尚未创建时返回空。
    static KernelVerdictPageState* pageState(const KernelDock& dock, KernelVerdictPage page);

    // installPage 作用：三页共用的接入步骤——判定列委托与显示位置、表格判定筛选、
    //   创建筛选标签/说明条/摘要行与状态对象，并连接筛选变化、投影发布、当前行变化与语言切换。
    // - 入参 verdictColumn：判定列逻辑列号；visualIndex：判定列移到的显示位置；
    //   definitions：筛选标签定义（已翻译）；filters：表格判定筛选（含计数专用筛选）；
    // - 返回：新建的状态对象；结果表或页面不存在时返回空。控件尚未加入布局，由调用方放置。
    static KernelVerdictPageState* installPage(KernelDock& dock, KernelVerdictPage page, int verdictColumn,
        int visualIndex, const QVector<ks::ui::ResultFilterDefinition>& definitions,
        const QVector<ks::ui::VerdictCellFilter>& filters);

    // refreshAfterProjection 作用：表格每次发布投影后刷新筛选计数、摘要行与说明条。
    static void refreshAfterProjection(KernelDock& dock, KernelVerdictPage page);

    // refreshSummary 作用：按采集状态与表格计数重写摘要行（采集中 / 失败 / 尚未采集 / 完成或不完整）。
    static void refreshSummary(KernelDock& dock, KernelVerdictPage page);

    // retranslateCollectState 作用：语言切换后按当前语言重写保存的采集文字——
    //   最近一次结束于 markCollected 时按 report 重写悬停说明与“扫描没有进行”原因；
    //   结束于 markFailed / markScanFailed 时重写固定原因与驱动不可用说明，
    //   驱动返回的错误全文保持采集时的语言，下次采集后更新。
    // - 调用方式：languageRefresh 在 refreshSummary 之前调用（界面线程）；入参 dock / page：目标页；无返回值。
    static void retranslateCollectState(KernelDock& dock, KernelVerdictPage page);

    // refreshPage 作用：重新扫描目标页（调用该页原有的刷新函数，互斥与进度由刷新函数自己处理）。
    // - 调用方式：“加载驱动”按钮在驱动启动后调用（界面线程）；入参 dock / page：目标页；无返回值。
    static void refreshPage(KernelDock& dock, KernelVerdictPage page);

    // updateDriverStartButton 作用：按本次结果更新目标页“加载驱动”按钮显隐（只有驱动没有运行时显示）。
    // - 调用方式：markScanFailed / markCollected 调用（界面线程）；
    // - 入参 dock / page：目标页；deviceOpenFailed / win32Error：本次结果的两个关键字段；无返回值。
    static void updateDriverStartButton(KernelDock& dock, KernelVerdictPage page, bool deviceOpenFailed,
        unsigned long win32Error);

    // refreshGuidance 作用：按当前选中行重写说明条；没有选中、行未被标出或显示的是 Minifilter 树时隐藏。
    static void refreshGuidance(KernelDock& dock, KernelVerdictPage page);

    // hookStatusToolTip 作用：Inline / IAT 页原工具栏状态全文（模块数、命中、返回、可疑与内部跳转数、LastStatus），
    //   沿用原语境词条，作为摘要行的悬停说明。
    // - 入参 page：Inline 或 IAT 页；report：本次采集回执；返回：已翻译的全文，其它页返回空。
    static QString hookStatusToolTip(const KernelDock& dock, KernelVerdictPage page, const KernelVerdictCollectReport& report);

    // callbackStatusToolTip 作用：回调页原工具栏状态全文（已刷新项数、私有未支持项数、截断、快照一致性），
    //   沿用原语境词条，作为摘要行的悬停说明。
    // - 入参 report：本次采集回执；返回：已翻译的全文。
    static QString callbackStatusToolTip(const KernelDock& dock, const KernelVerdictCollectReport& report);

    // callbackSnapshotUnverified 作用：回调页快照是否没有通过一致性校验（旧协议没有校验也算）。
    static bool callbackSnapshotUnverified(const KernelVerdictCollectReport& report);

    // callbackTreeCurrent 作用：回调页当前是否显示 Minifilter 回调树（筛选与说明条只服务回调列表）。
    static bool callbackTreeCurrent(const KernelDock& dock, const KernelVerdictPageState& state);

    // callbackPartialReasons 作用：回调页“采集不完整”的原因（截断、快照校验、不支持与查询失败的行数）。
    // - 返回：已翻译的原因列表，没有时为空。
    static QStringList callbackPartialReasons(const KernelDock& dock, const KernelVerdictPageState& state);

    // callbackGuidance 作用：回调列表当前选中行的说明条内容；没有选中行时返回空说明。
    static ksword::kernel_dock_internal::KernelVerdictGuidance callbackGuidance(const KernelDock& dock);
};
