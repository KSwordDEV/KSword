#pragma once

// ============================================================
// ProcessProgressStrips.h
// 作用：
// 1) 进程详情“模块”页三类后台操作（模块刷新、DLL 劫持检测、注入检查）共用的页内进度行：
//    每类操作一条共享 InlineProgressStrip，挂在模块状态标签下方，跨次运行复用，空闲时隐藏不占位；
// 2) 为没有 AsyncOperation 令牌的 QRunnable 扫描提供“本次运行取消标记”：
//    用户点进度行的取消按钮、或所在窗口销毁时置位，后台扫描在步骤之间读取；
// 3) 进程列表判定说明条下方的“签名校验 n/N”进度：只在已校验数量确实增长时显示，
//    周期刷新不登记 kPro 任务，停滞或暂停刷新后自动收起；
// 4) 进程页与详情窗口其它后台操作共用的“轮次句柄”：StripRun 记住进度行弱引用与轮次号，
//    后台线程经 StripProgressRelay 把阶段与计数投递回 UI 线程，迟到更新按轮次丢弃。
// 说明：状态只保存在进度行控件自身（动态属性与子对象），宿主类头文件无需新增成员。
// ============================================================

#include <QPointer>
#include <QString>
#include <QtGlobal>

#include <atomic>
#include <chrono>
#include <memory>

class QBoxLayout;
class QObject;
class QWidget;

namespace ks::ui
{
    class InlineProgressStrip;
}

namespace process_progress_strips
{
    // ModuleTabTask 作用：区分模块页上三类可同时运行的后台操作，每类各占一条进度行。
    enum class ModuleTabTask : int
    {
        ModuleRefresh = 1,   // ModuleRefresh：模块列表刷新（可选签名校验）。
        DllHijack = 2,       // DllHijack：DLL 劫持候选检测。
        InjectionTrace = 3   // InjectionTrace：快速/深度注入检查。
    };

    // RunCancelFlag 作用：一次后台扫描的取消标记；UI 线程置位，worker 线程只读。
    using RunCancelFlag = std::shared_ptr<std::atomic_bool>;

    // FindModuleTabStrip 作用：查找模块页上某类操作已创建的进度行。
    // 调用方式：进度回调、完成回调里调用；只遍历模块页的直接子控件，开销很小。
    // 传入：moduleTab 为模块页容器；task 为操作类别。
    // 传出：找到返回进度行；模块页为空或尚未创建时返回 nullptr。
    ks::ui::InlineProgressStrip* FindModuleTabStrip(QWidget* moduleTab, ModuleTabTask task);

    // EnsureModuleTabStrip 作用：查找或创建某类操作的进度行，并插到状态标签（及已有进度行）之后。
    // 调用方式：操作开始时调用一次，随后对返回值调用 start()/setCancelHandler()。
    // 传入：moduleTab 为模块页容器；moduleLayout 为模块页总布局；anchor 为模块状态标签；task 为操作类别。
    // 传出：进度行指针；模块页尚未构建（容器、布局或标签为空）时返回 nullptr，调用方照常执行业务。
    ks::ui::InlineProgressStrip* EnsureModuleTabStrip(
        QWidget* moduleTab,
        QBoxLayout* moduleLayout,
        QWidget* anchor,
        ModuleTabTask task);

    // BeginStripRunCancel 作用：为进度行的本次运行创建新的取消标记。
    // 调用方式：提交后台扫描前调用，把返回的标记按值交给 worker；
    //          进度行（随所在窗口）销毁时标记自动置位，后台扫描随即提前结束。
    // 传入：strip 为本次运行使用的进度行，可为空（此时仍返回一个独立标记，只是不随窗口销毁置位）。
    // 传出：新的取消标记，初始为 false。上一轮遗留的标记会先被置位并移除。
    RunCancelFlag BeginStripRunCancel(ks::ui::InlineProgressStrip* strip);

    // EndStripRunCancel 作用：本次运行结束（或窗口析构）时移除取消标记持有者。
    // 调用方式：完成回调与窗口析构中调用；移除时会把该轮标记置位，对已结束的扫描没有影响。
    // 传入：strip 为进度行，可为空。
    void EndStripRunCancel(ks::ui::InlineProgressStrip* strip);

    // UpdateSignatureFillProgress 作用：按本轮统计刷新进程列表的“签名校验 n/N”进度行。
    // 调用方式：进程列表摘要重算时调用（每次表格重建末尾）；只在已校验数增长时显示，
    //          全部校验完成、没有可校验项或连续若干个刷新周期没有进展时收起。
    // 传入：page 为进程列表页容器；pageLayout 为页主布局；anchor 为判定说明条（进度行插在它后面）；
    //      verifiedCount 为已完成签名校验的进程数；checkableCount 为有映像路径、需要校验的进程数；
    //      refreshIntervalMs 为当前刷新间隔毫秒数，用于推算“停滞”判断窗口。
    // 传出：无。
    void UpdateSignatureFillProgress(
        QWidget* page,
        QBoxLayout* pageLayout,
        QWidget* anchor,
        int verifiedCount,
        int checkableCount,
        int refreshIntervalMs);

    // ============================================================
    // detail_strip_keys
    // 作用：进程详情窗口各页进度行的登记名；登记宿主统一为 ProcessDetailWindow 本身，
    //      进度行实际插在各页状态标签（或分组）之后。
    // ============================================================
    namespace detail_strip_keys
    {
        inline constexpr const char* kOverview = "process_detail_overview_progress";             // kOverview：详细信息页运行时详情与静态详情。
        inline constexpr const char* kThread = "process_detail_thread_progress";                 // kThread：线程页线程细节刷新与 PDB 字段采样。
        inline constexpr const char* kTerminate = "process_detail_terminate_progress";           // kTerminate：操作页结束进程类事务。
        inline constexpr const char* kInject = "process_detail_inject_progress";                 // kInject：操作页 DLL/Shellcode 注入事务。
        inline constexpr const char* kPrivilege = "process_detail_privilege_progress";           // kPrivilege：操作页特权查询与应用。
        inline constexpr const char* kModuleAction = "process_detail_module_action_progress";    // kModuleAction：模块页卸载模块事务。
        inline constexpr const char* kToken = "process_detail_token_progress";                   // kToken：令牌页刷新。
        inline constexpr const char* kTokenSwitch = "process_detail_token_switch_progress";      // kTokenSwitch：令牌开关页“刷新全部信息”触发的令牌刷新。
        inline constexpr const char* kSection = "process_detail_section_progress";               // kSection：内核证据页 Section/ControlArea 查询。
        inline constexpr const char* kHotkey = "process_detail_hotkey_progress";                 // kHotkey：热键页扫描与热键编辑/删除事务。
        inline constexpr const char* kKeyboard = "process_detail_keyboard_progress";             // kKeyboard：键盘页扫描。
        inline constexpr const char* kPeb = "process_detail_peb_progress";                       // kPeb：PEB 页刷新。
        inline constexpr const char* kKernelCallback = "process_detail_kernel_callback_progress"; // kKernelCallback：内核回调表读取。
        inline constexpr const char* kFieldWatch = "process_detail_field_watch_progress";        // kFieldWatch：字段监视的地址查询。
    }

    // ============================================================
    // StripRun
    // 作用：一轮页内进度的值句柄（进度行弱引用 + 轮次号）。
    // 调用方式：由 BeginStripRun / BeginStripRunAfter 在 UI 线程返回；可按值捕获进后台 lambda
    //          或完成回调；收尾时在 UI 线程调用 FinishStripRun，只结束仍属于本轮的进度行。
    // ============================================================
    struct StripRun
    {
        QPointer<ks::ui::InlineProgressStrip> strip; // strip：本轮使用的进度行；所在页面销毁后自动变空。
        quint64 run = 0;                              // run：本轮轮次号；0 表示没有进度行参与。
    };

    // BeginStripRun 作用：在给定进度行上开始新一轮（清除上一轮的取消动作），约 400ms 后才显示。
    // 调用方式：UI 线程提交后台任务前调用；之后可对返回的 strip 再设置取消回调。
    // 传入：strip 为进度行（可空）；stageSource 为阶段中文源文；total 为总量，<= 0 表示未知（忙碌滑块）。
    // 传出：本轮句柄；strip 为空时句柄的 run 为 0，后续调用全部安全忽略。
    StripRun BeginStripRun(ks::ui::InlineProgressStrip* strip, const QString& stageSource, qint64 total = 0);

    // BeginStripRunAfter 作用：取得或创建登记在 owner 名下、紧随 anchor 所在行的进度行，并开始新一轮。
    // 调用方式：UI 线程在页面已构建后调用；同一登记名重复调用复用同一条进度行。
    // 传入：owner 为登记宿主（页面或窗口）；key 为登记名（小写下划线）；anchor 为状态标签等锚点控件；
    //      stageSource 为阶段中文源文；total 为总量，<= 0 表示未知。
    // 传出：本轮句柄；找不到可插入的纵向布局时 run 为 0（业务照常执行，只是不显示进度行）。
    StripRun BeginStripRunAfter(
        QWidget* owner,
        const QString& key,
        QWidget* anchor,
        const QString& stageSource,
        qint64 total = 0);

    // IsStripRunCurrent 作用：判断句柄所指的这一轮是否仍在进度行上运行。
    // 传入：run 为本轮句柄；传出：true 表示进度行存在、仍在运行且轮次未被新一轮取代。
    bool IsStripRunCurrent(const StripRun& run);

    // SetStripRunStage 作用：本轮仍在运行时更新阶段文字（UI 线程调用）。
    // 传入：run 为本轮句柄；stageSource 为新的阶段中文源文。
    void SetStripRunStage(const StripRun& run, const QString& stageSource);

    // FinishStripRun 作用：本轮仍为当前轮次时结束并隐藏进度行（UI 线程调用，可重复调用）。
    // 传入：run 为本轮句柄；旧轮次的收尾不会隐藏新一轮。
    void FinishStripRun(const StripRun& run);

    // FinishRegisteredStrip 作用：按登记名取回进度行并直接结束，不核对轮次。
    // 调用方式：同一登记名只服务一种串行操作（前一轮未结束不会开始下一轮）时，在结果应用函数里调用。
    // 传入：owner 为登记宿主；key 为登记名。
    void FinishRegisteredStrip(const QObject* owner, const QString& key);

    // BeginKeyedStripRun 作用：BeginStripRunAfter 的字面量登记名版本（例如 detail_strip_keys 中的常量）。
    // 传入/传出：同 BeginStripRunAfter，key 为 ASCII 字面量。
    StripRun BeginKeyedStripRun(
        QWidget* owner,
        const char* key,
        QWidget* anchor,
        const QString& stageSource,
        qint64 total = 0);

    // FinishKeyedStrip 作用：FinishRegisteredStrip 的字面量登记名版本。
    // 传入：owner 为登记宿主；key 为 ASCII 字面量登记名。
    void FinishKeyedStrip(const QObject* owner, const char* key);

    // ============================================================
    // StripProgressRelay
    // 作用：后台线程侧的进度投递器，把阶段切换与计数经队列连接送回 UI 线程。
    // 调用方式：在后台 lambda 内用捕获的 StripRun 构造局部对象，然后调用 stage()/report()；
    //          计数更新约每 100ms 合并一次，阶段切换、首次与完成时立即投递；
    //          阶段文字一律传中文源文字面量，后台线程不调用语言管理器。
    // 约束：同一实例只在一个线程内使用，不需要加锁。
    // ============================================================
    class StripProgressRelay final
    {
    public:
        // 构造函数作用：绑定本轮句柄与阶段总数。
        // 传入：run 为本轮句柄；stageCount 为阶段总数，<= 0 表示不显示“第几/共几”。
        StripProgressRelay(StripRun run, int stageCount);

        // stage 作用：切换到指定阶段并立即投递（计数清零，显示忙碌滑块或阶段比例）。
        // 传入：stageIndex 为从 0 开始的阶段序号；stageSource 为阶段中文源文。
        void stage(int stageIndex, const QString& stageSource);

        // report 作用：报告当前阶段内的计数进度；可每处理一项调用一次。
        // 传入：done 为已完成量；total 为总量，<= 0 表示未知。
        void report(qint64 done, qint64 total);

    private:
        // post 作用：按节流规则把当前阶段与计数排队投递到 UI 线程。
        // 传入：done/total 为计数；force 为 true 时忽略节流。
        void post(qint64 done, qint64 total, bool force);

        StripRun m_run;                                         // m_run：目标进度行与本轮轮次号。
        int m_stageCount = -1;                                  // m_stageCount：阶段总数，-1 表示不分阶段。
        int m_stageIndex = -1;                                  // m_stageIndex：当前阶段序号，-1 表示尚未进入任何阶段。
        QString m_stageSource;                                  // m_stageSource：当前阶段中文源文。
        bool m_hasPosted = false;                               // m_hasPosted：是否已经投递过至少一次。
        std::chrono::steady_clock::time_point m_lastPostTime{}; // m_lastPostTime：上一次投递的时间点，用于节流。
    };
}
