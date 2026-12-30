#pragma once

// ============================================================
// HomeHealthCheckSupport.h
// 作用：首页轻量体检各类别检查文件共用的内部工具（只供 WelcomeDock/HomeHealth*Check*.cpp 使用）：
// - CategoryOutcome：单个类别的结果与它自己的发现列表（并发执行时各线程只写自己的这一份）；
// - 进度/结束报告的空安全包装；
// - 受限并发执行器 RunBoundedParallel 与签名校验线程数；
// - 线程优先级守卫、各类别检查函数的声明与跳转常量。
// 约束：全部函数只在后台线程使用，不碰界面对象，不调用 LanguageManager。
// ============================================================

#include "HomeHealthChecks.h"

#include <QString>
#include <QVector>

#include <cstddef>
#include <cstdint>
#include <functional>

namespace ks::ui
{
    class AsyncOperationToken;
}

namespace ks::home::detail
{
    // 签名校验的时间预算：超过后不再开始新的校验，类别标为“不完整”并如实报告已检查数量。
    inline constexpr qint64 kProcessSignatureBudgetMs = 25000;
    inline constexpr qint64 kDriverSignatureBudgetMs = 25000;

    // 跳转目标常量：与各 Dock 的页面目录登记保持一致（值是页面目录 id，不是界面文字）。
    inline const QString kDockProcess = QStringLiteral("process");
    inline const QString kDockStartup = QStringLiteral("startup");
    inline const QString kDockDriver = QStringLiteral("driver");
    inline const QString kPageProcessList = QStringLiteral("list");
    inline const QString kPageProcessDeepDetection = QStringLiteral("deep_detection");
    inline const QString kPageStartupOverview = QStringLiteral("startup.tab.overview");
    inline const QString kPageStartupHidden = QStringLiteral("startup.tab.hidden");
    inline const QString kPageStartupImageHijack = QStringLiteral("startup.tab.image_hijack");
    inline const QString kPageDriverModules = QStringLiteral("kernel_modules");
    inline const QString kFilterUnsigned = QStringLiteral("unsigned");
    inline const QString kFilterUntrusted = QStringLiteral("untrusted");
    inline const QString kFilterInvalidSignature = QStringLiteral("invalid_signature");
    inline const QString kFilterHidden = QStringLiteral("hidden");
    // kFilterAttention：需关注；进程“深度检测”页收到它时先跑首页同一组快速视图，只列出缺席于某个视图的进程。
    inline const QString kFilterAttention = QStringLiteral("attention");

    // CategoryOutcome 作用：单个类别一次检查的完整产出。
    // 并发执行时每个线程只写自己的 CategoryOutcome，全部结束后再按固定顺序合并进报告。
    struct CategoryOutcome
    {
        HealthCategoryResult result;     // result：类别结果（状态、计数、耗时）。
        QVector<HealthFinding> findings; // findings：本类别需要关注或提示的发现。
    };

    // ReportCategoryProgress 作用：空安全地报告一个类别的进度。
    // 调用方式：任意后台线程调用；sink.progress 为空时直接返回。
    // 入参 sink：回调集合；progress：进度值（category 字段必须已填）。
    void ReportCategoryProgress(const HealthCheckSink& sink, const HealthCategoryProgress& progress);

    // ReportSimpleProgress 作用：只报告 done/total 的简便写法。
    // 入参 sink：回调集合；category：类别；done/total：已完成量与总量（total <= 0 表示未知）。
    void ReportSimpleProgress(const HealthCheckSink& sink, HealthCategory category, qint64 done, qint64 total);

    // NotifyCategoryFinished 作用：空安全地交出一个类别的结果；回调抛出的异常在这里吞掉，不影响检查本身。
    // 入参 sink：回调集合；outcome：类别结果与发现。
    void NotifyCategoryFinished(const HealthCheckSink& sink, const CategoryOutcome& outcome);

    // CountFindingLevel 作用：按一条发现的判定等级累加类别计数，首页各类别共用同一条“需要关注”规则。
    // 规则：ks::ui::IsAttentionVerdict 为真（可疑、高危）计入 attention；提示（Notice）计入 notice；
    //      可信、无法检查、未检查两项都不计入。
    // 调用方式：定好 finding.level 之后调用一次；任意后台线程可用（纯计算，不碰界面）。
    // 入参 result：要累加的类别结果；level：这条发现的判定等级。
    void CountFindingLevel(HealthCategoryResult& result, ks::ui::VerdictLevel level);

    // SignatureVerifierCount 作用：计算签名校验可用的并发线程数（含调用线程本身）。
    // 规则：按逻辑处理器数的一半取值并限制在 2~4，且不超过待校验数量；至少为 1。
    // 入参 workItems：待校验的对象数；返回：线程数。
    int SignatureVerifierCount(std::size_t workItems);

    // RunBoundedParallel 作用：在至多 workerCount 个线程上（调用线程也参与）依次领取下标并执行 body。
    // 调用方式：阻塞直到全部线程结束；新线程启动后先降为“低于正常”优先级；
    //          每领取一个下标前调用 shouldStop，返回 true 时不再领取新下标；
    //          body 抛出的异常在线程内吞掉（调用方应在 body 内自行把该项记为失败）。
    // 入参 count：下标总数；workerCount：线程数上限；shouldStop：停止判断，可为空；body：处理单个下标。
    void RunBoundedParallel(std::size_t count, int workerCount, const std::function<bool()>& shouldStop,
        const std::function<void(std::size_t)>& body);

    // ScopedBelowNormalPriority 作用：在作用域内把当前线程降为“低于正常”优先级，离开时恢复原值。
    // 调用方式：在后台线程函数开头声明一个局部对象即可。
    class ScopedBelowNormalPriority final
    {
    public:
        ScopedBelowNormalPriority();
        ~ScopedBelowNormalPriority();
        ScopedBelowNormalPriority(const ScopedBelowNormalPriority&) = delete;
        ScopedBelowNormalPriority& operator=(const ScopedBelowNormalPriority&) = delete;

    private:
        int m_previousPriority = 0; // m_previousPriority：进入作用域前的线程优先级，读取失败时不恢复。
        bool m_restore = false;     // m_restore：离开时是否需要恢复。
    };

    // ProcessObjectText 作用：生成“名称 (PID n)”形式的对象文本，只含原始数据。
    // 入参 name：进程映像名；pid：进程 ID；返回：对象文本。
    QString ProcessObjectText(const QString& name, std::uint32_t pid);

    // ---- 各类别检查（每个函数只返回自己的结果，不写共享报告） ----

    // RunProcessSignatureCategory 作用：逐个进程读取映像路径，按路径去重后并发校验签名，再按快照顺序分类。
    // counters[0]：没有签名的进程数（提示）；counters[1]：签名校验失败的进程数（可疑）。
    CategoryOutcome RunProcessSignatureCategory(const ks::ui::AsyncOperationToken& token, const HealthCheckSink& sink);

    // RunHiddenProcessFastCategory 作用：用三种 R3 进程视图做快速交叉比对。
    // 进程快照（比对基准）不完整时记为失败；其它视图没有完整读取时记为不完整，counters 下标见 HiddenProcessCounterSlot。
    CategoryOutcome RunHiddenProcessFastCategory(const ks::ui::AsyncOperationToken& token, const HealthCheckSink& sink);

    // RunStartupCategory 作用：枚举全部启动项并按启动项页同一套判定分级统计；按阶段报告进度。
    CategoryOutcome RunStartupCategory(const ks::ui::AsyncOperationToken& token, const HealthCheckSink& sink);

    // RunDriverSignatureCategory 作用：枚举已加载内核模块并发校验签名，再按模块顺序分类。
    // 没有任何驱动得到签名结论时记为不完整，并置 DriverSignatureNoneVerified。
    CategoryOutcome RunDriverSignatureCategory(const ks::ui::AsyncOperationToken& token, const HealthCheckSink& sink);

    // RunSystemProtectionCategory 作用：只读查询代码完整性选项、内核调试器与安全启动状态。
    // 每个降级项按“提示”计入 notice，不计入需要关注。
    CategoryOutcome RunSystemProtectionCategory();
}
