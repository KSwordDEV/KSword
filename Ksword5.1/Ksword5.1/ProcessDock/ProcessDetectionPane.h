#pragma once

#include <QDateTime>
#include <QWidget>
#include "../ksword/process/process.h"
#include <unordered_set>

class QTableView;
class QCheckBox;
#include "ProcessDetectionSummary.h"

#include <functional>
#include <memory>

namespace ksword::detection
{
    struct ScanInputs;
    struct DetectionSelection;
    struct ProcessEnumeration
    {
        std::vector<ks::process::ProcessRecord> records;
        std::unordered_set<std::uint32_t> kernelOnly;
        std::vector<QStringList> reports;
        QString userMethod;
        int complete = 0, partial = 0, failed = 0;
    };
    using EnumerationReady = std::function<void(std::shared_ptr<const ProcessEnumeration>)>;
    using EnumerateProcesses = std::function<ProcessEnumeration(int, bool, const EnumerationReady&)>;

    // DetectionRunState 作用：一次检测的运行阶段，供“进程列表”结果页的页底摘要行使用。
    enum class DetectionRunState
    {
        Running = 0, // Running：检测已提交，正在采集（期间的预览结果只更新计数）。
        Finished,    // Finished：检测完成，结果已写入各结果页。
        Cancelled,   // Cancelled：用户取消了检测。
        Failed       // Failed：检测中途出错。
    };

    // DetectionRunSummary 作用：一次检测的运行概况。
    // Finished 时字段齐全；Running / Failed 只有 state 有意义；Cancelled 另带 previewShown。
    struct DetectionRunSummary
    {
        DetectionRunState state = DetectionRunState::Running; // state：运行阶段。
        QDateTime startedUtc;         // startedUtc：本次检测开始时间（UTC），未知时无效。
        qint64 elapsedMs = -1;        // elapsedMs：本次检测耗时毫秒，未知为 -1。
        int complete = 0;             // complete：完整运行的方法数（含常规进程枚举）。
        int partial = 0;              // partial：只完成一部分的方法数。
        int unavailable = 0;          // unavailable：不可用的方法数。
        int failed = 0;               // failed：失败的方法数。
        int cancelled = 0;            // cancelled：被取消的方法数。
        bool usable = false;          // usable：至少一种方法返回了结果。
        bool quick = false;           // quick：是否为首页同款快速视图比对。
        bool quickComparable = false; // quickComparable：快速比对的基准（进程快照）完整读取，比对结果可用。
        int quickIncompleteViews = 0; // quickIncompleteViews：快速比对中没有完整读取的视图数。
        bool previewShown = false;    // previewShown：取消前是否已经显示过部分结果。
    };

    class ProcessDetectionPane final : public QWidget
    {
    public:
        // 构造函数入参 processListFilter：进程列表的判定筛选标签，与 tree 一样放进工具行，只在“进程列表”结果页显示；
        // 筛选变化由调用方负责重新显示。
        // 入参 processListFooter：进程列表页底区（说明条与摘要行），放在结果区下方，同样只在“进程列表”结果页显示；可为空。
        explicit ProcessDetectionPane(QTableView* processes, QCheckBox* tree, QWidget* processListFilter, QWidget* processListFooter, std::function<void()> refreshTree, const QList<int>& snapshotColumns, EnumerateProcesses enumerate, QWidget* parent);
        ~ProcessDetectionPane() override;

        void runSelected();
        // runQuickViewComparison 作用：用首页“隐藏进程（快速）”相同的三种进程视图（进程快照、线程归属、桌面窗口）
        // 做交叉比对，不对比内核、不生成转储；结论（差异数量、检查是否完整）由进程列表的页底摘要行显示。
        // 调用方式：首页带 attention 跳转到深度检测页时调用；返回：已开始为 true，已有检测在运行时为 false。
        bool runQuickViewComparison();
        // clearProcessSearch 作用：清空“进程列表”结果页的文字搜索，避免搜索藏掉计数里的行。
        void clearProcessSearch();
        // showProcessList 作用：切到“进程列表”结果页（首页跳转后让用户直接看到筛选后的进程）。
        void showProcessList();
        void setReportChanged(std::function<void(const ProcessEnumeration&, const ProcessObservations&)> callback);
        // setRunStateChanged 作用：登记运行阶段回调（开始、完成、取消、出错各通知一次），供页底摘要行显示结论。
        // 入参 callback：在界面线程调用，参数为本次运行概况；传空函数表示不再通知。
        void setRunStateChanged(std::function<void(const DetectionRunSummary&)> callback);

    private:
        // startRun 作用：按给定方法与输入提交一次检测（runSelected 与 runQuickViewComparison 共用）。
        // 入参 methods：检测方法；scanInputs：采集输入；strategy：进程遍历策略；compareKernel：是否对比内核进程；
        // captureDump/includeUserPages：是否生成转储、转储是否含用户页；quickViewComparison：是否为快速视图比对。
        void startRun(const DetectionSelection& methods, const ScanInputs& scanInputs, int strategy, bool compareKernel,
            bool captureDump, bool includeUserPages, bool quickViewComparison);

        struct State;
        std::unique_ptr<State> m_state;
    };
}
