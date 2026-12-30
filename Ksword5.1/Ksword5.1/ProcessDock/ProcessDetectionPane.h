#pragma once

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
    class ProcessDetectionPane final : public QWidget
    {
    public:
        // 构造函数入参 differencesOnly：“只看视图差异”勾选框，与 tree 一样放进进程列表工具行，
        // 只在“进程列表”结果页显示；勾选变化由调用方负责重新显示。
        explicit ProcessDetectionPane(QTableView* processes, QCheckBox* tree, QCheckBox* differencesOnly, std::function<void()> refreshTree, const QList<int>& snapshotColumns, EnumerateProcesses enumerate, QWidget* parent);
        ~ProcessDetectionPane() override;

        void runSelected();
        // runQuickViewComparison 作用：用首页“隐藏进程（快速）”相同的三种进程视图（进程快照、线程归属、桌面窗口）
        // 做交叉比对，不对比内核、不生成转储；完成后状态行先写“N 个进程只在部分视图出现”。
        // 调用方式：首页带 attention 跳转到深度检测页时调用；返回：已开始为 true，已有检测在运行时为 false。
        bool runQuickViewComparison();
        // clearProcessSearch 作用：清空“进程列表”结果页的文字搜索，避免搜索藏掉计数里的行。
        void clearProcessSearch();
        // showProcessList 作用：切到“进程列表”结果页（首页跳转后让用户直接看到筛选后的进程）。
        void showProcessList();
        void setReportChanged(std::function<void(const ProcessEnumeration&, const ProcessObservations&)> callback);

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
