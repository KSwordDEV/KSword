#include "../UI/StructuredFieldView.h"
#pragma once

// ============================================================
// MinidumpDock.h
// 作用：
// - 提供“转储分析”页：打开并解析 Windows 转储文件；
// - 支持用户态 MDMP minidump（应用崩溃转储）与内核 PAGEDUMP/PAGEDU64
//   转储（蓝屏 DMP，含 C:\Windows\Minidump 小型转储），以及内存页
//   “Dump内存到文件”导出的 KMDUMP1 进程内存转储（.kmdump，只含区域与字节）；
// - 展示诊断结论、肇事模块候选、概览、异常/停止码、调用栈、寄存器、
//   流目录、模块/驱动、线程、内存、原始内存预览、句柄、已卸载模块与全文报告；
//   解析在线程池执行，不阻塞 UI。
// 调用方式：
// - MainWindow 按 dockKey "minidump" 懒加载创建本控件；
// - 用户通过工具栏选择文件后自动解析，也可回车/点解析按钮重析。
// ============================================================

#include <QString>
#include <QStringList>
#include <QWidget>
#include "../UI/PageNavigationCatalog.h"
#include <QSet>

#include <atomic>
#include <cstdint>
#include <memory>
#include <functional>
#include <unordered_map>

class CodeEditorWidget;
class QEvent;
class QShowEvent;
class QLabel;
class QLineEdit;
class QPoint;
class QPushButton;
class QTabWidget;
class QTableWidget;
class QTextBrowser;
class DumpMemoryView;
struct MinidumpAsyncState;
struct MinidumpExportRequest;
struct MinidumpExportResult;
namespace ks::ui { class AsyncOperation; }
struct MinidumpTableProjectionState;

namespace ks::minidump
{
    struct DumpParseResult;
}

// MinidumpDock 作用：转储分析页的根控件；负责工具栏、状态栏与结果页签。
class MinidumpDock final : public QWidget
{
public:
    static ks::ui::PageNavigationCatalog navigationCatalog(const MinidumpDock* existing = nullptr);
    // Complete initial searchable body; pure translated values, no page or dump creation.
    static QVector<ks::ui::PageSearchBodyText> coldSearchBody();
    QWidget* activateNavigationDescriptor(const QString& id);

    // 构造函数作用：建立界面并进入“等待选择转储文件”状态。
    // 参数 parent：Qt 父控件；返回值：无。
    explicit MinidumpDock(QWidget* parent = nullptr);

    // 析构函数作用：使尚未回到 UI 线程的异步解析结果失效。
    ~MinidumpDock() override;

    // openDumpFile 作用：由外部指定转储文件并立即开始解析。
    // 参数 filePath：转储文件完整路径；返回值：无。
    // 供 MainWindow 的"发现新转储"询问弹窗在用户确认后调用，
    // 以及 MinidumpNavigation 的“在转储分析中打开”跳转调用；解析进行中时弹窗说明并保持原路径。
    void openDumpFile(const QString& filePath);

protected:
    // changeEvent 作用：语言切换时重译固定控件并重绘已有解析结果。
    // 参数 event：Qt 事件；返回值：无。
    void changeEvent(QEvent* event) override;
    void showEvent(QShowEvent* event) override;

private:
    // 以下函数负责构建/重译界面、选择文件、启动异步解析与导出报告。
    void buildUi();
    void retranslateUi();
    void chooseFile();
    void beginParse();
    void exportReport();

    // showCrashHistory 作用：“查看崩溃历史”按钮的处理函数，无需转储文件即可查看系统崩溃时间线。
    // 调用方式：仅由 m_crashHistoryButton 的 clicked 信号触发；返回值：无。
    // 已解析成功且带崩溃历史页时直接切到该页；否则在线程池读取系统日志，
    // 结果经 finishCrashHistory 回到 UI 线程。
    void showCrashHistory();

    // finishCrashHistory 作用：在 UI 线程接收崩溃历史读取结果并刷新页面。
    // parseGeneration：发起时的解析代次，代次变化说明期间有新解析，结果作废；
    // base：发起时显示的成功解析结果（可为空），用于判断当前结果是否已被替换；
    // result：带崩溃历史的新结果（base 的副本或只含时间线的结果）；
    // errorText：读日志失败原因，成功时为空；返回值：无。
    void finishCrashHistory(
        std::uint64_t parseGeneration,
        std::shared_ptr<const ks::minidump::DumpParseResult> base,
        std::shared_ptr<ks::minidump::DumpParseResult> result,
        QString errorText);

    // finishParse 作用：仅接收当前 generation 的后台解析结果并更新 UI。
    // generation：任务代次；result：自包含的解析结果。
    void finishParse(
        std::uint64_t generation,
        std::shared_ptr<ks::minidump::DumpParseResult> result);

    // renderResult 作用：把解析结果渲染为概览、异常、流、模块等页签。
    // 参数 result：解析结果；返回值：无。实现位于 MinidumpDock.Tables.cpp。
    void renderResult(const ks::minidump::DumpParseResult& result);
    void projectResult(const ks::minidump::DumpParseResult& result, QWidget* targetPage);
    void registerResultTab(QWidget* page, const char* key, const char* sourceTitle);
    QString rawMemoryNavigationId(std::size_t index) const;
    QString rawMemoryNavigationTitle(std::size_t index) const;
    void renderCurrentResultPage();
    void renderCurrentRawMemoryPage();
    void retranslateResultPages();
    void requestReportDocument();
    void startResultTableFill(QTableWidget* table, int totalRows, std::function<void(int)> fillRow);
    void scheduleResultTableFill();
    void continueResultTableFill();
    void cancelResultTableFills();
    void restoreResultProjectionStatus();
    QTableWidget* currentResultTable() const;
    // resultViewProgressKey 作用：返回“结果视图”进度行的登记名；全文报告生成与结果表分批填充共用，
    // 按 InlineProgressRun 轮次号区分。调用方式：FindInlineProgressStrip(this, resultViewProgressKey())。
    static QString resultViewProgressKey();

    // promptKswordRelatedCrash 作用：解析结果指向 KSword 自身组件时引导上报。
    // 参数 result：解析结果；返回值：无。
    // 只在命中肇事候选/调用栈/已卸载表时弹出——仅出现在已加载模块表里
    // 不构成证据，KSword 运行期间它必然在表里。
    void promptKswordRelatedCrash(const ks::minidump::DumpParseResult& result);

    // clearResultTabs 作用：移除全部结果页签（控件复用，不销毁）。
    void clearResultTabs();

    // ---- 结果表右键与双击动作；实现位于 MinidumpDock.ResultMenus.cpp ----
    // installResultMenus 作用：给带地址列的结果表接上“在内存视图中查看”右键菜单，
    // 给崩溃历史表接上“解析这个转储”右键菜单与双击动作。
    // 调用方式：buildUi 预创建全部表格后调用一次；返回值：无。
    void installResultMenus();

    // showAddressTableMenu 作用：弹出地址结果表的右键菜单。
    // 参数 table：被右键的结果表；position：右键位置（表格视口坐标）。
    // 弹菜单前冻结当前解析结果和这一行的各个地址，点击时不再读取当前选中行。
    void showAddressTableMenu(QTableWidget* table, const QPoint& position);

    // showCrashHistoryMenu 作用：弹出崩溃历史表的右键菜单。
    // 参数 position：右键位置（表格视口坐标）；弹菜单前冻结这一行的转储路径。
    void showCrashHistoryMenu(const QPoint& position);

    // activateCrashHistoryRow 作用：双击（或无鼠标模式回车）崩溃历史行时解析该行的转储。
    // 参数 row：被双击的行号；没有转储的记录保持无动作。
    void activateCrashHistoryRow(int row);

    // activateMemoryRegionRow 作用：双击（或无鼠标模式回车）内存区域行时，切到内存查看器并定位到该区域起始地址。
    // 参数 row：被双击的行号；表格未填完或区域没有保存字节时保持无动作，原因见右键菜单的悬停说明。
    void activateMemoryRegionRow(int row);

    // openCrashHistoryDump 作用：执行前复核解析状态与文件存在，再走现有 openDumpFile 流程。
    // 参数 dumpPath：弹菜单或双击时冻结的转储路径；返回值：无，失败时弹窗说明原因。
    void openCrashHistoryDump(const QString& dumpPath);

    // jumpToMemoryView 作用：切到“内存查看器”页签并读取 address 所在页。
    // 参数 snapshot：弹菜单时冻结的解析结果，期间结果被替换则拒绝跳转并提示；
    // address：目标虚拟地址，不在转储保存的内存里时弹窗说明原因。
    void jumpToMemoryView(
        const std::shared_ptr<const ks::minidump::DumpParseResult>& snapshot,
        std::uint64_t address);

    // isResultTableCurrent 作用：判断表格是否已按当前解析结果填完。
    // 参数 table：结果表；返回 true 时表格行号与 m_lastResult 中同类记录的下标一一对应。
    bool isResultTableCurrent(QTableWidget* table) const;

    // createReadOnlyTable 作用：创建统一风格的只读表格；调用方负责填充。
    // 参数 parent：父控件；返回值：新表格。实现位于 MinidumpDock.Tables.cpp。
    QTableWidget* createReadOnlyTable(QWidget* parent = nullptr) const;

    // createStructuredTablePage 作用：为宽表建立互补 A/B/C 列组预设与
    // 表头右键逐列显隐菜单；5 列以内直接返回原表。
    // 参数 table：目标表格；columnCount：列数；返回值：包装后的页面控件。
    QWidget* createStructuredTablePage(QTableWidget* table, int columnCount) const;

    // buildReportText 作用：把解析结果拼成全文报告（中文规范文本）。
    // 参数 result：解析结果；返回值：报告文本。实现位于 MinidumpDock.Tables.cpp。
    static ks::ui::FieldDocument buildReportText(const ks::minidump::DumpParseResult& result);
    static MinidumpExportResult exportReportSnapshot(const MinidumpExportRequest& request);

    // 以下辅助函数统一处理本地化与状态栏。
    QString translated(const char* key, const char* fallback) const;
    void setStatus(const char* key, const char* fallback, const QStringList& arguments = {});
    void refreshStatus();
    void setBusy(bool busy);

    QLabel* m_pathLabel = nullptr;      // m_pathLabel：目标路径字段标题。
    QLineEdit* m_pathEdit = nullptr;    // m_pathEdit：当前转储文件路径。
    QLabel* m_symbolPathLabel = nullptr;   // m_symbolPathLabel：符号路径字段标题。
    QLineEdit* m_symbolPathEdit = nullptr; // m_symbolPathEdit：符号搜索路径，留空则用本地默认路径。
    QPushButton* m_browseButton = nullptr;   // m_browseButton：打开文件选择器。
    QPushButton* m_systemDirButton = nullptr; // m_systemDirButton：定位系统蓝屏转储目录。
    QPushButton* m_crashHistoryButton = nullptr; // m_crashHistoryButton：不打开转储，直接查看系统崩溃时间线。
    QPushButton* m_parseButton = nullptr;    // m_parseButton：启动解析。
    QPushButton* m_exportButton = nullptr;   // m_exportButton：导出全文报告。
    QLabel* m_statusLabel = nullptr;    // m_statusLabel：展示当前任务及最终结果。

    QTabWidget* m_resultTabs = nullptr; // m_resultTabs：解析结果页签容器。
    // m_analysisView：诊断结论页。
    // 这里刻意不用表格：结论是"一句话判断 + 证据链 + 建议"这种叙述性内容，
    // 塞进"项目-内容"两列会让每条证据都重复一遍"发现"二字，关键结论也淹没在行里。
    QTextBrowser* m_analysisView = nullptr;
    QTableWidget* m_blameTable = nullptr;     // m_blameTable：肇事模块候选表。
    QTableWidget* m_stackTable = nullptr;     // m_stackTable：疑似调用栈表。
    QTableWidget* m_registerTable = nullptr;  // m_registerTable：崩溃点寄存器表。
    QTableWidget* m_overviewTable = nullptr;  // m_overviewTable：概览“属性-值”表。
    QTableWidget* m_exceptionTable = nullptr; // m_exceptionTable：异常/停止码详情表。
    QTableWidget* m_executionContextTable = nullptr; // m_executionContextTable：崩溃现场 CPU/线程/进程快照表。
    QTableWidget* m_streamTable = nullptr;    // m_streamTable：流目录/TRIAGE 布局表。
    QTableWidget* m_moduleTable = nullptr;    // m_moduleTable：模块/驱动表。
    QTableWidget* m_threadTable = nullptr;    // m_threadTable：线程表。
    QTableWidget* m_memoryTable = nullptr;    // m_memoryTable：内存区域表。
    QTableWidget* m_handleTable = nullptr;    // m_handleTable：句柄表。
    QTableWidget* m_unloadedTable = nullptr;  // m_unloadedTable：已卸载模块表。
    QTableWidget* m_symbolTable = nullptr;    // m_symbolTable：逐模块符号匹配状态表。
    QTableWidget* m_poolTagTable = nullptr;   // m_poolTagTable：池标记候选与归属表。
    QTableWidget* m_crashHistoryTable = nullptr; // m_crashHistoryTable：系统崩溃时间线表。
    QWidget* m_stackPage = nullptr;     // m_stackPage：调用栈表的 A/B/C 包装页。
    QWidget* m_modulePage = nullptr;    // m_modulePage：模块表的 A/B/C 包装页。
    QWidget* m_threadPage = nullptr;    // m_threadPage：线程表的 A/B/C 包装页。
    QWidget* m_memoryPage = nullptr;    // m_memoryPage：内存表的 A/B/C 包装页。
    QWidget* m_handlePage = nullptr;    // m_handlePage：句柄表的 A/B/C 包装页。
    QTabWidget* m_rawMemoryTabs = nullptr; // 已验证 TRIAGE 字节块的只读分页预览。
    DumpMemoryView* m_memoryView = nullptr; // m_memoryView：按虚拟地址重开 DMP 的只读内存查看器。
    ks::ui::StructuredFieldView* m_reportEditor = nullptr; // m_reportEditor：全文报告只读编辑器。

    std::shared_ptr<ks::minidump::DumpParseResult> m_lastResult; // m_lastResult：语言切换时重绘的最近结果。
    QString m_statusKey;        // m_statusKey：当前状态对应的语言包键。
    QString m_statusFallback;   // m_statusFallback：语言包缺失时使用的中文文本。
    QStringList m_statusArguments; // m_statusArguments：依次替换状态文本中的占位符。
    std::atomic<std::uint64_t> m_parseGeneration{ 0 }; // m_parseGeneration：淘汰过期解析回调。
    std::shared_ptr<MinidumpAsyncState> m_asyncState; // m_asyncState：跨线程投递时保护 owner 生命周期。
    QSet<QWidget*> m_projectedResultPages;
    QSet<int> m_projectedRawMemoryBlocks;
    std::unordered_map<QTableWidget*, std::shared_ptr<MinidumpTableProjectionState>> m_resultTableProjections;
    std::uint64_t m_resultProjectionGeneration = 0;
    bool m_resultTableTickPending = false;
    QString m_projectionPreviousStatusKey;
    QString m_projectionPreviousStatusFallback;
    QStringList m_projectionPreviousStatusArguments;
    QString m_historyPreviousStatusKey;          // m_historyPreviousStatusKey：开始读取崩溃历史前的状态键，停止读取时恢复。
    QString m_historyPreviousStatusFallback;     // m_historyPreviousStatusFallback：上述状态的中文源文。
    QStringList m_historyPreviousStatusArguments; // m_historyPreviousStatusArguments：上述状态的占位符参数。
    bool m_buildingResultCatalog = false;
    bool m_buildingRawMemoryCatalog = false;
    std::unique_ptr<ks::ui::AsyncOperation> m_exportOperation;
    std::unique_ptr<ks::ui::AsyncOperation> m_reportBuildOperation;
    std::shared_ptr<const ks::minidump::DumpParseResult> m_cachedReportSource;
    std::shared_ptr<const ks::ui::FieldDocument> m_cachedReportDocument;
    bool m_parseBusy = false;   // m_parseBusy：解析任务是否正在运行。
    bool m_historyBusy = false; // m_historyBusy：崩溃历史读取任务是否正在运行。
};
