#pragma once

// ============================================================
// DiskRangeToolsPanel.h
// 作用：
// 1) 磁盘编辑器“搜索/镜像/扫描”子页：先选操作，再只显示该操作需要的参数；
// 2) 参数页使用共享 ParameterWorkspace + ParameterForm：操作类型、目标范围、操作参数、文件四个分区，
//    执行按钮固定在底部动作栏（写盘用危险色按钮，并需先勾选确认）；
// 3) 结果区在首次执行前显示空态说明；执行期间显示字节进度与停止按钮，完成后显示本次结果的
//    操作、磁盘、范围与时间，搜索命中进表格，其它明细进项目内置编辑器；
// 4) 页面只负责收集参数与展示结果，读写算法在 DiskRangeJobs，忙碌状态与日志由 DiskEditorTab 提供。
//
// 文件划分：
// - DiskRangeToolsPanel.cpp：界面构造、模式切换、范围填充与文件选择；
// - DiskRangeToolsPanel.Run.cpp：参数读取、后台执行、进度投递、停止与结果展示。
// ============================================================

#include "DiskAdvancedModels.h"
#include "DiskEditorModels.h"
#include "DiskRangeJobs.h"
#include "DiskTaskProgress.h"

#include <QString>
#include <QWidget>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <utility>
#include <vector>

class CodeEditorWidget;
class QCheckBox;
class QGroupBox;
class QLabel;
class QLineEdit;
class QPushButton;
class QTableView;

namespace ks::ui
{
    class EnumValueCombo;
    class InlineProgressStrip;
    class NumericValueEdit;
    class ParameterFieldRow;
    class ParameterWorkspace;
    template<typename RowT> class FlatTableModel;
}

namespace ks::misc
{
    // DiskSearchDisplayRow：搜索结果表的一行（序号 + 命中）。
    struct DiskSearchDisplayRow
    {
        std::size_t ordinal = 0;  // ordinal：从 1 开始的命中序号。
        DiskSearchResult hit;     // hit：命中偏移与附近预览字节。
    };

    // DiskRangeOperation：范围工具的六种操作，数值同时用作操作下拉框的选项值。
    enum class DiskRangeOperation : int
    {
        Search = 0, // Search：搜索字节或文本。
        Hash,       // Hash：计算范围哈希。
        Export,     // Export：导出镜像文件。
        Import,     // Import：把文件写入磁盘（写盘，危险）。
        Compare,    // Compare：对比磁盘范围与文件。
        Scan        // Scan：坏道读扫。
    };

    // DiskRangeToolsHost 作用：
    // - 页面依赖的宿主能力，由 DiskEditorTab 以回调形式提供；
    // - 全部回调只在 UI 线程调用。
    struct DiskRangeToolsHost
    {
        std::function<const DiskDeviceInfo*()> currentDisk;            // currentDisk：当前磁盘，未选择返回 nullptr。
        std::function<const DiskPartitionInfo*()> currentPartition;    // currentPartition：当前分区，未选择返回 nullptr。
        std::function<std::pair<std::uint64_t, std::uint64_t>()> currentReadRange; // currentReadRange：顶部读取范围（偏移, 长度）。
        std::function<bool()> readOnlyProtected;                       // readOnlyProtected：顶部只读保护是否开启。
        std::function<bool()> requireSectorAligned;                    // requireSectorAligned：写入是否强制扇区对齐。
        std::function<bool()> tryBeginBusy;                            // tryBeginBusy：占用页面忙碌状态，已忙返回 false。
        std::function<void()> endBusy;                                 // endBusy：释放页面忙碌状态并恢复按钮。
        std::function<void(const QString&)> appendLog;                 // appendLog：写入右侧操作日志。
        std::function<void(const QString&)> setStatus;                 // setStatus：更新页面底部状态文字（已含“状态：”前缀）。
        std::function<void(std::uint64_t)> jumpToOffset;               // jumpToOffset：跳到绝对偏移并读取到十六进制视图。
        std::function<void()> refreshStructureAfterWrite;              // refreshStructureAfterWrite：写盘后刷新结构解析。
    };

    // DiskRangeToolsPanel 说明：
    // - 输入：宿主回调与用户在参数区填写的参数；
    // - 处理逻辑：校验参数 → 占用忙碌状态 → 后台执行 DiskRangeJobs → 节流投递进度 → 回主线程展示结果；
    // - 返回行为：无业务返回值，结果显示在结果区、日志与状态栏。
    class DiskRangeToolsPanel final : public QWidget
    {
    public:
        // 构造函数：host 为宿主回调；parent 为承载子页的父控件。
        explicit DiskRangeToolsPanel(DiskRangeToolsHost host, QWidget* parent = nullptr);

        // 析构函数：停止仍在进行的只读任务；写盘任务继续完成（与原行为一致），结果写入框架日志。
        ~DiskRangeToolsPanel() override;

        // setHostBusy：宿主忙碌状态变化时调用（读取/写回/刷新/本页任务都会触发）。
        // 传入：busy 为 true 时禁用执行与填充按钮；停止按钮不受影响。
        void setHostBusy(bool busy);

        // setReadOnlyProtection：顶部只读保护变化时调用，刷新写盘确认与按钮可用状态。
        void setReadOnlyProtection(bool readOnly);

    private:
        // ---------- DiskRangeToolsPanel.cpp：界面与模式 ----------

        // initializeUi：创建参数工作区、四个分区、动作栏与结果区。
        void initializeUi();
        // createOperationSection：创建“操作类型”分区，返回分组控件。
        QGroupBox* createOperationSection();
        // createRangeSection：创建“目标范围”分区，返回分组控件。
        QGroupBox* createRangeSection();
        // createParameterSection：创建“操作参数”分区，返回分组控件。
        QGroupBox* createParameterSection();
        // createFileSection：创建“文件”分区，返回分组控件。
        QGroupBox* createFileSection();
        // createActionBar：在固定动作栏放入写盘确认、执行与写入按钮。
        void createActionBar();
        // createResultArea：在结果区放入进度条、结果标题、摘要、搜索表与明细编辑器。
        void createResultArea();
        // initializeConnections：连接操作切换、范围填充、文件选择、执行与表格跳转。
        void initializeConnections();

        // currentOperation：返回操作下拉框当前选择的操作。
        DiskRangeOperation currentOperation() const;
        // applyOperationMode：按当前操作显示/隐藏字段，更新文件行文字与执行按钮。
        void applyOperationMode();
        // refreshActionState：按忙碌、只读保护与写盘确认刷新按钮可用状态。
        void refreshActionState();
        // fillRangeFromSelection：用顶部读取范围或当前分区填入偏移与长度。
        void fillRangeFromSelection(bool usePartitionRange);
        // browseFile：按当前操作打开保存或打开文件对话框并填入路径。
        void browseFile();

        // ---------- DiskRangeToolsPanel.Run.cpp：执行与结果 ----------

        // JobRequest：一次后台任务的界面侧描述。
        struct JobRequest
        {
            DiskRangeOperation operation = DiskRangeOperation::Search; // operation：操作类型。
            QString taskName;          // taskName：日志与提示中使用的任务名（中文源文，如“搜索”）。
            QString stageTemplate;     // stageTemplate：进度阶段模板（中文源文，含 %1/%2 字节数）。
            QString targetText;        // targetText：结果标题中的磁盘与范围说明。
            std::uint64_t plannedTotal = 0; // plannedTotal：开始时已知的总字节数，0 表示未知。
            bool writesDisk = false;   // writesDisk：是否写盘；写盘任务页面关闭时不停止。
        };
        // JobFunction：在后台线程执行的任务体，返回带停止标记的结果。
        using JobFunction = std::function<DiskRangeJobOutcome(const DiskJobControl&)>;

        // executeCurrentOperation：执行按钮入口，按当前操作分派。
        void executeCurrentOperation();
        // readTargetRange：读取并校验偏移/长度；needLength=false 时只校验偏移（导入）。
        bool readTargetRange(bool needLength, std::uint64_t& offsetOut, std::uint64_t& lengthOut);
        // readCountField：读取十进制数量字段；无效时提示并返回 false。
        bool readCountField(ks::ui::NumericValueEdit* edit, const QString& fieldLabel, std::uint64_t& valueOut);
        // runSearch / runHash / runExport / runImport / runCompare / runScan：收集参数并启动对应任务。
        void runSearch();
        void runHash();
        void runExport();
        void runImport();
        void runCompare();
        void runScan();
        // startJob：占用忙碌状态、准备进度与停止，并在后台线程执行 job。
        void startJob(const JobRequest& request, JobFunction job);
        // applyJobProgress：主线程收到节流后的进度；generation 不是当前任务时丢弃。
        void applyJobProgress(std::uint64_t generation, std::uint64_t doneBytes, std::uint64_t totalBytes);
        // applyJobOutcome：主线程收到任务结果，更新结果区、日志、状态并释放忙碌状态。
        void applyJobOutcome(std::uint64_t generation, DiskRangeJobOutcome outcome);
        // showSearchRows：把搜索命中写入结果表（右键菜单打开时延后提交）。
        void showSearchRows(std::vector<DiskSearchResult> hits);

        DiskRangeToolsHost m_host;                              // m_host：宿主回调。
        ks::ui::ParameterWorkspace* m_workspace = nullptr;      // m_workspace：参数/动作/结果三区骨架。

        ks::ui::EnumValueCombo* m_operationCombo = nullptr;     // m_operationCombo：操作类型选择。
        ks::ui::ParameterFieldRow* m_readOnlyNoteRow = nullptr; // m_readOnlyNoteRow：导入且只读保护开启时的提示行。

        QGroupBox* m_rangeGroup = nullptr;                      // m_rangeGroup：目标范围分区。
        ks::ui::NumericValueEdit* m_offsetEdit = nullptr;       // m_offsetEdit：起始偏移（默认十六进制）。
        ks::ui::NumericValueEdit* m_lengthEdit = nullptr;       // m_lengthEdit：处理长度（默认十六进制）。
        ks::ui::ParameterFieldRow* m_lengthRow = nullptr;       // m_lengthRow：长度行，导入时隐藏。
        QPushButton* m_useSelectionButton = nullptr;            // m_useSelectionButton：填入顶部读取范围。
        QPushButton* m_usePartitionButton = nullptr;            // m_usePartitionButton：填入所选分区范围。

        QGroupBox* m_parameterGroup = nullptr;                  // m_parameterGroup：操作参数分区。
        QLineEdit* m_patternEdit = nullptr;                     // m_patternEdit：搜索内容。
        ks::ui::ParameterFieldRow* m_patternRow = nullptr;      // m_patternRow：搜索内容行。
        ks::ui::EnumValueCombo* m_patternModeCombo = nullptr;   // m_patternModeCombo：搜索内容格式。
        ks::ui::ParameterFieldRow* m_patternModeRow = nullptr;  // m_patternModeRow：内容格式行。
        ks::ui::NumericValueEdit* m_maxHitsEdit = nullptr;      // m_maxHitsEdit：最多命中条数（十进制）。
        ks::ui::ParameterFieldRow* m_maxHitsRow = nullptr;      // m_maxHitsRow：最多命中行。
        ks::ui::EnumValueCombo* m_hashAlgorithmCombo = nullptr; // m_hashAlgorithmCombo：哈希算法。
        ks::ui::ParameterFieldRow* m_hashAlgorithmRow = nullptr; // m_hashAlgorithmRow：哈希算法行。
        ks::ui::NumericValueEdit* m_maxDifferencesEdit = nullptr; // m_maxDifferencesEdit：最多记录差异数（十进制）。
        ks::ui::ParameterFieldRow* m_maxDifferencesRow = nullptr; // m_maxDifferencesRow：差异上限行。
        ks::ui::NumericValueEdit* m_blockSizeEdit = nullptr;    // m_blockSizeEdit：读扫块大小（十进制字节）。
        ks::ui::ParameterFieldRow* m_blockSizeRow = nullptr;    // m_blockSizeRow：块大小行。

        QGroupBox* m_fileGroup = nullptr;                       // m_fileGroup：文件分区。
        QLineEdit* m_fileEdit = nullptr;                        // m_fileEdit：镜像/写入来源/对比文件路径。
        QPushButton* m_browseButton = nullptr;                  // m_browseButton：选择文件按钮。
        ks::ui::ParameterFieldRow* m_fileRow = nullptr;         // m_fileRow：文件行，标签与说明随操作变化。

        QCheckBox* m_writeAcknowledgeCheck = nullptr;           // m_writeAcknowledgeCheck：写盘前的确认勾选，仅导入时显示。
        QPushButton* m_executeButton = nullptr;                 // m_executeButton：只读操作的执行按钮（强调色）。
        QPushButton* m_writeButton = nullptr;                   // m_writeButton：导入写盘按钮（危险色）。

        ks::ui::InlineProgressStrip* m_progressStrip = nullptr; // m_progressStrip：结果区顶部的字节进度与停止按钮。
        QLabel* m_resultHeaderLabel = nullptr;                  // m_resultHeaderLabel：本次结果对应的操作/磁盘/范围/时间。
        QLabel* m_resultSummaryLabel = nullptr;                 // m_resultSummaryLabel：本次结果摘要（失败/停止使用提醒色）。
        QTableView* m_searchResultTable = nullptr;              // m_searchResultTable：搜索命中表。
        ks::ui::FlatTableModel<DiskSearchDisplayRow>* m_searchResultModel = nullptr; // m_searchResultModel：搜索命中模型。
        CodeEditorWidget* m_resultDetailEdit = nullptr;         // m_resultDetailEdit：差异、失败块等明细。

        bool m_hostBusy = false;                                // m_hostBusy：宿主是否忙碌（含本页任务）。
        bool m_readOnly = true;                                 // m_readOnly：顶部只读保护是否开启。
        bool m_running = false;                                 // m_running：本页是否有任务在后台执行。
        bool m_runningWritesDisk = false;                       // m_runningWritesDisk：进行中的任务是否写盘。
        std::uint64_t m_runGeneration = 0;                      // m_runGeneration：任务代次，旧任务的迟到进度/结果被丢弃。
        DiskCancelFlag m_activeCancelFlag;                      // m_activeCancelFlag：进行中任务的停止标志。
        JobRequest m_activeRequest;                             // m_activeRequest：进行中任务的描述。
    };
}
