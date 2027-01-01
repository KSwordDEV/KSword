#pragma once

#include "ArchivedSampleAnalysis.h"
#include "OfflineSegmentReader.h"
#include "OfflineObjectEvidence.h"
#include "SegmentEventPresentation.h"
#include "ToolbarCapabilities.h" // OverviewScreen：三屏判定结果，作为成员保存最近一次应用的屏。
#include "CaptureEndState.h" // 结束监控的阶段与没完成的收尾项，运行屏的按钮、进度行与说明区共用。

#include <QSet>
#include <QList>
#include <QPointer>
#include <QJsonObject>
#include <functional>
#include <QWidget>
#include <memory>

class QCheckBox;
class QComboBox;
class QDialog;
class QLabel;
class QLineEdit;
class QButtonGroup;
class QMenu;
class QModelIndex;
class QPushButton;
class QShortcut;
class QSplitter;
class QStackedWidget;
class QTableView;
class QTimer;
class QToolButton;
class QTreeView;

namespace ks::ui
{
    class AsyncOperation;
    class FlowLayout;
    class InlineProgressStrip;
    class ResultTableHost;
    class StructuredFieldView;
    struct FieldDocument;
}

namespace ks::behavior_analysis
{
    struct PassiveApiCaptureReceipt; // 原采集发布值，导航只借用该回执，不获得控制资格。
    class ArchiveRelationModel;
    class SegmentTableModel;
    class SegmentWaterfall;
    class BehaviorAnalysisPropagationGraph;
    class OverviewMonitorFilters;
    class LiveEtwCapture;
    class PassiveApiCapturePane;
    class BehaviorAnalysisStartPanel;
    struct LiveEtwReceipt;
    struct ToolbarOverviewCapabilities;
    struct DataWatchToolbarPort;
    struct ProcessGroupToolbarPort;
    struct PropagationObjectContext;
    struct PropagationObjectCapabilities;
    enum class PropagationObjectAction;

    // 行为追踪总览独立持有归档证据，项目页提供可选的身份对照。
    class OfflineSegmentOverview final : public QWidget
    {
    public:
        // 在 parent 下创建离线总览，不自动打开文件。
        explicit OfflineSegmentOverview(QWidget* parent);
        ~OfflineSegmentOverview() override;

        // 更新下一次采样的项目清单和目录对照；不改变正在运行的采样归属。
        void setProjectContext(const ProjectSnapshot& project, const QString& sampleId, const QString& sampleStatus);
        // 显式从目录打开选中采样的首个原始段。返回是否已开始读取。
        bool openSampleArchive(const SampleRequest& sample, const SampleSensitiveClue* clue = nullptr);
        // 由工作台的新扫描入口激活参数控件，不创建采样或改动目标草稿。
        void focusScanTarget();
        // 工作台各页共用此状态回执；调用方只订阅读取，不控制原生会话。
        std::function<void(const QString&)> sessionStatusChanged;
        // 项目真实登记后通知目录按当前选择刷新；不激活项目页。
        std::function<void(const QString&, const QString&)> liveSampleRegistered;
        std::function<void()> openBreakpointPage; // 工作台负责切换到已经登记的全局断点页。
        std::function<void()> activateOverview; // 浮窗的归档动作受理后定位共用总览。
        std::function<bool(const Ksword::Evidence::NativeExecutionSiteDraft&)> prepareExecutionDraft; // 将已核验来源交给统一断点编辑页准备草稿，不覆盖原编辑器。
        // 空态面板的三个入口由工作台接线；未接线时对应按钮隐藏，不显示无效入口。
        std::function<void()> requestCreateProject; // “新建项目”：调用工作台已有的新建项目流程。
        std::function<void()> requestOpenProject; // “打开项目”：调用工作台已有的打开项目流程。
        std::function<void()> requestShowSamples; // “查看采样”：切到项目页的采样列表。
        // “仅 ETW（单个提供程序）”监控入口：只记录一个 ETW 提供程序的事件，不注入目标。
        // 入参 pid/creationTime：开始面板选中的进程（PID + 启动时间，用于确认 PID 没有被复用）；
        //      provider：ETW 提供程序 GUID；processName：进程名，只用于状态文字。
        // 返回：已提交后台会话时为 true；条件不满足时返回 false，原因写进开始面板状态行。
        bool startEtwOnlyCapture(quint32 pid, quint64 creationTime, const QUuid& provider, const QString& processName);
        // 接入现有写入/执行owner的动作端口，不创建采集器或第二个原生控制器。
        void setNativeWatchToolbar(std::shared_ptr<DataWatchToolbarPort> toolbar);
        void setProcessGroupToolbar(std::shared_ptr<ProcessGroupToolbarPort> toolbar); // 复用显式集合的暂停/恢复入口。

    protected:
        // 接收语言变化，更新固定文案及当前数据显示。
        void changeEvent(QEvent* event) override;
        void showEvent(QShowEvent* event) override;

    private:
        // 打开文件对话框或将指定文件作为下一次后台读取请求。
        void chooseSegment();
        bool openSegment(const QString& path, std::optional<SampleRequest> sample = std::nullopt,
            const SampleSensitiveClue* clue = nullptr, bool followPrefix = false,
            const SegmentRowWindow& window = {}, std::optional<QList<SegmentRowWindow>> navigation = std::nullopt,
            bool resumeWindowFollow = false, std::optional<SegmentRowAnchor> record = std::nullopt);
        // 从已发布原包计算更早上界；返回空值表示没有已知更早行，不执行读取。
        std::optional<SegmentRowWindow> earlierArchiveWindow() const;
        void browseArchiveWindow(bool earlier); // 沿已成功请求栈前后翻页；参数为是否查看更早窗口。
        void showLatestArchiveWindow(); // 重新读取当前所看采样的最近窗口，恢复该采样视图跟随。
        void updateArchiveWindowControls(); // 同步导航可用性和来源序号提示，不改变过滤草稿。
        QString archiveWindowDescription() const; // 返回已发布窗口的来源边界说明，不使用待执行请求。
        // 显式激活图或依据叶时定位原包；窗口外复用原读槽，retained仅供已核验依据详情使用。
        void locateArchiveRecord(SegmentRowAnchor anchor, const SegmentRow* retained = nullptr);
        // 输入当前采样原包坐标，返回同快照保留的原行或空；调用方不跨快照借用返回指针。
        const SegmentRow* retainedRecord(SegmentRowAnchor anchor) const;
        void followCommittedApiPrefix(); // 在可见总览中补读当前 API 采样的已提交前缀。
        // 无输入；当前读槽空闲且原owner已发布首段时消费待打开请求，返回是否受理读取。
        bool openPendingStartedSample();
        // 取消有效读取代次，继续展示上次成功提交的结果。
        void cancelRead();
        // 接收后台结果；frozen可拥有同一result，发布时共享正文，失败继续保留旧结果。
        void publish(const SegmentSnapshot& result, std::shared_ptr<const SegmentSnapshot> frozen = {});
        // 将当前请求和已发布结果的值回执挂到原状态标签；桥只读此属性，无I/O或控件重建。
        void exposeArchiveReadDiagnostics();
        // 原GUI终态路径调用；state区分发布/失败/取消，result只借用本次worker结果。
        void finishArchiveReadDiagnostics(const QString& state, const SegmentSnapshot* result = nullptr);
        // 在现有工具带加采集入口，并在同一视图应用实时快照。
        void createLiveControls(ks::ui::FlowLayout* parameters, ks::ui::FlowLayout* actions);
        // 用同一总览工具带切换证据视图和 API 文件采集参数，不生成新页签。
        void createApiCaptureControls(ks::ui::FlowLayout* actions);
        // 汇总本端实时回执；ETW 与 API 写入与数据投影各自独立。
        void publishSessionStatus();
        // 建立可停靠的动作带。浮出时移动同一组按钮，关闭浮窗时归位。
        QWidget* createActionToolbar();
        void createPropagationWindow(); // 创建唯一的独立关系图宿主；不显示窗口、不创建采样。
        void showPropagationWindow(); // 用户点击时全屏打开同一关系图；关闭或Esc返回事件列表。
        void toggleActionToolbar();
        void restoreActionToolbar();
        void updateActionToolbarText();
        void updateNativeWatchToolbar(); // 只读取原页面回投的资格与目标身份。
        // 图节点动作仅转交同采样原owner；输入冻结节点，输出当前发布资格，无I/O。
        PropagationObjectCapabilities propagationCapabilities(const PropagationObjectContext& context) const;
        void installPropagationActions(); // 接入图的原会话能力与点击复核，不创建控制器。
        void executePropagationAction(const PropagationObjectContext& context,
            PropagationObjectAction action, const QString& ownerSession);
        void updateProcessGroupToolbar(); // 集合全局/选中范围均以原集合页为准。
        void createApiSessionActions(ks::ui::FlowLayout* actions); // 浮动条转交当前活采owner。
        void updateApiSessionActions(); // 复用原活采通知更新动作资格，不新增轮询。
        // 总览控制仅接当前选择的同项目同采样；输入原owner归属，输出纯内存资格。
        bool controlSampleMatchesSelection(const QString& directory, const QString& projectId, const QString& sampleId) const;
        bool apiSessionMatchesSelection() const; // API按钮与点击复核共用当前请求的冻结采样身份。
        void showAddTarget(); // 浮动工具条借用同一启动页，关闭后归位，不复制起点草稿。
        void exportFileArtifact(std::shared_ptr<const SegmentSnapshot> snapshot, quint64 ordinal, bool xorEncoded); // 异步导出冻结的已归档文件。
        QWidget* createNetworkExportActions(QWidget* parent); // 现有详情区的原记录导出动作，不新增页面。
        void updateNetworkExportActions(); // 按已发布详情和在途任务更新入口及双语释义。
        void exportNetworkRecord(SampleRequest sample, SegmentRow row, bool pcap); // 冻结采样及非零原始坐标，后台核验后保存完整记录。
        void createSelectedObjectActions(ks::ui::FlowLayout* actions); // 原浮动条复用传播图选中节点及原动作桥。
        void updateSelectedObjectActions(); // 当前快照/owner不匹配时禁用，保留用户选择来源。
        // 按动作自然宽度、当前屏幕工作区计算浮窗尺寸下限。不改内嵌栏布局。
        void fitFloatingActionToolbar();
        // —— 页内会话工具行与空态（OfflineSegmentOverview.SessionBar.cpp）——
        // 创建页内常用会话动作行；返回行控件，由构造函数放在归档工具行下方。
        QWidget* createSessionBar();
        // 刷新会话行文字、挂起计数和调试工具条按钮状态；不查询现场。
        void updateSessionBar();
        // 创建“没有打开采样”空态面板；返回面板，由构造函数放进证据页。
        QWidget* createEmptyState(QWidget* parent);
        // 按当前项目与采样状态切换空态面板和事件区的显隐及按钮文字。
        void updateEmptyState();
        // 用户点击页内按钮或快捷键时显示/隐藏浮动调试工具条；visible 为目标状态。
        void setDebugToolbarVisible(bool visible);
        // 快捷键入口：显示调试工具条并把键盘焦点移到第一个可用按钮。
        void focusDebugToolbar();
        // 打开会话详情窗口，显示当前监控状态、网络状态和目标进程。
        void showSessionDetails();
        // 列出当前采样中由本次监控接管的进程（“名称（PID）”）；suspended 返回其中已挂起的数量。
        QStringList captureMemberLabels(int* suspended = nullptr) const;
        // 高危会话动作的统一确认；返回用户是否确认。action 是按钮文字，risk 写后果与恢复方法。
        bool confirmSessionAction(const QString& action, const QString& headline, const QString& risk);
        // —— 三屏切换（OfflineSegmentOverview.Screens.cpp）——
        // 创建三屏专用的会话行按钮（“返回结果”“导出报告”），接上导出器通知与启动进度通知；bar 为会话行控件。
        void createScreenActions(QWidget* bar);
        // 收集当前状态量并调用 EvaluateOverviewScreen；只读成员，不修改界面。
        OverviewScreen currentScreen() const;
        // 按当前屏设置工具行、会话行与正文的显隐；所有状态变化经 updateLiveControls 末尾调用，可重复调用。
        void applyScreen();
        // 是否有监控正在准备、启动、运行、停止或等待重试收尾（API 与“仅 ETW”合计）。
        bool captureSessionActive() const;
        // 是否有 API 监控在进行（含准备目标与收尾待重试）；为 false 时进行中的是“仅 ETW”监控。
        bool apiSessionActive() const;
        // 运行屏里当前监控还没有可显示的事件（启动中或等第一批记录），正文改为显示监控状态。
        bool captureViewPending() const;
        // 当前监控的一行状态：API 监控取控制器摘要，否则取“仅 ETW”会话回执。
        QString captureSessionStatus() const;
        // 非运行屏里浮动调试工具条是否仍有用：断点调试或进程集合正在控制目标。
        bool debugToolbarRelevant() const;
        // 当前显示的结果是否就是最近一次 API 监控的采样（结果屏据此显示“会话详情”）。
        bool resultIsLatestCapture() const;
        // 当前显示结果对应的项目采样身份；单独打开的文件或没有保存到项目的实时结果返回空。
        std::optional<SampleRequest> reportSample() const;
        // 刷新“导出报告”的可用性与悬停说明；状态更新与导出器忙碌变化共用。
        void updateReportAction();
        // 点击“导出报告”：冻结当前采样身份与项目标题，交给共用的报告导出器。
        void exportReport();
        // 只把 visible 中的控件按顺序留在会话行布局里；隐藏控件移出布局，避免流式布局留下空隙。
        void syncSessionRow(const QList<QWidget*>& visible);
        // —— 结束监控的进度与收尾说明（OfflineSegmentOverview.CaptureEnd.cpp）——
        // 结束监控的显示状态：API 监控与“仅 ETW”监控合并计算，按钮、进度行、说明区与空态共用。
        struct CaptureEndView
        {
            CaptureEndPhase phase = CaptureEndPhase::None; // 当前结束阶段。
            QString step; // 正在结束时的当前步骤（已翻译），其余阶段为空。
            QVector<CaptureCleanupItem> items; // 收尾待重试时没完成的收尾项，其余阶段为空。
            bool api = false; // 正在结束的是 API 监控（false 表示“仅 ETW”监控或没有在结束）。
        };
        // 读取当前结束状态；只读成员与已发布回执，不查询后台。
        CaptureEndView captureEndView() const;
        // 刷新运行屏的结束进度行（正在结束、正在重试收尾）与收尾说明区（收尾待重试、点击原因）；applyScreen 末尾调用。
        void updateCaptureEndPresentation();
        // 首次需要时创建收尾说明区，插在会话行下方；返回说明区控件。
        QWidget* ensureCaptureEndNotice();
        // 记录“结束监控”点击的结果并刷新说明区：reason 为已翻译的不能执行原因，空串表示已执行（清除旧原因）。
        void showCaptureEndFeedback(const QString& reason);
        // —— 启动监控的进度（OfflineSegmentOverview.Screens.cpp）——
        // 刷新运行屏的启动进度行：API 监控已受理、尚未就绪时在会话行下方显示“第 k/9 步：阶段”、进度与取消，
        // 就绪、出错、开始停止或离开运行屏时收起。applyScreen 末尾与 PassiveApiCapturePane::startupProgressChanged 调用。
        void updateCaptureStartPresentation();
        // —— 详情槽（OfflineSegmentOverview.DetailsPane.cpp）——
        // 创建事件表下方的详情槽并加入 vertical：左列“记录详情”（共享字段视图，“转到…”与网络导出放在它的搜索行左侧），
        // 右列“相关对象”（createObjectEvidence）；详情槽变窄时两列改为上下排列。
        // 入参 vertical：事件区与详情共用的纵向分隔器；返回：详情槽控件，交给共享详情宿主登记。
        QWidget* createDetailsPane(QSplitter* vertical);
        // —— 事件跳转（OfflineSegmentOverview.Navigation.cpp）——
        // 向菜单追加“转到进程 / 文件页定位 / 注册表 / 服务 / 内存工作台”等动作；返回追加的动作数。
        int addEventNavigationActions(QMenu& menu, const SegmentRow& row);
        // 事件行的全部跳转：本组的进程/文件/注册表/服务跳转 + API/回调记录的 PID 与地址跳转 + 命中规则入口；返回动作数。
        int addEventRowActions(QMenu& menu, const SegmentRow& row);
        // 命中规则入口：“在规则管理中查看”“查看原规则”；多条命中时用子菜单列出。返回动作数。
        int addBehaviorRuleActions(QMenu& menu, const SegmentRow& row);
        // 双击事件行：打开该行所属进程的详情；没有 PID 时打开字段详情。
        void openEventRowProcess(const SegmentRow& row, const QModelIndex& index);
        // 创建“转到…”按钮行（放在记录详情搜索行左侧的动作组里）；入参 parent 为动作组；返回行控件，默认隐藏。
        QWidget* createTargetActions(QWidget* parent);
        // 按当前选中记录更新“转到”按钮的可见性与说明，并同步整个动作组的显隐。
        void updateTargetActions();
        // 把事件行的进程转成对象工具条可用的冻结目标；没有 PID 与启动时间时返回空。
        std::shared_ptr<const PropagationObjectContext> rowObjectContext(const SegmentRow& row) const;
        // —— 时间筛选（OfflineSegmentOverview.TimeRange.cpp）——
        // 把时间刻度转成输入框文字：FILETIME 显示本地时间，QPC 保留原始计数。
        QString formatTimeBound(const QString& clockKey, quint64 value) const;
        // 解析输入框文字为时间刻度；支持本地时间、相对开始秒数（+秒）以及拖选留下的精确值。
        bool parseTimeBound(const QString& clockKey, const QString& text, bool start, std::optional<quint64>& bound) const;
        // 返回当前快照中指定时钟最早的刻度，用于“+秒”换算；没有记录时返回空。
        std::optional<quint64> earliestClockValue(const QString& clockKey) const;
        // 瀑布拖选后填入输入框，同时记住精确刻度，避免显示到毫秒造成的误差。
        void setTimeDraft(const QString& clockKey, std::optional<quint64> low, std::optional<quint64> high);
        // 判断输入框是否仍是已应用范围的显示文字，供“恢复实时”决定是否清空草稿。
        bool timeDraftMatchesApplied() const;
        // —— 读取状态 ——
        // 生成当前读取状态的完整技术说明（路径、字节、段号、错误码），供“读取详情”按钮展示。
        QString archiveStatusDetail(bool live, bool mixed, bool callback) const;
        void stopLive();
        void refreshLive(bool final = false);
        void finishLive(const LiveEtwReceipt& result);
        void updateLiveControls();
        void followLive();
        // 输入明确owner的采样回执，返回导航是否受理；保留时间草稿，不回退到其它历史owner。
        bool followApiSample(const PassiveApiCaptureReceipt& receipt,
            std::uint32_t ownerPid = 0, std::uint64_t ownerCreation = 0);
        // 打开最近一次监控已核验的归档前缀，并同步这个图标的可用性。
        void openCapturedArchive();
        void updateCapturedArchiveAction();
        // 将当前会话和已显示结果投影成工具条资格，供按钮与执行入口共用。
        ToolbarOverviewCapabilities toolbarCapabilities() const;
        // 时间线或表格操作冻结当前窗口；后台采集继续。
        void pauseLiveView();
        bool liveViewInteracting() const;
        // 输入实时值或归档不可变所有者，更新同一模型与筛选；frozen为空时才复制值入口。
        void setActiveSnapshot(const SegmentSnapshot& result, std::shared_ptr<const SegmentSnapshot> frozen = {});
        // 同一输入路径和段身份允许沿用类别、时间和选择。
        void fillCategories(bool preserve);
        // 从已发布快照生成完整时钟选项；同采样保留用户草稿及已移出窗口的原时钟身份。
        void fillTimeClocks(bool preserve);
        // 从草稿读取并提交半开范围，失败保留上次范围。
        void applyTimeRange();
        // 清除当前整组显示筛选，不移动记录选择。
        void clearFilters();
        // 同步有效过滤条件、表格、瀑布和稳定选中项。
        void applyFilters();
        // 单行是否通过当前显示筛选（不刷新筛选器，只读成员与入参）；applyFilters 与完整信息流增量刷新共用。
        // 入参 row/semantic：源行及其规则释义；keyword/showApi/showEtw/showNetwork：本次冻结的筛选条件；
        // 出参 rawShown：是否显示普通行（false 时只显示规则释义行）。返回：本行是否可见。
        bool rowPassesFilters(const SegmentRow& row, const SegmentEventSemantic& semantic, const QString& keyword,
            bool showApi, bool showEtw, bool showNetwork, bool& rawShown) const;
        // —— 完整信息流（OfflineSegmentOverview.FullStream.cpp，增量刷新在 OfflineSegmentOverview.cpp）——
        // 两次完整读取之间的行对应关系：旧行在新快照里的下标，以及新快照中新增的行。
        struct FullStreamDelta
        {
            QList<qsizetype> remap; // 旧快照行下标 → 新快照行下标，长度等于旧快照行数。
            QList<qsizetype> added; // 新快照中新增的行下标，按源行下标升序。
        };
        // 创建“完整信息流”开关与常驻提示；parent 为临时父控件，构造函数再放进工具行和事件表上方。
        void createFullStreamControls(QWidget* parent);
        // 开关被用户切换：开启前弹风险确认，取消时把开关恢复为关；确认或关闭后按新上限在后台重读当前采样。
        void setFullEventStream(bool enabled);
        // 按当前开关重读正在显示的采样（最近窗口，后台线程）；没有可重读的归档结果时只记录开关。
        void reloadForFullStream();
        // 刷新开关的文字与悬停说明，以及开启期间的常驻提示；shownRecords 为表中当前显示的记录数。
        void updateFullStreamText(qsizetype shownRecords);
        // 完整信息流下同采样追读的增量刷新：只筛选并插入新到的行，旧行留在原位置。
        // 入参 previous：替换前正在显示的快照。返回 false 表示条件不满足，调用方改走 applyFilters 整表重建。
        bool appendFullStreamRows(const std::shared_ptr<const SegmentSnapshot>& previous);
        // 计算同一采样两次完整读取之间的行对应关系；旧行缺失、次序改变或通道交错时返回空（调用方整表重建）。
        static std::optional<FullStreamDelta> fullStreamDelta(const SegmentSnapshot& previous, const SegmentSnapshot& next);
        // 独立弹窗借用原API/ETW/流量筛选器；关闭后按原规则更新显示，不重建业务owner。
        void showMonitorFilters();
        // GUI线程冻结原编译规则，返回的行谓词不读取控件或执行I/O。
        void refreshMonitorFilters();
        void clearMonitorExclusions(); // 清除本窗口临时屏蔽，不改写原页面已保存配置。
        // clickedRow为右键时冻结的原行；空白处只提供筛选/复制的适用动作。
        void showEventContextMenu(const QPoint& position, std::optional<SegmentRow> clickedRow);
        // 根据通道、段和记录序号选择证据，表格和瀑布用同一个锚点。
        void selectRecord(SegmentRowAnchor anchor, bool scrollTable);
        // 输入当前快照的原生候选，清除API选区并显示同一来源文档；不执行查询或控制。
        void selectNativeExecution(const Ksword::Evidence::ApiNativeExecutionCandidate<SegmentRow>& candidate);
        // 输入树叶所持同采样历史，显示共享详情；不访问进程或执行控制动作。
        void selectNativeHistory(const Ksword::Evidence::NativeExecutionHistoryEntry& observation);
        void updateExecutionDraftActions(); // 只按当前树来源更新两种草稿资格，无I/O或现场控制。
        void prepareSelectedExecutionDraft(bool range); // 点击时冻结当前历史来源，再交统一断点工作台准备草稿。
        // 刷新状态和共享详情文档，不执行文件 I/O。
        void updateText();
        void updateDetails();
        // 建立底部键盘可访问的引用区及共享菜单入口。
        QWidget* createObjectEvidence(QWidget* parent);
        // 同步选中的对象身份与归档关系提示；nullptr 清空当前记录引用。
        void updateObjectEvidence(const SegmentRow* row, bool filteredOut = false);
        // 发布新归档窗口的关系分组，并更新独立控件的语言。
        void updateArchiveRelations(bool sameScope); // 同采样使用新持久快照更新已提交关系。
        void retranslateArchiveRelations();
        // 校验对象归属并报告当前应用的对象筛选。
        bool matchesSample(const ArchivedObjectObservation& object) const;
        QString objectFilterSummary() const;
        // 将已验证的网络投影加到当前记录的共享详情文档。
        static void appendNetworkEvidence(ks::ui::FieldDocument& document, const SegmentNetworkEvidence& evidence);
        // 用实际网络端点和协议扩展关键字匹配。
        static bool matchesNetworkKeyword(const SegmentNetworkEvidence& evidence, const QString& keyword);

        ks::ui::AsyncOperation* m_read = nullptr; // 归档独立工作槽。
        QJsonObject m_archiveReadRequest; // 当前归档请求的原AsyncOperation代次、冻结来源及实际时间端点。
        QJsonObject m_archiveReadPublished; // 当前已显示归档结果的代次/来源；失败取消不借旧值宣称本次成功。
        ks::ui::ResultTableHost* m_host = nullptr; // 紧凑表格和提交门禁。
        ks::ui::StructuredFieldView* m_details = nullptr; // 单一记录详情文档。
        QWidget* m_networkExportActions = nullptr; // 网络详情动作区，复用原详情宿主。
        QPushButton* m_networkExportPcap = nullptr; // 精确单记录PCAP导出入口。
        QPushButton* m_networkExportJson = nullptr; // 同记录JSONL导出入口，保留全部来源字段。
        SegmentTableModel* m_model = nullptr; // 事件表的有界值模型。
        bool m_selectedSemantic = false; // 同原包的语义行选择，过滤后恢复时不抢回原始行。
        SegmentWaterfall* m_waterfall = nullptr; // 来源为已显示记录的被动时间视图。
        BehaviorAnalysisPropagationGraph* m_propagation = nullptr; // 同采样全部保留关系的传播图，与原包详情联动。
        QPointer<QDialog> m_propagationWindow; // 总览拥有的独立图窗，隐藏时保留相机和选择。
        QPushButton* m_fullscreenGraph = nullptr; // 会话行里的“关系图”入口，打开独立关系图窗口。
        QWidget* m_sessionBar = nullptr; // 页内会话动作行：按三屏只显示所属按钮（返回结果 / 添加、暂停、继续、结束… / 导出报告、新的监控…）。
        QPushButton* m_sessionDetails = nullptr; // “会话详情”：查看当前监控状态与目标进程。
        QPushButton* m_debugToolbarToggle = nullptr; // “调试工具条”：手动显示或隐藏浮动调试工具条。
        QShortcut* m_debugToolbarShortcut = nullptr; // 登记到快捷键目录的“聚焦调试工具条”快捷键。
        QLabel* m_suspendedStatus = nullptr; // 会话行末尾的挂起状态，如“已挂起 2 个进程”。
        QWidget* m_header = nullptr; // 顶部归档与筛选工具行；开始表单屏整行隐藏。
        QPushButton* m_returnToResults = nullptr; // 开始表单屏的“返回结果”，有可返回的结果时显示。
        QPushButton* m_exportReport = nullptr; // 结果屏的“导出报告”，调用共用报告导出器。
        QList<QWidget*> m_sessionRowManaged; // 会话行里由三屏控制显隐的按钮，按显示顺序排列。
        QWidget* m_captureEndNotice = nullptr; // 会话行下方的收尾说明区：收尾待重试时列出没完成的项，也显示点击无法执行的原因。
        QLabel* m_captureEndTitle = nullptr; // 收尾说明区标题，如“监控已停止，还有收尾没完成”。
        QLabel* m_captureEndText = nullptr; // 收尾说明区正文：逐行的收尾项、下一步与点击原因。
        QString m_endActionFeedback; // “结束监控”点击无法执行的原因；下一次成功点击或换屏时清除。
        OverviewScreen m_screen = OverviewScreen::Setup; // 最近一次应用的屏。
        bool m_screenApplied = false; // 是否已应用过一次屏；首次应用不做离开运行屏的收尾。
        bool m_applyingScreen = false; // 应用屏期间为 true，防止控件信号重入。
        quint64 m_snapshotRevision = 0; // 每发布一次结果加一，用来判断这次监控有没有产生结果。
        quint64 m_monitoringEntryRevision = 0; // 进入运行屏时的结果版本。
        QString m_projectTitle; // 当前项目标题，导出报告时写进请求。
        QWidget* m_emptyState = nullptr; // 没有打开采样时替代事件区的空态面板。
        QLabel* m_emptyTitle = nullptr; // 空态标题。
        QLabel* m_emptyText = nullptr; // 空态说明（下一步做什么）。
        QPushButton* m_emptyPrimary = nullptr; // 空态主动作：开始监控或新建项目。
        QPushButton* m_emptySecondary = nullptr; // 空态次动作：查看采样或打开项目。
        QWidget* m_evidenceBody = nullptr; // 瀑布、事件表与详情所在的分隔区，空态时隐藏。
        QWidget* m_detailActions = nullptr; // 记录详情搜索行左侧的动作组：“转到…”与网络记录导出；两者都不可用时整组隐藏。
        QWidget* m_targetActions = nullptr; // 动作组里的“转到…”按钮行。
        QPushButton* m_targetMenuButton = nullptr; // “转到…”按钮，菜单内容随当前记录生成。
        ks::ui::InlineProgressStrip* m_readProgress = nullptr; // 读取采样的页内进度行，带取消。
        quint64 m_readProgressRun = 0; // 当前读取占用的进度轮次，迟到的收尾不会隐藏新一轮进度。
        QPushButton* m_archiveMenuButton = nullptr; // “更多”菜单：打开单独的采样数据文件等低频动作。
        QToolButton* m_statusDetails = nullptr; // 读取状态旁的“读取详情”按钮，展开完整技术说明。
        QString m_statusDetailText; // 最近一次读取状态的完整技术说明，按需在弹窗中显示。
        quint32 m_latestOsError = 0; // 最新读取失败时的 Win32 错误码，零表示未知。
        std::optional<quint64> m_exactStart; // 瀑布拖选写入的精确起点，输入框文字未改动时优先使用。
        std::optional<quint64> m_exactEnd; // 瀑布拖选写入的精确终点（不含）。
        QString m_exactStartText; // 与 m_exactStart 对应的输入框文字。
        QString m_exactEndText; // 与 m_exactEnd 对应的输入框文字。
        QTableView* m_table = nullptr; // 事件列表的真实焦点控件。
        QWidget* m_categories = nullptr; // 唯一类别图标行，含完整业务及归档原始类别。
        QButtonGroup* m_categoryButtons = nullptr; // 非互斥多选；空选表示全部。
        QComboBox* m_timeClock = nullptr; // 时间草稿的时钟域，显式应用后才影响当前结果。
        QLabel* m_startLabel = nullptr; // 含起始端点的输入标签。
        QLabel* m_endLabel = nullptr; // 不含结束端点的输入标签。
        QWidget* m_timeBand = nullptr; // 可展开的附加时间筛选区。
        QLineEdit* m_keyword = nullptr; // 表中编号、时间和事件的关键字。
        QCheckBox* m_apiSource = nullptr; // 独立的 API 显示条件，仅可在来源核验后开放。
        QCheckBox* m_etwSource = nullptr; // 独立的 ETW 显示条件，仅可在来源核验后开放。
        QCheckBox* m_networkSource = nullptr; // 已归档流量的显示条件，不控制抓包会话。
        QPushButton* m_more = nullptr; // 展开或收起附加时间筛选。
        QPushButton* m_monitorFiltersButton = nullptr; // 打开原三路筛选器的独立弹窗。
        QPointer<QDialog> m_monitorFiltersWindow; // 单个弹窗，关闭时归还原控件。
        std::shared_ptr<OverviewMonitorFilters> m_monitorFilters; // 原owner和已编译规则，不拥有第二采集器。
        std::function<bool(const SegmentRow&)> m_monitorRowMatches; // 同次过滤冻结的后置规则。
        QPushButton* m_clear = nullptr; // 清除所有已应用的显示筛选。
        QLineEdit* m_start = nullptr; // 时间起点草稿。
        QLineEdit* m_end = nullptr; // 时间终点草稿。
        QPushButton* m_apply = nullptr; // 提交时间草稿。
        QPushButton* m_reset = nullptr; // 清空时间过滤。
        QPushButton* m_retry = nullptr; // 重读上一次请求的文件。
        QPushButton* m_earlierWindow = nullptr; // 查看当前三路原序号边界以前的记录。
        QPushButton* m_laterWindow = nullptr; // 返回上一个成功打开的较近窗口。
        QPushButton* m_latestWindow = nullptr; // 查看同一采样的最近窗口。
        QPushButton* m_fullStreamToggle = nullptr; // 工具行的“完整信息流”开关，默认关，不保存到配置。
        QLabel* m_fullStreamStatus = nullptr; // 开关开启期间在事件表上方常驻的提示与条数。
        bool m_fullEventStream = false; // 用户确认开启后为 true：后台读取不再裁剪到最近窗口。
        QLabel* m_status = nullptr; // 最新读取回执及可读范围。
        QLabel* m_filterStatus = nullptr; // 结果数量或时间草稿错误。
        QWidget* m_ruleFailureBar = nullptr; // 行为规则没有运行时的提示行：原因 + 打开规则管理 + 重新读取。
        QLabel* m_ruleFailureText = nullptr; // 规则没有运行的真实原因。
        QPushButton* m_ruleManagerButton = nullptr; // “打开规则管理”，调用 RequestShowBehaviorRule(空 ID)。
        QPushButton* m_ruleRetryButton = nullptr; // “重新读取”，与工具行的重新读取同一入口。
        QLabel* m_objectStatus = nullptr; // 通过菜单显式查看的对象证据。
        OfflineObjectEvidence* m_objects = nullptr; // 当前证据的可导航对象引用。
        ObjectContextMenu* m_objectMenu = nullptr; // 对象证据菜单（证据面板持有），关系图节点菜单借它填“对象证据”子菜单。
        QToolButton* m_archiveRelationToggle = nullptr; // 归档关系区的可聚焦展开入口。
        QWidget* m_archiveRelationPanel = nullptr; // 仅在归档窗口内显示的关系浏览区。
        QLabel* m_archiveRelationStatus = nullptr; // 空窗口、操作提示或隐藏原行的反馈。
        QTreeView* m_archiveRelationTree = nullptr; // 通过真实归档坐标定位原始记录的只读树。
        QPushButton* m_prepareExecutionAddress = nullptr; // 当前私有执行观察的单地址草稿入口。
        QPushButton* m_prepareExecutionRange = nullptr; // 当前观察原已纳入NX范围的草稿入口。
        ArchiveRelationModel* m_archiveRelationModel = nullptr; // 当前归档窗口的分组索引。
        QString m_projectManifest; // 下次开始时冻结的项目清单路径。
        QString m_projectRevision; // 已打开项目的配置修订，启动时重新核对。
        QString m_projectId; // 已打开项目的 UUID。
        QString m_sampleId; // 当前目录所选采样的 UUID。
        QString m_sampleStatus; // 无段时显示的项目采样状态。
        QString m_lastPath; // 最新读取请求路径。
        std::optional<SampleRequest> m_lastSampleRequest; // 重试沿用已冻结的目录身份。
        std::optional<SampleSensitiveClue> m_lastClue; // 重试仍定位本次请求的同一条证据。
        std::optional<SegmentRowAnchor> m_lastRecordAnchor; // 原包定位和失败重试共用冻结的lane/段/序号。
        bool m_recordMissing = false; // 最新定位未能重新核验原包，旧窗口和依据详情继续保留。
        SegmentRowWindow m_lastRowWindow; // 重试沿用失败请求的真实边界，不跳回最近窗口。
        QList<SegmentRowWindow> m_windowHistory; // 仅在导航发布成功后推进的较近窗口请求栈。
        std::optional<QList<SegmentRowWindow>> m_lastWindowNavigation; // 失败后重试同一个导航意图。
        std::optional<SampleRequest> m_activeArchiveSample; // 已发布结果的目录身份，失败的新请求不能改写导航对象。
        bool m_lastResumeWindowFollow = false; // 最近窗口仅在成功发布后恢复跟随，重试保留该意图。
        quint64 m_apiPrefixAttempt = 0; // 当前请求已尝试的最新 API 检查点段号。
        bool m_allowApiPrefixFollow = false; // 取消后等用户重新打开或重读才继续跟随。
        std::shared_ptr<OfflineSegmentReadSession> m_followReadSession; // 原单读槽的有界追加游标，无新任务或轮询。
        bool m_clueMissing = false; // 最新完成的归档读取未重新核验所请求的证据。
        std::shared_ptr<const SegmentSnapshot> m_snapshot; // 最后发布的段。
        SegmentEnd m_latestEnd = SegmentEnd::Unavailable; // 最新读取结尾；可与保留结果不同。
        bool m_latestLegacyApi = false; // 最新请求的旧跟随档缺少持久检查点。
        QString m_latestNativeFailure; // 最新原生读失败独立于保留的旧树，首次失败也可显示精确原因。
        quint64 m_latestOffset = 0; // 最新问题发生的位置。
        quint64 m_latestVerifiedOrdinal = 0; // 最新请求核验通过的最后一段，独立于仍显示的旧结果。
        quint64 m_latestFailedOrdinal = 0; // 最新请求遇到的第一个坏段。
        std::optional<MixedArchiveReadback> m_latestMixed; // 本次请求的双通道回执，与仍显示的旧结果独立。
        std::optional<SegmentSnapshot::NetworkReadback> m_latestNetwork; // 网络重读失败也独立显示，不借用旧成功回执。
        quint64 m_networkPrefixAttempt = 0; // 当前sample最近已尝试读取的网络提交水位。
        quint64 m_etwPrefixAttempt = 0; // 当前sample最近已尝试读取的配套ETW提交水位。
        quint64 m_filePrefixAttempt = 0; // 当前sample最近已尝试读取的文件落地发布水位。
        bool m_latestPublished = false; // 最新读取是否替换了视图。
        bool m_reading = false; // 有有效的读取请求在途。
        bool m_updatingSelection = false; // 表格和瀑布相互更新时防止回环。
        bool m_invalidRange = false; // 当前提交草稿是否有错误。
        std::optional<quint64> m_lower; // 已应用包含下界。
        std::optional<quint64> m_upper; // 已应用不含上界。
        QString m_timeKey; // 已应用范围的完整时钟键，QPC含clockId和sourceEpoch。
        QString m_timeName; // 已应用时钟的来源说明，滑窗移出后仍保留结果身份。
        std::optional<SegmentRowAnchor> m_selection; // 用户选择的实际通道和记录，过滤时可以暂不可见。
        std::optional<SegmentRowAnchor> m_revealedRecord; // 显式定位临时揭示的精确原包，不改写用户筛选草稿。
        std::optional<Ksword::Evidence::ApiNativeExecutionCandidate<SegmentRow>> m_nativeSelection; // 当前原生叶项的只读来源身份。
        std::optional<Ksword::Evidence::NativeExecutionHistoryEntry> m_nativeHistorySelection; // 独立历史选择，与API候选分开。
        std::optional<SegmentRow> m_selectedRowSnapshot; // 增量归档滑窗外仍显示的同采样选中证据。
        std::optional<ArchivedObjectObservation> m_objectFilter; // 生效的采样内对象范围。
        std::optional<ArchivedObjectObservation> m_viewedObject; // 用户显式查看的归档引用。
        QSet<quint16> m_filterCategories; // 当前选中的实际归档类别。
        ks::ui::AsyncOperation* m_liveOperation = nullptr; // 原生会话只在后台启动和收尾。
        QTimer* m_liveTimer = nullptr; // 有新事件时发布同一总览快照。
        QPushButton* m_followLive = nullptr; // 只恢复视图跟随。
        QPushButton* m_captureArchive = nullptr; // 打开原监控所写归档，与当前项目浏览选择无关。
        QPushButton* m_breakpointPage = nullptr; // 打开全局断点定义，不改变活动会话。
        std::shared_ptr<DataWatchToolbarPort> m_nativeWatch; // 与原写入停点页共用的纯UI端口。
        QString m_nativeAnnouncedSample; // 原生owner本轮已通知目录的真实采样ID，防止每次状态更新重读项目。
        QList<QPushButton*> m_nativeWatchButtons; // 继续、三种步进、取消与脱离的既有工具条动作。
        std::shared_ptr<ProcessGroupToolbarPort> m_processGroupToolbar; // 集合页已有控制器的纯UI端口。
        QList<QPushButton*> m_processGroupButtons; // 全部/所选暂停继续、原票据恢复与清退。
        QPushButton* m_apiCaptureToggle = nullptr; // 勾选 = 用户要看开始表单；只在结果屏显示为“新的监控”。
        QPushButton* m_pauseCapture = nullptr; // 全局暂停本次采样真实接管成员。
        QPushButton* m_continueCapture = nullptr; // 恢复同次采样的原暂停意图。
        QPushButton* m_endCapture = nullptr; // 结束当前采样并沿原控制器收尾。
        QPushButton* m_disconnectTargets = nullptr; // 阻断当前真实分析成员的新连接。
        QPushButton* m_restoreTargetNetwork = nullptr; // 仅恢复本轮自有网络策略。
        QList<QPushButton*> m_selectedObjectButtons; // 暂停/恢复、R0/R3导出、取消/继续追踪共用图动作。
        std::shared_ptr<const PropagationObjectContext> m_selectedPropagationObject; // 点击时冻结的强实例及来源，不随历史选择改写。
        BehaviorAnalysisStartPanel* m_startPanel = nullptr; // 正式五起点面板，开始和添加对象共用。
        QPointer<QDialog> m_startPanelWindow; // 一次只允许一个借用宿主，关闭归位原stack。
        QPushButton* m_addTarget = nullptr; // 浮动工具条的明确添加对象入口。
        struct PendingCaptureSample
        {
            SampleRequest sample; // 本次开始或返回动作冻结的实际采样，不读取目录当前选中行。
            std::uint32_t ownerPid = 0; // 显式返回的原占用者PID；普通开始为零，沿当前请求等待。
            std::uint64_t ownerCreation = 0; // 与PID成对绑定原占用者，迟到首段不借另一轮owner。
        };
        std::optional<PendingCaptureSample> m_pendingStartedSample; // 同一导航请求同时保留采样和可选强实例。
        std::optional<PendingCaptureSample> m_apiFollowOrigin; // 显式返回后的持续追读来源，不能在首段打开后退回页面当前owner。
        bool m_openStartedSample = false; // 只沿本次开始动作定位，不劫持历史查看。
        ks::ui::AsyncOperation* m_fileExport = nullptr; // 文件导出单个在途任务，和当前读档槽分别承担责任。
        bool m_fileExportBusy = false; // 避免重复点击写同一个导出目标。
        QStackedWidget* m_captureContent = nullptr; // 两种正文共用原总览外框与工具带。
        PassiveApiCapturePane* m_apiCapture = nullptr; // 独立的 Qt API 文件跟随所有者入口。
        QWidget* m_actionDock = nullptr; // 内嵌工具带原位，浮出时不占用页面高度。
        QWidget* m_actionStrip = nullptr; // 两种布局共用的真实按钮宿主。
        QDialog* m_actionWindow = nullptr; // 只在首次浮出时创建的原生置顶窗口。
        QPushButton* m_floatActions = nullptr; // 浮出或停靠入口，由窗口归属决定提示。
        std::shared_ptr<LiveEtwCapture> m_live; // 后台操作和实时快照共用的会话所有者。
        QString m_liveFeedback; // 最近一次实时请求的回执。
        QString m_liveManifest; // 当前采样冻结的项目清单，不随项目浏览改变。
        QString m_liveProjectId; // 当前采样的实际项目归属。
        QString m_announcedSample; // 已通知目录刷新的真实采样，避免重复触发。
        bool m_liveRegistered = false; // 同一个工作台拥有唯一原生任务和预览刷新。
        bool m_liveBusy = false; // 已提交启动或清退事务。
        bool m_liveRecovery = false; // 清退仍有未解决责任。
        bool m_liveStopping = false; // 已请求收尾，等待真实回执。
        bool m_followingLive = true; // 拖选或查看历史时暂停显示跟随。
        bool m_livePreviewEnabled = false; // 用户打开正式归档后禁止实时结果回投覆盖。
        bool m_liveHasRows = false; // 停止后仍可回到同一采样的最后窗口。
    };
}
