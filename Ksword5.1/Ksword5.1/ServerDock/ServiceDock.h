#include "../UI/StructuredFieldView.h"
#pragma once

// ============================================================
// ServiceDock.h
// 作用：
// 1) 提供独立的服务管理 Dock 页面（目录位于 ServerDock）；
// 2) 展示 Win32 服务列表，支持筛选、排序、状态统计；
// 3) 提供结构化详情页与常用服务控制动作。
// ============================================================

#include "../Framework.h"
#include "../UI/PageNavigationTabCatalog.h"
#include "../UI/ThemeStatusRole.h" // ks::ui::StatusRole：配置写入回执标签的语义状态色。

#include <QWidget>
#include <QStringList>
#include <QHash>
#include <QDateTime>     // QDateTime：服务列表采集完成时间（页底摘要“采集于”）。
#include <QElapsedTimer> // QElapsedTimer：一轮服务刷新的耗时计时。
#include <QRgb>          // QRgb：运行状态底色快照，判断主题颜色是否真的变了。
#include "../ksword/service/service.h"

#include <array>    // std::array：运行状态底色快照。
#include <atomic>   // std::atomic_bool：后台刷新状态标记。
#include <cstdint>  // std::uint32_t：PID 等数值字段。
#include <memory>   // std::unique_ptr：后台线程托管。
#include <thread>   // std::thread：服务枚举后台线程。
#include <vector>   // std::vector：服务缓存容器。

#include <winsvc.h> // DWORD/SERVICE_*/SC_ACTION_* 常量与结构。

class QComboBox;
class QCheckBox;
class QPlainTextEdit;
class QRadioButton;
class QLabel;
class QLineEdit;
class QPoint;
class QPushButton;
class QShowEvent;
class QHideEvent;
class QSplitter;
class QSpinBox;
class QTableWidget;
class QToolButton;
class QTabWidget;
class QTreeWidget;
class QTreeWidgetItem;
class QVBoxLayout;
class CodeEditorWidget;
class QTimer;
class QEvent;
namespace ks::ui
{
    class AsyncOperation;
    class FlowLayout;
    class EnumValueCombo;        // 启动类型、失败动作的命名取值下拉框。
    class NumericValueEdit;      // 恢复页天数、分钟数输入框。
    class ParameterFieldRow;     // 属性页字段行句柄，按当前选择显隐整行。
    class ResultFilterBar;       // 判定筛选标签（全部 / 需关注 / 隐藏 / 签名不可信 / 无签名）。
    class CollectionSummaryLine; // 页底采集摘要行。
    class VerdictGuidanceStrip;  // 表格下方的“原因 / 建议”说明条。
    enum class VerdictLevel : int; // 统一判定等级（定义在 UI/VerdictPresentation.h）。
}

class ServiceDock final : public QWidget
{
    Q_OBJECT

public:
    static ks::ui::PageNavigationCatalog navigationCatalog(const ServiceDock* existing = nullptr);
    QWidget* activateNavigationDescriptor(const QString& id);

    // 构造函数作用：
    // - 初始化 ServiceDock UI；
    // - 绑定交互逻辑；
    // - 页面首次显示时触发异步枚举。
    // 参数 parent：Qt 父控件。
    explicit ServiceDock(QWidget* parent = nullptr);

    // 析构函数作用：
    // - 停止并回收后台线程，防止窗口销毁后悬挂访问。
    ~ServiceDock() override;

    // focusServiceByName 作用：
    // - 按服务名定位并选中对应行；
    // - 供 StartupDock/MainWindow 跨页跳转调用。
    // 参数 serviceNameText：目标服务短名。
    void focusServiceByName(const QString& serviceNameText);

    // applyNavigationFilter 作用：目录或首页带筛选跳转到服务页时切换判定筛选标签。
    // - 必须是 public：PageNavigationCatalog 用 requires 检测本函数，私有成员会让登记静默失效；
    // - 服务列表由右侧五个属性页共用，接受任意 "service." 开头的 pageId；
    // - filterId 只接受 all / attention / hidden / untrusted / unsigned，其它返回 false 且不动搜索框；
    // - 接受时先清空搜索框（旧搜索词不能藏起目标行），不改“运行中 / 自动启动”两个开关。
    // 返回：筛选 id 有效并已切换（或本来就是它）时为 true。
    bool applyNavigationFilter(const QString& pageId, const QString& filterId);

protected:
    // showEvent 作用：
    // - 页面第一次显示时发起首轮服务刷新；
    // - 避免主窗口启动阶段被全量服务枚举阻塞。
    void showEvent(QShowEvent* event) override;
    void hideEvent(QHideEvent* event) override;

    // changeEvent 作用：主题切换时重设运行状态底色，语言切换时重写判定文字、摘要与说明。
    // 入参 event：Qt 传入的状态变化事件；其它事件只交给基类处理。
    void changeEvent(QEvent* event) override;

public:
    // ServiceColumn：
    // - 作用：统一服务主表列索引，避免硬编码魔法数字。
    enum class ServiceColumn : int
    {
        Name = 0,      // Name：服务名。
        DisplayName,   // DisplayName：显示名称。
        State,         // State：运行状态文本。
        StartType,     // StartType：启动类型文本。
        Pid,           // Pid：关联 PID。
        Account,       // Account：启动账户。
        Risk,          // Risk：风险摘要。
        Verdict,       // Verdict：判定（逻辑列追加在最后，显示时移到服务名前面，画成小图标列）。
        Count          // Count：列总数。
    };

    // ServiceSignatureState：
    // - 作用：服务程序文件的签名结论（嵌入签名 + 系统签名目录），由后台枚举写入；
    // - NotChecked：没有检查（读取配置失败、没有路径、文件不存在或校验没有结论）；
    // - Trusted：签名受信任；Unsigned：没有签名且不在系统签名目录中；Untrusted：有签名但校验失败。
    enum class ServiceSignatureState : int
    {
        NotChecked = 0,
        Trusted,
        Unsigned,
        Untrusted
    };

    // SortMode：
    // - 作用：定义主列表排序模式。
    enum class SortMode : int
    {
        NameAsc = 0,       // NameAsc：按显示名/服务名升序。
        StatePriority,     // StatePriority：运行中优先。
        StartTypePriority  // StartTypePriority：自动启动优先。
    };

    // ServiceEntry：
    // - 作用：统一承载一条服务记录；
    // - 供主列表、详情页、动作判断复用。
    struct ServiceEntry
    {
        QString serviceNameText;      // serviceNameText：服务短名（唯一键）。
        QString displayNameText;      // displayNameText：服务显示名。
        QString descriptionText;      // descriptionText：服务描述文本。
        QString imagePathText;        // imagePathText：尽量提取后的镜像路径。
        QString commandLineText;      // commandLineText：原始 BinaryPath。
        QString accountText;          // accountText：服务启动账户。
        QString stateText;            // stateText：运行状态文本。
        QString startTypeText;        // startTypeText：启动类型文本。
        QString serviceTypeText;      // serviceTypeText：服务类型文本。
        QString errorControlText;     // errorControlText：错误控制文本。
        QString serviceDllPathText;   // serviceDllPathText：服务 DLL 路径（svchost 类服务）。
        QString sourceStatusText;     // sourceStatusText：SCM 与注册表交叉比对后的来源状态。
        QString riskSummaryText;      // riskSummaryText：风险摘要文本。
        QStringList riskTagList;      // riskTagList：风险标签列表。
        std::uint32_t processId = 0;  // processId：当前服务关联 PID。
        DWORD currentState = 0;       // currentState：SERVICE_STATUS_PROCESS::dwCurrentState。
        DWORD controlsAccepted = 0;   // controlsAccepted：当前可接受控制位掩码。
        DWORD startTypeValue = 0;     // startTypeValue：配置启动类型原始值。
        DWORD serviceTypeValue = 0;   // serviceTypeValue：配置服务类型原始值。
        DWORD errorControlValue = 0;  // errorControlValue：配置错误控制原始值。
        bool delayedAutoStart = false; // delayedAutoStart：是否延迟自动启动。
        bool scmRecordPresent = false; // scmRecordPresent：本轮 EnumServicesStatusEx 是否返回该服务。
        bool registryKeyPresent = false; // registryKeyPresent：注册表 Services 根键是否存在同名项。
        bool registryScanCompleted = false; // registryScanCompleted：独立注册表扫描是否完整结束。
        bool hasRisk = false;         // hasRisk：是否命中至少一个风险标签。
        // 以下为判定证据，全部由后台枚举采集（ServiceDock.Enumerate.cpp），界面线程只读：
        ServiceSignatureState signatureState = ServiceSignatureState::NotChecked; // signatureState：程序文件签名结论。
        bool configReadOk = true;          // configReadOk：服务配置是否读取成功；失败时路径为空，签名没有检查。
        bool imageFileMissing = false;     // imageFileMissing：程序路径非空但文件不存在。
        bool serviceDllFileMissing = false; // serviceDllFileMissing：共享进程服务配置了 ServiceDll 但文件不存在。
        QString failureCommandText;        // failureCommandText：失败后运行的命令原文（仅 SCM 可见项查询）。
        bool suspiciousFailureCommand = false; // suspiciousFailureCommand：失败命令含 powershell/cmd.exe/wscript/cscript/rundll32。
    };

    // toServiceColumn 作用：
    // - 把列枚举转换为 int 索引。
    static int toServiceColumn(ServiceColumn column);

private:
    ks::ui::PageNavigationTabCatalog m_navigationTabs;

    // ServiceRecoverySettings：
    // - 作用：缓存“恢复”页可编辑配置；
    // - 供读取 Win32 配置、回填 UI、保存回服务配置三处复用。
    struct ServiceRecoverySettings
    {
        SC_ACTION_TYPE firstActionType = SC_ACTION_NONE;    // firstActionType：第一次失败动作。
        SC_ACTION_TYPE secondActionType = SC_ACTION_NONE;   // secondActionType：第二次失败动作。
        SC_ACTION_TYPE subsequentActionType = SC_ACTION_NONE; // subsequentActionType：后续失败动作。
        int resetPeriodDays = 0;                            // resetPeriodDays：重置失败计数天数。
        int restartDelayMinutes = 1;                        // restartDelayMinutes：重启服务延迟分钟。
        bool failureActionsFlag = false;                    // failureActionsFlag：非崩溃失败也执行恢复。
        QString rebootMessageText;                          // rebootMessageText：重启系统提示文本。
        QString programPathText;                            // programPathText：恢复操作程序路径。
        QString programArgumentsText;                       // programArgumentsText：恢复操作命令行参数。
        bool appendFailureCount = false;                    // appendFailureCount：是否追加 /fail=%1%。
    };

    // ServiceDependencyLink：
    // - 作用：依存页“相关服务”列表中的一项；
    // - 数据直接取自依存关系查询本身（依赖列表与反向依赖列表），不另做系统查询。
    struct ServiceDependencyLink
    {
        QString nameText;      // nameText：服务短名；服务组时为去掉前导 + 的组名。
        bool reverse = false;  // reverse：true=依赖当前服务的服务；false=当前服务依赖的项。
        bool group = false;    // group：true=服务组（原文以 + 开头），不是单个服务，不能转到。
    };

    // ServiceDependencyLinks：
    // - 作用：一次依存关系查询带出的全部相关项及两个方向的读取结果；
    // - 后台线程填写，界面线程只读，用于回填依存页的转到列表。
    struct ServiceDependencyLinks
    {
        std::vector<ServiceDependencyLink> items; // items：按“依赖的服务、依赖的服务组、依赖此服务”顺序排列。
        bool forwardOk = false;                   // forwardOk：当前服务的依赖列表是否读取成功。
        bool reverseOk = false;                   // reverseOk：依赖当前服务的列表是否读取成功。
    };

    enum class DetailKind { Recovery, Dependency, Audit };
    struct ServiceDetailResult
    {
        QString serviceName;
        std::uint64_t revision = 0;
        DetailKind kind = DetailKind::Recovery;
        ServiceRecoverySettings recovery;
        QString error;
        bool queryOk = false;
        bool stopped = false;
        ks::ui::FieldDocument document;
        ServiceDependencyLinks dependencyLinks; // dependencyLinks：仅依存页结果使用，供“转到”列表回填。
    };
    void requestCurrentDetail();
    void applyCurrentDetail(const ServiceDetailResult& result);
    void reconcileDetailReceipt();
    void setDetailUnavailable(DetailKind kind, const QString& text);

    enum class ConfigWriteKind { General, Logon, Recovery, StartType };
    struct ConfigWritePayload
    {
        ks::service::ServiceConfigUpdate update;
        ~ConfigWritePayload();
    };
    struct ConfigWriteRequest
    {
        ServiceEntry entry;
        ConfigWriteKind kind = ConfigWriteKind::General;
        std::shared_ptr<ConfigWritePayload> payload;
        ServiceRecoverySettings recovery;
        QString description;
        bool delayedAuto = false;
        std::uint64_t detailRevision = 0;
        QString failureText;
        int progressPid = 0;
    };
    struct ConfigWriteResult
    {
        ServiceEntry readback;
        ServiceRecoverySettings recovery;
        QString writeError, descriptionError, delayedError, readbackError, recoveryReadbackError;
        std::uint32_t errorCode = 0, delayedErrorCode = 0;
        bool writeOk = false, snapshotOk = false, readbackOk = false, recoveryReadbackOk = false;
    };
    static ConfigWriteResult executeConfigWrite(const ConfigWriteRequest& request);
    bool submitConfigWrite(ConfigWriteRequest request);
    void reconcileConfigReceipt();
    void updateConfigUiState();

    // ===================== 初始化 =====================
    void initializeUi();
    void initializeToolbar();
    void initializeContent();
    void initializeDetailTabs();
    void initializeConnections();

    // ===================== 刷新与枚举 =====================
    void requestAsyncRefresh(bool forceRefresh);
    struct ServiceRefreshResult {
        int progressPid = 0;
        std::shared_ptr<std::vector<ServiceEntry>> rows;
        QString errorText;
        bool success = false;
        bool stopped = false;
    };
    bool applyRefreshResult(const ServiceRefreshResult& result, std::uint64_t ticket);
    void reconcileRefreshState();
    static void enumerateServiceList(std::vector<ServiceEntry>* serviceListOut, QString* errorTextOut,
        const std::function<bool()>& shouldStop);
    bool querySingleServiceByName(const QString& serviceNameText, ServiceEntry* entryOut, QString* errorTextOut) const;

    // ===================== 列表与详情 =====================
    void rebuildServiceTable(bool preserveDetailEdits = false);
    void applyServiceTableFilter();
    bool entryMatchesCurrentFilter(const ServiceEntry& entry) const;
    bool serviceLessThan(const ServiceEntry& left, const ServiceEntry& right) const;
    void updateSummaryText();
    void syncToolbarStateWithSelection(bool preserveEdits = false);
    void onServiceSelectionChanged();
    void updateDetailViewsFromSelection();

    // ===================== 判定骨架（ServiceDock.Verdict.cpp） =====================
    // ServiceRefreshOutcome：最近一轮服务刷新的结局，页底摘要据此区分采集中 / 完成 / 不完整 / 失败。
    enum class ServiceRefreshOutcome : int
    {
        None = 0,    // None：还没有发起过刷新。
        Collecting,  // Collecting：后台正在枚举。
        Completed,   // Completed：本轮结果已落表；m_refreshOutcomeText 非空表示注册表交叉检查失败。
        Stopped,     // Stopped：用户停止了本轮刷新，表中仍是上次结果。
        Dropped,     // Dropped：本轮没有返回有效结果（后台异常或结果被丢弃），表中仍是上次结果。
        HostClosing, // HostClosing：宿主正在关闭，本轮没有提交。
        Failed       // Failed：服务管理器枚举失败；m_refreshOutcomeText 为后台错误文字。
    };
    // initializeServiceVerdictUi 作用：创建判定列委托、筛选标签、说明条与页底摘要行；构造函数在 initializeUi 之后调用一次。
    void initializeServiceVerdictUi();
    // stampServiceVerdictCell 作用：按服务记录写入或更新某行的判定单元格。
    // 入参 rowIndex：表格行号；entry：该行的服务记录。返回：该行的判定等级（供整行底色使用）。
    ks::ui::VerdictLevel stampServiceVerdictCell(int rowIndex, const ServiceEntry& entry);
    // applyServiceRowBackground 作用：可疑行用判定淡底色，其余行保留运行中 / 过渡态 / 自动启动底色。
    // 入参 rowIndex：表格行号；entry：服务记录；level：该行判定等级。界面线程调用，颜色按当前主题取值。
    void applyServiceRowBackground(int rowIndex, const ServiceEntry& entry, ks::ui::VerdictLevel level);
    // serviceMatchesVerdictFilter 作用：判断服务记录是否属于当前判定筛选标签；未创建筛选栏或选“全部”时返回 true。
    bool serviceMatchesVerdictFilter(const ServiceEntry& entry) const;
    // refreshServiceGuidance 作用：按当前选中行刷新表格下方的说明条；可信或未选中时整条隐藏。
    void refreshServiceGuidance();
    // scheduleServiceRowThemeRefresh 作用：调色板变化时排队一次运行状态底色重设（合并连续的调色板事件）。
    void scheduleServiceRowThemeRefresh();
    // refreshServiceRowTheme 作用：主题颜色变化后重设未标出行的运行状态底色；可疑行底色由共享监听负责。
    void refreshServiceRowTheme();
    // showConfigReceipt 作用：在工具栏标签显示配置写入回执；text 为空时清空并隐藏标签。
    // 入参 text：已翻译的回执文字；role：语义状态（进行中 Info、成功 Success、未完整成功 Warning）。
    void showConfigReceipt(const QString& text, ks::ui::StatusRole role);
    static ks::ui::FieldDocument buildAuditTabText(const ServiceEntry& entry, int visibleCount, const std::function<bool()>& shouldStop);
    QString buildBasicInfoText(const ServiceEntry& entry) const;
    QString buildConfigInfoText(const ServiceEntry& entry) const;
    // buildDependencyDetailText 作用：后台生成依存关系字段文档。
    // 入参 linksOut：可为空；非空时同时带出依赖项/被依赖项名单，供依存页“转到”列表使用。
    static ks::ui::FieldDocument buildDependencyDetailText(const ServiceEntry& entry, const QHash<QString, DWORD>& states, const std::function<bool()>& shouldStop, ServiceDependencyLinks* linksOut = nullptr);
    static ks::ui::FieldDocument buildTriggerDetailText(const ServiceEntry& entry, const std::function<bool()>& shouldStop);
    static ks::ui::FieldDocument buildSecurityDetailText(const ServiceEntry& entry, const std::function<bool()>& shouldStop);
    static ks::ui::FieldDocument buildRiskDetailText(const ServiceEntry& entry);
    static ks::ui::FieldDocument buildExportDetailText(const ServiceEntry& entry, int visibleCount);
    void initializeGeneralTab();
    void initializeLogonTab();
    void initializeRecoveryTab();
    void initializeDependencyTab();
    void initializeAuditTab();
    void refreshGeneralTabUiState();
    void refreshLogonTabUiState();
    void refreshRecoveryTabUiState();
    void populateGeneralTab(const ServiceEntry& entry);
    void populateLogonTab(const ServiceEntry& entry);
    void populateRecoveryTab(const ServiceEntry& entry);
    void populateDependencyTab(const ServiceEntry& entry);
    void populateAuditTab(const ServiceEntry& entry);

    // ===================== 依存页“转到”列表 =====================
    // clearDependencyJumpList 作用：清空依存页相关服务列表并显示说明文字。
    // 调用：换选中服务、详情读取中或读取失败时调用；statusText 为列表下方要显示的说明。
    void clearDependencyJumpList(const QString& statusText);
    // populateDependencyJumpList 作用：按依存关系查询结果重建相关服务列表。
    // 调用：populateDependencyTab 回填字段文档后调用；links 为后台查询带出的名单。
    void populateDependencyJumpList(const ServiceDependencyLinks& links);
    // updateDependencyJumpState 作用：按列表当前选中项刷新“转到”按钮可用性、悬停说明与下方说明。
    void updateDependencyJumpState();
    // jumpToDependencyTarget 作用：在服务列表中定位依存页选中的服务。
    // 入参 nameText/kindValue：列表项上冻结的服务名与类别（服务/服务组/列表中没有）。
    void jumpToDependencyTarget(const QString& nameText, int kindValue);
    // fitDependencyJumpListHeight 作用：按行数把相关服务列表限制在 2~6 行高，避免挤占上方字段区。
    void fitDependencyJumpListHeight();
    void applyGeneralTabChanges();
    void applyLogonTabChanges();
    void applyRecoveryTabChanges();
    void browseLogonAccount();
    void browseRecoveryProgramPath();

    // ===================== 交互与动作 =====================
    void showServiceContextMenu(const QPoint& localPos);
    void refreshSelectedService();
    void startSelectedService();
    void stopSelectedService();
    void pauseSelectedService();
    void continueSelectedService();
    void deleteSelectedService();
    void deleteSelectedServiceAndFile();
    void deleteSelectedServiceInternal(bool deleteBinaryFile);
    void applySelectedStartType();
    void copySelectedServiceName();
    void openSelectedServiceRegistryPath();
    void openSelectedBinaryLocation();
    void openSelectedServiceDllLocation();
    void openSelectedBinaryProperties();
    void jumpToSelectedProcessDetail();
    void jumpToSelectedHandleFilter();
    void jumpToFileDockBinaryDetail();
    void jumpToFileDockServiceDllDetail();
    void exportCurrentListAsTsv();
    void reconcileExportReceipt();
    void exportSelectedServiceAsJson();
    bool controlSelectedService(
        DWORD desiredAccess,
        const QString& actionText,
        DWORD controlCode,
        bool useStartService,
        DWORD expectedState,
        bool highRiskAction);

    // ===================== 工具 =====================
    QString selectedServiceName() const;
    int findServiceIndexByName(const QString& serviceNameText) const;
    void applyServiceUpdateToCache(const ServiceEntry& updatedEntry);
    QString queryServiceDllPathByName(const QString& serviceNameText) const;
    bool isServiceFilePresent(const QString& filePathText) const;
    static bool queryServiceFailureSettings(
        const QString& serviceNameText,
        ServiceRecoverySettings* settingsOut,
        QString* errorTextOut,
        bool* completeOut = nullptr);
    static bool applyServiceFailureSettings(
        const QString& serviceNameText,
        const ServiceRecoverySettings& settings,
        QString* errorTextOut);

private:
    // ===================== 顶层布局 =====================
    QVBoxLayout* m_rootLayout = nullptr;      // m_rootLayout：根布局。
    QWidget* m_toolbarWidget = nullptr;       // m_toolbarWidget：顶部工具栏容器。
    ks::ui::FlowLayout* m_toolbarLayout = nullptr; // m_toolbarLayout：顶部工具栏布局，窄窗时换行。
    QSplitter* m_contentSplitter = nullptr;   // m_contentSplitter：左右分栏容器。

    // ===================== 工具栏控件 =====================
    QToolButton* m_refreshAllButton = nullptr;      // m_refreshAllButton：刷新全部服务。
    QToolButton* m_refreshCurrentButton = nullptr;  // m_refreshCurrentButton：刷新当前服务详情。
    QToolButton* m_startButton = nullptr;           // m_startButton：启动服务。
    QToolButton* m_stopButton = nullptr;            // m_stopButton：停止服务。
    QToolButton* m_pauseButton = nullptr;           // m_pauseButton：暂停服务。
    QToolButton* m_continueButton = nullptr;        // m_continueButton：继续服务。
    QToolButton* m_applyStartTypeButton = nullptr;  // m_applyStartTypeButton：应用启动类型修改。
    QToolButton* m_runningOnlyButton = nullptr;     // m_runningOnlyButton：仅显示运行中。
    QToolButton* m_autoStartOnlyButton = nullptr;   // m_autoStartOnlyButton：仅显示自动启动。
    QLineEdit* m_filterEdit = nullptr;              // m_filterEdit：关键词过滤输入框。
    QComboBox* m_sortCombo = nullptr;               // m_sortCombo：排序模式选择框。
    QComboBox* m_startTypeCombo = nullptr;          // m_startTypeCombo：启动类型修改选择框。
    QLabel* m_configReceiptLabel = nullptr;         // m_configReceiptLabel：配置写入回执（只显示写入结果，没有回执时隐藏）。
    ks::ui::ResultFilterBar* m_serviceVerdictFilterBar = nullptr; // m_serviceVerdictFilterBar：判定筛选标签，紧跟搜索框。

    // ===================== 主列表与详情 =====================
    QTableWidget* m_serviceTable = nullptr;   // m_serviceTable：服务主列表。
    QVBoxLayout* m_serviceListPanelLayout = nullptr; // m_serviceListPanelLayout：左侧列表面板布局（表格 + 说明条）。
    ks::ui::VerdictGuidanceStrip* m_serviceGuidanceStrip = nullptr; // m_serviceGuidanceStrip：表格下方的“原因 / 建议”说明条。
    ks::ui::CollectionSummaryLine* m_serviceSummaryLine = nullptr;  // m_serviceSummaryLine：采集摘要行，浮在服务表底部（覆盖层，本页唯一的刷新状态文字）。
    QTabWidget* m_detailTabWidget = nullptr;  // m_detailTabWidget：右侧详情页容器。

    QWidget* m_generalTabPage = nullptr;              // m_generalTabPage：常规属性页。
    QWidget* m_logonTabPage = nullptr;                // m_logonTabPage：登录属性页。
    QWidget* m_recoveryTabPage = nullptr;             // m_recoveryTabPage：恢复属性页。
    QWidget* m_dependencyTabPage = nullptr;           // m_dependencyTabPage：依存关系页。
    QWidget* m_auditTabPage = nullptr;                // m_auditTabPage：审计页。

    // 常规页控件：
    // - 模拟 services.msc 的“常规”页布局；
    // - 允许修改显示名、描述、启动类型与延迟自动启动。
    QLineEdit* m_generalServiceNameEdit = nullptr;    // m_generalServiceNameEdit：服务名只读框。
    QLineEdit* m_generalDisplayNameEdit = nullptr;    // m_generalDisplayNameEdit：显示名编辑框。
    QLineEdit* m_generalBinaryPathEdit = nullptr;     // m_generalBinaryPathEdit：镜像路径只读框。
    QPlainTextEdit* m_generalDescriptionEdit = nullptr; // m_generalDescriptionEdit：描述编辑框。
    ks::ui::EnumValueCombo* m_generalStartTypeCombo = nullptr; // m_generalStartTypeCombo：启动类型下拉框（自动/手动/禁用）。
    QCheckBox* m_generalDelayedAutoCheck = nullptr;   // m_generalDelayedAutoCheck：延迟自动启动复选框。
    ks::ui::ParameterFieldRow* m_generalDelayedAutoRow = nullptr; // m_generalDelayedAutoRow：延迟自动启动整行，仅“自动”时显示。
    QLabel* m_generalStateValueLabel = nullptr;       // m_generalStateValueLabel：当前状态标签。
    QLabel* m_generalPidValueLabel = nullptr;         // m_generalPidValueLabel：PID 标签。
    QLabel* m_generalAccountValueLabel = nullptr;     // m_generalAccountValueLabel：账户标签。
    QLabel* m_generalTypeValueLabel = nullptr;        // m_generalTypeValueLabel：服务类型标签。
    QLabel* m_generalErrorControlValueLabel = nullptr; // m_generalErrorControlValueLabel：错误控制标签。
    QToolButton* m_generalStartButton = nullptr;      // m_generalStartButton：常规页启动按钮。
    QToolButton* m_generalStopButton = nullptr;       // m_generalStopButton：常规页停止按钮。
    QToolButton* m_generalPauseButton = nullptr;      // m_generalPauseButton：常规页暂停按钮。
    QToolButton* m_generalContinueButton = nullptr;   // m_generalContinueButton：常规页继续按钮。
    QToolButton* m_generalApplyButton = nullptr;      // m_generalApplyButton：常规页应用按钮。
    QToolButton* m_generalReloadButton = nullptr;     // m_generalReloadButton：常规页重载按钮。

    // 登录页控件：
    // - 模拟 services.msc 的“登录”页布局；
    // - 允许切换 LocalSystem / 指定账户并修改交互桌面标志。
    QRadioButton* m_logonLocalSystemRadio = nullptr;  // m_logonLocalSystemRadio：本地系统账户单选框。
    QCheckBox* m_logonDesktopInteractCheck = nullptr; // m_logonDesktopInteractCheck：允许与桌面交互。
    QRadioButton* m_logonAccountRadio = nullptr;      // m_logonAccountRadio：此帐户单选框。
    QLineEdit* m_logonAccountEdit = nullptr;          // m_logonAccountEdit：登录帐户编辑框。
    QLineEdit* m_logonPasswordEdit = nullptr;         // m_logonPasswordEdit：密码编辑框。
    QLineEdit* m_logonConfirmPasswordEdit = nullptr;  // m_logonConfirmPasswordEdit：确认密码编辑框。
    QToolButton* m_logonBrowseButton = nullptr;       // m_logonBrowseButton：浏览帐户按钮。
    ks::ui::ParameterFieldRow* m_logonDesktopInteractRow = nullptr; // m_logonDesktopInteractRow：桌面交互整行，仅本地系统帐户时显示。
    QWidget* m_logonCredentialsCard = nullptr;        // m_logonCredentialsCard：帐户与密码卡片，仅选择“此帐户”时显示。
    QToolButton* m_logonApplyButton = nullptr;        // m_logonApplyButton：登录页应用按钮。
    QToolButton* m_logonReloadButton = nullptr;       // m_logonReloadButton：登录页重载按钮。

    // 恢复页控件：
    // - 模拟 services.msc 的“恢复”页布局；
    // - 允许修改失败动作、重置周期、命令与失败动作标志。
    ks::ui::EnumValueCombo* m_recoveryFirstActionCombo = nullptr;  // m_recoveryFirstActionCombo：第一次失败动作下拉框。
    ks::ui::EnumValueCombo* m_recoverySecondActionCombo = nullptr; // m_recoverySecondActionCombo：第二次失败动作下拉框。
    ks::ui::EnumValueCombo* m_recoverySubsequentActionCombo = nullptr; // m_recoverySubsequentActionCombo：后续失败动作下拉框。
    ks::ui::NumericValueEdit* m_recoveryResetDaysEdit = nullptr;      // m_recoveryResetDaysEdit：重置失败计数天数（十进制，0~3650）。
    ks::ui::NumericValueEdit* m_recoveryRestartMinutesEdit = nullptr; // m_recoveryRestartMinutesEdit：重启服务等待分钟（十进制，0~1440）。
    ks::ui::ParameterFieldRow* m_recoveryRestartMinutesRow = nullptr; // m_recoveryRestartMinutesRow：重启等待整行，有“重新启动服务”时显示。
    ks::ui::ParameterFieldRow* m_recoveryRebootMessageRow = nullptr;  // m_recoveryRebootMessageRow：重启消息整行，有“重新启动计算机”时显示。
    ks::ui::ParameterFieldRow* m_recoveryProgramRow = nullptr;        // m_recoveryProgramRow：程序路径整行，有“运行程序”时显示。
    ks::ui::ParameterFieldRow* m_recoveryArgumentsRow = nullptr;      // m_recoveryArgumentsRow：命令行参数整行，有“运行程序”时显示。
    ks::ui::ParameterFieldRow* m_recoveryAppendFailCountRow = nullptr; // m_recoveryAppendFailCountRow：附加失败计数整行，有“运行程序”时显示。
    QWidget* m_recoveryProgramCard = nullptr;         // m_recoveryProgramCard：程序卡片，没有“运行程序”与“重新启动计算机”时整块隐藏。
    QCheckBox* m_recoveryFailureActionsFlagCheck = nullptr; // m_recoveryFailureActionsFlagCheck：错误停止也执行恢复。
    QLineEdit* m_recoveryRebootMessageEdit = nullptr; // m_recoveryRebootMessageEdit：重启消息编辑框。
    QLineEdit* m_recoveryProgramEdit = nullptr;       // m_recoveryProgramEdit：程序路径编辑框。
    QLineEdit* m_recoveryArgumentsEdit = nullptr;     // m_recoveryArgumentsEdit：参数编辑框。
    QCheckBox* m_recoveryAppendFailCountCheck = nullptr; // m_recoveryAppendFailCountCheck：是否追加 /fail=%1%。
    QToolButton* m_recoveryBrowseProgramButton = nullptr; // m_recoveryBrowseProgramButton：浏览程序按钮。
    QToolButton* m_recoveryApplyButton = nullptr;     // m_recoveryApplyButton：恢复页应用按钮。
    QToolButton* m_recoveryReloadButton = nullptr;    // m_recoveryReloadButton：恢复页重载按钮。

    // 依存关系 / 审计页控件：
    // - 非可写数据继续走文本编辑器展示；
    // - 满足“可操作项不放在文本编辑器里”的要求。
    ks::ui::StructuredFieldView* m_dependencyEditor = nullptr;   // m_dependencyEditor：依存关系文本编辑器（只读）。
    ks::ui::StructuredFieldView* m_auditEditor = nullptr;        // m_auditEditor：审计文本编辑器（只读）。
    QTreeWidget* m_dependencyJumpTree = nullptr;     // m_dependencyJumpTree：依存页相关服务列表（方向/名称/状态）。
    QToolButton* m_dependencyJumpButton = nullptr;   // m_dependencyJumpButton：转到列表选中服务的按钮。
    QLabel* m_dependencyJumpStatusLabel = nullptr;   // m_dependencyJumpStatusLabel：列表下方的状态与操作说明。
    QString m_dependencyJumpIdleText;                // m_dependencyJumpIdleText：列表没有选中项时下方显示的说明（未加载/无相关项/部分未读出/操作提示）。

    std::unique_ptr<ks::ui::AsyncOperation> m_configOperation;
    bool m_configPendingReceipt = false;
    QLabel* m_recoveryStatusLabel = nullptr;
    QWidget* m_recoveryFields = nullptr;
    std::unique_ptr<ks::ui::AsyncOperation> m_detailOperation;
    std::shared_ptr<const ServiceDetailResult> m_detailResults[3];
    QHash<QString, DWORD> m_detailServiceStates;
    std::uint64_t m_detailRevision = 0;
    std::uint64_t m_detailPendingRevision = 0;
    DetailKind m_detailPendingKind = DetailKind::Recovery;
    bool m_detailPendingReceipt = false;

    // ===================== 数据与状态 =====================
    std::unique_ptr<ks::ui::AsyncOperation> m_exportOperation;
    bool m_exportPendingReceipt = false;
    QHash<QString, int> m_serviceIndexByName;
    QTimer* m_filterDebounceTimer = nullptr;
    bool m_serviceRowsDirty = false;
    int m_visibleServiceCount = 0;
    std::vector<ServiceEntry> m_serviceList;          // m_serviceList：服务缓存列表。
    std::atomic_bool m_refreshInProgress{ false };    // m_refreshInProgress：后台刷新进行中标志。
    std::atomic_bool m_refreshQueued{ false };        // m_refreshQueued：刷新排队标志。
    std::unique_ptr<ks::ui::AsyncOperation> m_refreshOperation;     // m_refreshThread：后台枚举线程句柄。
    bool m_initialRefreshDone = false;                // m_initialRefreshDone：首轮懒加载完成标志。
    int m_progressPid = 0;                            // m_progressPid：当前进度任务 PID。
    QString m_pendingFocusServiceName;                // m_pendingFocusServiceName：跨页跳转待定位服务名。
    bool m_detailUiSyncInProgress = false;            // m_detailUiSyncInProgress：回填右侧属性页时的信号屏蔽标志。

    // ===================== 页底摘要与主题 =====================
    ServiceRefreshOutcome m_refreshOutcome = ServiceRefreshOutcome::None; // m_refreshOutcome：最近一轮刷新的结局。
    QString m_refreshOutcomeText;                     // m_refreshOutcomeText：后台错误原文（注册表交叉检查失败或枚举失败），显示时按当前语言翻译。
    QDateTime m_serviceListSampledAt;                 // m_serviceListSampledAt：当前表中列表的采集完成时间。
    QElapsedTimer m_serviceRefreshTimer;              // m_serviceRefreshTimer：本轮刷新开始时启动的计时器。
    qint64 m_serviceRefreshElapsedMs = -1;            // m_serviceRefreshElapsedMs：当前列表的采集耗时毫秒；-1 表示不显示。
    std::array<QRgb, 3> m_appliedServiceStateTintColors{}; // m_appliedServiceStateTintColors：上次重设时的运行中 / 过渡态 / 自动启动底色。
    bool m_serviceRowThemeRefreshScheduled = false;   // m_serviceRowThemeRefreshScheduled：运行状态底色重设是否已排队。
};
