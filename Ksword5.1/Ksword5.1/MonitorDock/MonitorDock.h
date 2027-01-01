namespace ks::monitor { class MonitorCanonicalExport; }
#include "../UI/StructuredFieldView.h"
#pragma once

// ============================================================
// MonitorDock.h
// 作用：
// 1) 实现监控页“WMI / ETW”双侧边栏 Tab；
// 2) 提供 WMI Provider 枚举、事件类选择、订阅控制与事件展示；
// 3) 提供 ETW Provider 枚举、参数配置、实时结果表与导出能力。
// ============================================================

#include "ProcessTraceTimelineWidget.h"
#include "WmiEventArchive.h"
#include "EtwArchiveMetadata.h"
#include "../UI/PageNavigationCatalog.h"
#include "../UI/AsyncUiDispatcher.h"
#include "../Framework.h"

// F-05：ARK 风险中心的每行进程身份都要带一份采集结果（成功 / 权限不足 / 其它失败
// 是不同的值），所以直接复用共享的 CollectionOutcome，不再另造平行枚举。
// 该头是 Qt-free / Win32-free 的纯值类型头，不会把分析层拖进 Qt 依赖。
#include "../../../shared/evidence/EvidenceEnvelope.h"

// ARK 风险中心与首页深度体检共用的计分、判定、来源分组与筛选规则（Qt-free / Win32-free），
// 条目里的判定与来源分组字段直接使用这里的枚举，两处读同一个值。
#include "../../../shared/evidence/ArkRiskScore.h"

// 风险判定到界面判定等级的映射（arkRiskVerdictLevel）返回 ks::ui::VerdictLevel，首页发现也用它。
#include "../UI/VerdictPresentation.h"

#include <QDateTime>
#include <QElapsedTimer>
#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QRegularExpression>
#include <QStringList>
#include <QWidget>

#include <atomic>      // std::atomic_bool：后台订阅状态控制。
#include <condition_variable> // std::condition_variable：等待 ETW 后台归档扫描安全退出。
#include <cstdint>     // std::uint32_t：PID 等固定宽度整数。
#include <deque>       // std::deque：高频 ETW 事件的有界 FIFO 队列。
#include <functional>  // std::function：筛选匹配回调。
#include <memory>      // std::unique_ptr：线程对象托管。
#include <mutex>       // std::mutex：ETW 待刷新队列并发保护。
#include <string>      // std::string：日志输出与 COM 文本桥接。
#include <thread>      // std::thread：WMI 订阅后台线程。
#include <unordered_map> // std::unordered_map：字段映射缓存。
#include <utility>     // std::pair：筛选字段键值映射。
#include <vector>      // std::vector：Provider/事件快照容器。

// Qt 前置声明：减少头文件编译依赖。
namespace ks::monitor { class EventFilterProjection; }
// ETW 捕获参数分区与归档后台任务进度行（实现见 EtwCaptureParameterPanel / EtwCaptureArchiveProgress）。
namespace ks::monitor { class EtwCaptureParameterPanel; class EtwCaptureArchiveProgress; }
class QCheckBox;
class QComboBox;
class QHBoxLayout;
class QLabel;
class QLineEdit;
class QListWidget;
class QListWidgetItem;
class QPlainTextEdit;
class QPushButton;
class QSortFilterProxyModel;
class QSpinBox;
class QStandardItemModel;
class QTableWidget;
class QTableWidgetItem;
class QTableView;
class QTabWidget;
class QTimer;
class QEvent;
class QScrollArea;
class QVBoxLayout;
class QGridLayout;
class QShowEvent;
class QBarSet;
class QChartView;
class QLineSeries;
class QValueAxis;
class CodeEditorWidget;
namespace ks::ui { class CompleteExportOperation; }
namespace ks::ui { class InlineProgressStrip; } // 风险中心逐来源进度行，定义见 UI/InlineProgressStrip.h。
// 风险中心判定筛选标签、原因/建议说明条与页底采集摘要行，定义见 UI 下同名头文件。
namespace ks::ui { class ResultFilterBar; class VerdictGuidanceStrip; class CollectionSummaryLine; }
class WinAPIDock;
class QDialog;
class ProcessTraceMonitorWidget;
class DirectKernelCallMonitorWidget;
class KernelCallbackMonitorWidget;
namespace ks::behavior_analysis { class BehaviorAnalysisWorkspace; }

// COM 前置声明：避免在头文件引入大量 WMI 头。
struct IWbemClassObject;
struct IWbemLocator;
struct IWbemServices;
struct IEnumWbemClassObject;
struct _EVENT_RECORD;

class MonitorDock final : public QWidget
{
    Q_OBJECT

public:
    // 构造函数：
    // - 作用：初始化 WMI/ETW 页面、连接信号槽并执行首轮枚举。
    // - 参数 parent：Qt 父控件。
    explicit MonitorDock(QWidget* parent = nullptr);

    // 析构函数：
    // - 作用：停止后台线程与定时器，确保资源释放。
    ~MonitorDock() override;

    // activateMonitorTab：
    // - 作用：把监控页内部子页切到指定 tab；
    // - 调用：MainWindow 需要把启动默认页或跳转目标定位到“WinAPI / WMI / ETW / 进程定向”时调用。
    void activateMonitorTab(const QString& tabKey);
    static ks::ui::PageNavigationCatalog navigationCatalog(const MonitorDock* existing = nullptr);
    QWidget* activateNavigationDescriptor(const QString& id);
    // 返回同一惰性WinAPI业务页；只初始化UI，不启动采集、不改变导航选中项。
    WinAPIDock* winApiFilterOwner();
    // GUI线程借出原ETW简易/详细/文件操作区，dialog结束自动归位。
    QWidget* borrowEtwFilterPanel(QDialog* dialog, QWidget* parent);

protected:
    // event：
    // - 作用：捕获主题/调色板变化并刷新动态样式；
    // - 入参 eventPointer：Qt 分发的事件对象；
    // - 返回：true 表示事件被当前控件或基类处理。
    bool event(QEvent* eventPointer) override;

    // showEvent：
    // - 首次显示时再触发 WMI/ETW Provider 枚举；
    // - 避免主窗口启动阶段并发拉起多路后台发现任务。
    void showEvent(QShowEvent* event) override;
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    // WmiProviderEntry：
    // - 作用：保存单个 WMI Provider 表格行信息。
    struct WmiProviderEntry
    {
        QString providerName;      // Provider 名称。
        QString nameSpaceText;     // 命名空间。
        QString clsidText;         // CLSID 文本。
        int eventClassCount = 0;   // 支持事件类数量。
        bool subscribable = false; // 是否可订阅。
    };

    // EtwProviderEntry：
    // - 作用：保存 ETW Provider 基础信息。
    struct EtwProviderEntry
    {
        QString providerName;      // Provider 名称。
        QString providerGuidText;  // Provider GUID 字符串。
    };

    // EtwSessionEntry：
    // - 作用：保存系统中一个活动 ETW 会话的快照信息；
    // - 调用：ETW 会话栏枚举、展示与停止指定会话时复用。
    struct EtwSessionEntry
    {
        QString sessionName;   // 活动会话名称，用于按名称控制会话。
        QString modeText;      // 会话模式的界面文本。
        QString bufferText;    // 缓冲区配置的界面文本。
        quint32 eventsLost = 0; // 枚举时的丢失事件数。
        quint32 logFileMode = 0; // 原始 ETW 模式，供私有会话刷新缓冲区使用。
        GUID sessionGuid{};    // 枚举得到的会话 GUID，供 ControlTrace 使用。
        QString logFilePath;   // 会话写入的 ETL 文件路径。
    };

public:
    // ========================= ETW 双筛选器 ==========================
    // EtwFilterStage：
    // - 作用：区分“前置筛选（不捕获）”与“后置筛选（仅隐藏显示）”。
    enum class EtwFilterStage : int
    {
        Pre = 0,
        Post = 1
    };

    // EtwStringMatchMode：
    // - 作用：字符串匹配模式；底层统一编译为正则表达式执行。
    enum class EtwStringMatchMode : int
    {
        Regex = 0,
        Exact = 1,
        Contains = 2,
        Prefix = 3,
        Suffix = 4
    };

    // EtwFilterFieldType：
    // - 作用：标记筛选字段值类型，驱动编译与匹配策略。
    enum class EtwFilterFieldType : int
    {
        Text = 0,
        Number = 1,
        NumberOrText = 2,
        Ip = 3,
        Port = 4,
        TimeRange = 5
    };

    // EtwFilterFieldId：
    // - 作用：统一标识 ETW 筛选字段，便于规则编译后快速匹配。
    enum class EtwFilterFieldId : int
    {
        ProviderName = 0,
        ProviderGuid,
        ProviderCategory,
        EventId,
        EventName,
        Task,
        Opcode,
        Level,
        KeywordMask,
        HeaderPid,
        HeaderTid,
        ActivityId,
        TimestampRange,
        ResourceType,
        Action,
        Target,
        Status,
        DetailKeyword,
        TargetPid,
        ParentPid,
        TargetTid,
        ProcessName,
        ImagePath,
        CommandLine,
        FilePath,
        FileOldPath,
        FileNewPath,
        FileOperation,
        FileStatusCode,
        FileAccessMask,
        RegistryKeyPath,
        RegistryValueName,
        RegistryHive,
        RegistryOperation,
        RegistryStatus,
        SourceIp,
        SourcePort,
        DestinationIp,
        DestinationPort,
        Protocol,
        Direction,
        Domain,
        Host,
        AuditResult,
        UserText,
        SidText,
        SecurityPid,
        SecurityTid,
        SecurityLevel,
        ScriptHostProcess,
        ScriptKeyword,
        ScriptTaskName,
        WmiClassName,
        WmiNamespace
    };

    struct EtwFilterNumericRange
    {
        std::uint64_t minValue = 0;
        std::uint64_t maxValue = 0;
    };

    struct EtwFilterIpRange
    {
        std::uint32_t minValue = 0;
        std::uint32_t maxValue = 0;
    };

    struct EtwFilterPortRange
    {
        std::uint16_t minValue = 0;
        std::uint16_t maxValue = 0;
    };

    struct EtwFilterFieldUiState
    {
        EtwFilterFieldId fieldId = EtwFilterFieldId::ProviderName;
        QString fieldKey;
        QString fieldLabel;
        QLineEdit* inputEdit = nullptr;
    };

    struct EtwFilterCategoryCheckUiState
    {
        QString categoryText;
        QCheckBox* checkBox = nullptr;
    };

    struct EtwSimpleFilterCheckUiState
    {
        QString valueText;
        QCheckBox* checkBox = nullptr;
    };

    struct EtwSimpleFilterUiState
    {
        QWidget* panelWidget = nullptr;
        QCheckBox* enabledCheck = nullptr;
        QPushButton* clearButton = nullptr;
        QLabel* stateLabel = nullptr;
        QLineEdit* pidEdit = nullptr;
        QLineEdit* processNameEdit = nullptr;
        QLineEdit* filePathEdit = nullptr;
        QLineEdit* eventIdEdit = nullptr;
        QLineEdit* eventNameEdit = nullptr;
        QLineEdit* registryPathEdit = nullptr;
        QLineEdit* networkAddressEdit = nullptr;
        QLineEdit* networkPortEdit = nullptr;
        QLineEdit* statusEdit = nullptr;
        QLineEdit* customProviderEdit = nullptr;
        QLineEdit* customActionEdit = nullptr;
        QTimer* applyDebounceTimer = nullptr;
        std::vector<EtwSimpleFilterCheckUiState> providerCheckList;
        std::vector<EtwSimpleFilterCheckUiState> actionCheckList;
    };

    struct EtwFilterRuleGroupUiState
    {
        int groupId = 0;
        QWidget* containerWidget = nullptr;
        QLabel* titleLabel = nullptr;
        QCheckBox* enabledCheck = nullptr;
        QPushButton* removeGroupButton = nullptr;

        QComboBox* stringModeCombo = nullptr;
        QCheckBox* caseSensitiveCheck = nullptr;
        QCheckBox* invertCheck = nullptr;
        QCheckBox* detailVisibleColumnsCheck = nullptr;
        QCheckBox* detailMatchAllFieldsCheck = nullptr;

        std::vector<EtwFilterFieldUiState> fieldList;
        std::vector<EtwFilterCategoryCheckUiState> categoryCheckList;
    };

    // EtwSimpleFilterModel：
    // - 作用：保存与 Qt 控件解耦的简易筛选输入；
    // - 导入时先在临时模型中完成解析和编译，避免无效配置污染当前界面。
    struct EtwSimpleFilterModel
    {
        bool enabled = true;                         // enabled：是否启用本阶段简易筛选。
        QString pidText;                             // pidText：PID 单值或范围列表。
        QString processNameText;                     // processNameText：进程名包含条件。
        QString filePathText;                        // filePathText：文件路径包含条件。
        QString eventIdText;                         // eventIdText：事件 ID 单值或范围列表。
        QString eventNameText;                       // eventNameText：事件名包含条件。
        QString registryPathText;                    // registryPathText：注册表路径包含条件。
        QString networkAddressText;                  // networkAddressText：IPv4、CIDR 或地址范围。
        QString networkPortText;                     // networkPortText：网络端口单值或范围。
        QString statusText;                          // statusText：状态文本包含条件。
        QString customProviderText;                  // customProviderText：自定义 Provider 名称或 GUID。
        QString customActionText;                    // customActionText：自定义行为文本。
        QStringList providerPresetNameList;          // providerPresetNameList：已选 Provider 预设。
        QStringList actionPresetList;                // actionPresetList：已选行为预设。
    };

    // EtwFilterRuleFieldModel：
    // - 作用：保存详细规则组中的一个字段输入及其稳定字段身份。
    struct EtwFilterRuleFieldModel
    {
        EtwFilterFieldId fieldId = EtwFilterFieldId::ProviderName; // fieldId：运行时字段枚举。
        QString fieldKey;                           // fieldKey：配置文件中的稳定字段键。
        QString fieldLabel;                         // fieldLabel：编译错误中使用的字段名称。
        QString inputText;                          // inputText：用户输入的原始规则文本。
    };

    // EtwFilterRuleGroupModel：
    // - 作用：保存一个与控件无关的详细筛选规则组。
    struct EtwFilterRuleGroupModel
    {
        int groupId = 0;                            // groupId：本次模型内的规则组标识。
        bool enabled = true;                        // enabled：是否启用当前规则组。
        EtwStringMatchMode stringMode = EtwStringMatchMode::Regex; // stringMode：字符串匹配方式。
        bool caseSensitive = false;                 // caseSensitive：字符串是否区分大小写。
        bool invertMatch = false;                   // invertMatch：是否反向匹配规则组。
        bool detailVisibleColumnsOnly = false;      // detailVisibleColumnsOnly：Detail 是否仅匹配可见列。
        bool detailMatchAllFields = true;           // detailMatchAllFields：Detail 是否匹配全部字段。
        QStringList providerCategoryList;           // providerCategoryList：已选 Provider 分类。
        std::vector<EtwFilterRuleFieldModel> fieldList; // fieldList：非空字段规则列表。
    };

    // EtwFilterConfigModel：
    // - 作用：一次性承载前置/后置简易规则和详细规则；
    // - 该模型通过全部编译后才允许提交到 UI、运行时和默认配置。
    struct EtwFilterConfigModel
    {
        EtwSimpleFilterModel preSimpleFilter;        // preSimpleFilter：前置简易筛选模型。
        EtwSimpleFilterModel postSimpleFilter;       // postSimpleFilter：后置简易筛选模型。
        std::vector<EtwFilterRuleGroupModel> preGroupList;  // preGroupList：前置详细规则。
        std::vector<EtwFilterRuleGroupModel> postGroupList; // postGroupList：后置详细规则。
    };

    struct EtwFilterRuleFieldCompiled
    {
        EtwFilterFieldId fieldId = EtwFilterFieldId::ProviderName;
        QString fieldKey;
        QString fieldLabel;
        EtwFilterFieldType fieldType = EtwFilterFieldType::Text;
        bool requiresDecodedPayload = false;
        std::vector<QRegularExpression> regexRuleList;
        std::vector<EtwFilterNumericRange> numericRangeList;
        std::vector<EtwFilterIpRange> ipRangeList;
        std::vector<EtwFilterPortRange> portRangeList;
    };

    struct EtwFilterRuleGroupCompiled
    {
        int groupId = 0;
        int displayIndex = 0;
        bool enabled = true;
        EtwStringMatchMode stringMode = EtwStringMatchMode::Regex;
        bool caseSensitive = false;
        bool invertMatch = false;
        bool detailVisibleColumnsOnly = false;
        bool detailMatchAllFields = true;
        bool requiresDecodedPayload = false;
        std::vector<EtwFilterRuleFieldCompiled> fieldList;

        bool hasAnyCondition() const
        {
            return !fieldList.empty();
        }
    };

    struct EtwSimpleFilterCompiled
    {
        bool enabled = true;
        std::vector<EtwFilterNumericRange> pidRangeList;
        std::vector<EtwFilterNumericRange> eventIdRangeList;
        std::vector<EtwFilterIpRange> networkAddressRangeList;
        std::vector<EtwFilterPortRange> networkPortRangeList;
        QStringList providerPresetNameList;
        QStringList providerCustomTokenList;
        QStringList actionPresetList;
        QStringList actionCustomTokenList;
        QStringList processNameTokenList;
        QStringList filePathTokenList;
        QStringList eventNameTokenList;
        QStringList registryPathTokenList;
        QStringList statusTokenList;

        bool hasAnyCondition() const
        {
            return enabled
                && (!pidRangeList.empty()
                    || !eventIdRangeList.empty()
                    || !networkAddressRangeList.empty()
                    || !networkPortRangeList.empty()
                    || !providerPresetNameList.empty()
                    || !providerCustomTokenList.empty()
                    || !actionPresetList.empty()
                    || !actionCustomTokenList.empty()
                    || !processNameTokenList.empty()
                    || !filePathTokenList.empty()
                    || !eventNameTokenList.empty()
                    || !registryPathTokenList.empty()
                    || !statusTokenList.empty());
        }

        bool requiresDecodedPayload() const
        {
            return hasAnyCondition()
                && (!pidRangeList.empty()
                    || !networkAddressRangeList.empty()
                    || !networkPortRangeList.empty()
                    || !actionPresetList.empty()
                    || !actionCustomTokenList.empty()
                    || !processNameTokenList.empty()
                    || !filePathTokenList.empty()
                    || !registryPathTokenList.empty()
                    || !statusTokenList.empty());
        }
    };

    struct EtwFilterStageCompiledSnapshot
    {
        EtwSimpleFilterCompiled simpleFilter;
        std::vector<EtwFilterRuleGroupCompiled> detailedGroupList;
    };

    // EtwFilterConfigCompiledModel：
    // - 作用：保存临时配置模型四条路径的完整编译结果；
    // - 只有四条路径都成功时才会替换当前运行时筛选器。
    struct EtwFilterConfigCompiledModel
    {
        EtwSimpleFilterCompiled preSimpleFilter;     // preSimpleFilter：前置简易规则编译结果。
        EtwSimpleFilterCompiled postSimpleFilter;    // postSimpleFilter：后置简易规则编译结果。
        std::vector<EtwFilterRuleGroupCompiled> preGroupList;  // preGroupList：前置详细规则编译结果。
        std::vector<EtwFilterRuleGroupCompiled> postGroupList; // postGroupList：后置详细规则编译结果。
    };

    struct EtwCapturedEventRow
    {
        std::uint64_t archiveSequence = 0;
        bool decodedReady = false;
        QString timestampText;
        std::uint64_t timestampValue = 0;
        QString providerName;
        QString providerGuid;
        QString providerCategory;
        int eventId = 0;
        QString eventName;
        int task = 0;
        QString taskName;
        int opcode = 0;
        QString opcodeName;
        int level = 0;
        QString levelText;
        std::uint64_t keywordMaskValue = 0;
        QString keywordMaskText;
        std::uint32_t headerPid = 0;
        std::uint32_t headerTid = 0;
        QString activityId;
        QString pidTidText;
        QString detailSummary;
        QJsonObject detailObject;
        QString detailVisibleText;
        QString detailAllText;

        QString resourceTypeText;
        QString actionText;
        QString targetText;
        QString statusText;

        std::uint32_t targetPid = 0;
        bool targetPidValid = false;
        std::uint32_t parentPid = 0;
        bool parentPidValid = false;
        std::uint32_t targetTid = 0;
        bool targetTidValid = false;

        QString processNameText;
        QString imagePathText;
        QString commandLineText;

        QString filePathText;
        QString fileOldPathText;
        QString fileNewPathText;
        QString fileOperationText;
        QString fileStatusCodeText;
        QString fileAccessMaskText;

        QString registryKeyPathText;
        QString registryValueNameText;
        QString registryHiveText;
        QString registryOperationText;
        QString registryStatusText;

        QString sourceIpText;
        std::uint32_t sourceIpValue = 0;
        bool sourceIpValid = false;
        std::uint16_t sourcePort = 0;
        bool sourcePortValid = false;
        QString destinationIpText;
        std::uint32_t destinationIpValue = 0;
        bool destinationIpValid = false;
        std::uint16_t destinationPort = 0;
        bool destinationPortValid = false;
        QString protocolText;
        QString directionText;
        QString domainText;
        QString hostText;

        QString auditResultText;
        QString userText;
        QString sidText;
        std::uint32_t securityPid = 0;
        bool securityPidValid = false;
        std::uint32_t securityTid = 0;
        bool securityTidValid = false;
        QString securityLevelText;

        QString scriptHostProcessText;
        QString scriptKeywordText;
        QString scriptTaskNameText;
        QString wmiClassNameText;
        QString wmiNamespaceText;
    };

    // GUI线程冻结已应用的规则；传值后可在AA线程调用matchesEtwFilter，不访问Dock。
    EtwFilterStageCompiledSnapshot etwFilterSnapshot(EtwFilterStage stage) const;
    // 调用原解释器匹配完整已解码行；不附加本Dock的现场时间轴或PID焦点。
    static bool matchesEtwFilter(const EtwFilterStageCompiledSnapshot& filter, const EtwCapturedEventRow& row);
    // 后台按需匹配：输入冻结规则及本次有效的原生record；空指针拒绝，无条件直接放行。
    // 有条件先复用报头预判，再按实际命中的字段解码payload；不访问Dock或控件。
    static bool matchesEtwRecordFilter(
        const EtwFilterStageCompiledSnapshot& filter,
        const struct _EVENT_RECORD* record);
    // 后台调用：借用本次有效的原生record，复用原TDH/语义解析并返回自持有的筛选行。
    // providerName为会话已知名称；缺省按原Provider目录/schema解析，无Dock或控件访问。
    // decodePayload=false仅准备报头；true包含原详情、字段及身份，供AA原解释器消费。
    static EtwCapturedEventRow decodeEtwRecordSnapshot(
        const struct _EVENT_RECORD* record,
        const QString& providerName = QString(),
        bool decodePayload = true);
    // 复用原详细规则编译器生成provider/可选id屏蔽谓词；eventId=-1表示整个provider。
    // 输出与当前阶段规则分别匹配后取AND，不能追加进原OR组而扩大其它规则的放行范围。
    bool compileEtwEventExclusion(const QString& providerGuid, int eventId,
        EtwFilterStageCompiledSnapshot& filterOut, QString& errorOut) const;

public:
    // ArkRiskSnapshotOrigin：
    // - 作用：标明一次风险采集由谁发起，共享快照仓据此判断风险中心是否在等首页那一轮；
    // - RiskCenterRefresh：风险中心页自己的刷新；HomeDeepCheck：首页深度体检。
    enum class ArkRiskSnapshotOrigin : int
    {
        RiskCenterRefresh = 0,
        HomeDeepCheck = 1
    };

    // ArkRiskCenterEntry：
    // - 作用：保存 ARK 风险中心的一行聚合结果；
    // - 输入：由 MonitorDock 的只读查询聚合生成；
    // - 返回行为：纯数据对象，供表格、详情和 JSON/CSV 导出复用。
    struct ArkRiskCenterEntry
    {
        QString sourceName;
        QString category;
        QString title;
        QString detail;
        QString riskScoreText;
        double riskScore = 0.0;
        QJsonObject payload;
        QStringList searchFields; // Prepared once after the complete payload/identity is frozen.

        // ---- F-09 / F-12：导航所需的身份与证据 id，在采集瞬间固定下来 ----

        // evidenceId：本行在当前快照内的唯一证据编号。
        // 为什么必须有：F-12 要求导航带得上证据 id，否则跳过去就回不到原始证据；
        // Ksword::Evidence::DecideNavigation 对空 id 直接判 EvidenceIdMissing。
        QString evidenceId;

        // identityBootId：采集所属运行会话标识。
        // 为什么随行保存而不是点击时现取：ObjectIdentity.h 里 ProcessInstanceId 只有
        // bootId 非空且两侧相等才可能给出 Strong 身份与跨会话主键；若点击时补一个
        // “当前值”，一份跨会话的旧快照就会假装和现场同属一个启动周期。
        QString identityBootId;

        // processId：本行指向的进程 PID；0 表示这条风险与任何进程实例无关。
        std::uint32_t processId = 0U;

        // processCreateTimeKnown / processCreateTime100ns：采集瞬间读到的创建时间。
        // 为什么拆成两个字段：0 是合法的时间值，用 0 表示“未知”会让 PID 复用检查
        // 静默失效（LosslessValue.h 里 OptionalU64 的两态约定就是为此）。
        bool processCreateTimeKnown = false;
        std::uint64_t processCreateTime100ns = 0U;

        // processIdentityOutcome：采集期身份查询的结果。
        // 为什么保留整份 outcome：F-05 要求“权限不足 / 进程不存在 / 其它失败”不能塌
        // 成一个布尔，原始 Win32 错误码与原文消息都要留着；message 是未本地化的源
        // 文本，因为它在工作线程生成，那里不允许调用 LanguageManager。
        Ksword::Evidence::CollectionOutcome processIdentityOutcome;

        // ---- 判定与来源分组：追加条目时在采集线程上算好，首页与风险中心读同一个值 ----

        // sourceGroup：本行所属来源分组（隐藏进程/线程、内核钩子、内核回调、驱动完整性、
        // 可疑内核内存，写入审计等归入 Other），按来源名精确匹配得到。
        Ksword::Evidence::ArkRiskSourceGroup sourceGroup = Ksword::Evidence::ArkRiskSourceGroup::Other;

        // verdict：行判定；驱动 / CPU 完整性与回调行来自共享判定表（ArkRiskVerdictRules），其余来源按评分、状态行与提示位算出；状态行恒为 Unavailable。
        Ksword::Evidence::ArkRiskVerdict verdict = Ksword::Evidence::ArkRiskVerdict::Unavailable;

        // statusRow：来源查询失败或驱动不支持时写入的状态行；不计入任何分组计数，只在“全部”里显示。
        bool statusRow = false;

        // noticeFlags：只产生“提示”的风险位（不加分），例如私有可执行内存、PID 字段不一致。
        std::uint32_t noticeFlags = 0U;
    };

    // ArkRiskSourceStatus：
    // - 作用：风险中心单个只读来源本次查询的结构化状态，不含界面文案；
    // - 供首页体检区分“驱动未加载 / 不支持 / 查询失败 / 成功”。
    struct ArkRiskSourceStatus
    {
        QString sourceName;          // sourceName：来源名，与条目的 sourceName 一致。
        QString category;            // category：来源分类。
        bool ok = false;             // ok：本来源查询成功。
        bool unsupported = false;    // unsupported：驱动不支持或版本过旧。
        bool deviceMissing = false;  // deviceMissing：驱动设备打不开（通常是驱动未加载）。
        bool partial = false;        // partial：查询成功但覆盖不完整（状态非 OK、返回数少于总数或缺少采集能力）。
        unsigned long win32Error = 0;// win32Error：失败时的原始 Win32 错误码。
        // sourceGroup：本来源所属分组，追加状态时按来源名算出。
        Ksword::Evidence::ArkRiskSourceGroup sourceGroup = Ksword::Evidence::ArkRiskSourceGroup::Other;
        // retained：本来源的结果沿用自上一份快照（本次采集被取消、没查到这一组）。
        bool retained = false;
        // sampledAtUtc：本来源结果的采集时间（UTC）；沿用的来源保留原来的时间。
        QDateTime sampledAtUtc;
    };

    // ArkRiskCollection：
    // - 作用：风险中心九路只读来源的一次完整采集结果；
    // - entries 已按判定、再按 riskScore 降序排列（ArkRiskRowRanksBefore）并固定了导航身份，含失败来源的状态行。
    // - statusLines 与 sources 按同一顺序一一对应（每记录一路来源各追加一项）。
    struct ArkRiskCollection
    {
        std::vector<ArkRiskCenterEntry> entries;  // entries：风险条目。
        QStringList statusLines;                  // statusLines：每个来源一行的状态原文。
        std::vector<ArkRiskSourceStatus> sources; // sources：每个来源的结构化状态。
        bool canceled = false;                    // canceled：采集途中被取消，结果不完整。
        std::uint64_t collectionTicket = 0;       // collectionTicket：快照仓分配的进程内唯一采集票据，写进证据编号。
        std::uint64_t publishSequence = 0;        // publishSequence：本次结果发布到快照仓后的发布序号（完成顺序）。
    };

    // ArkRiskCollectionProgress：
    // - 作用：collectArkRiskEntries 每记录完一路来源（含该来源的条目）后回调一次的进度；
    // - partial 指向截至目前的采集结果（未排序、未固定导航身份），只在回调期间有效，
    //   需要跨线程使用的内容必须在回调里复制。
    struct ArkRiskCollectionProgress
    {
        int doneSources = 0;                        // doneSources：已记录的来源数。
        int totalSources = 0;                       // totalSources：本次采集的来源总数。
        QString sourceName;                         // sourceName：刚记录完的来源名（原文，不是界面文字）。
        const ArkRiskCollection* partial = nullptr; // partial：截至目前的采集结果，只在回调期间有效。
        // sourceGroup：刚记录完的来源所属分组。
        Ksword::Evidence::ArkRiskSourceGroup sourceGroup = Ksword::Evidence::ArkRiskSourceGroup::Other;
    };

    // ArkRiskProgressCallback：采集进度回调，在调用 collectArkRiskEntries 的后台线程上同步调用。
    using ArkRiskProgressCallback = std::function<void(const ArkRiskCollectionProgress&)>;

    // collectArkRiskEntries 作用：
    // - 执行风险中心九路只读来源查询、打分、排序并固定导航身份，再把结果发布到进程级共享快照仓；
    // - 调用方式：只能在后台线程调用（会串行发起多次 IOCTL）；风险中心页与首页深度体检共用；
    // - 入参 sessionBootId：界面线程预先取得的会话标识（arkRiskCollectionSessionBootId）；
    // - 入参 origin：发起方；快照仓据此让风险中心在首页采集期间等待而不是重复扫描；
    // - 入参 canceled：可为空；返回 true 时在第一路来源之前或来源之间提前结束；
    // - 入参 progress：可为空；每记录完一路来源回调一次，不改变查询顺序与结果；
    // - 处理：取消的结果同样发布，快照仓按来源分组沿用上一份快照里没查到的分组；
    // - 返回：本次采集的原始结果（不含沿用的分组），collectionTicket 与 publishSequence 已填好。
    static ArkRiskCollection collectArkRiskEntries(
        const QString& sessionBootId,
        ArkRiskSnapshotOrigin origin,
        const std::function<bool()>& canceled,
        const ArkRiskProgressCallback& progress = ArkRiskProgressCallback());

    // publishArkRiskDriverUnavailable 作用：
    // - 发布一份“驱动不可用”的空快照（不与上一份合并），风险中心随即显示同样的“需要驱动”状态；
    // - 调用方式：任意线程；首页静默探测驱动失败、不发起采集时调用；
    // - 入参 origin：发起方。
    static void publishArkRiskDriverUnavailable(ArkRiskSnapshotOrigin origin);

    // arkRiskVerdictLevel 作用：
    // - 把风险判定映射成界面判定等级：高危→Danger、可疑→Suspicious、提示→Notice、
    //   低风险→Trusted、无法检查→Unverifiable；
    // - 调用方式：纯函数，可在工作线程调用；首页用它填写发现的等级。
    static ks::ui::VerdictLevel arkRiskVerdictLevel(Ksword::Evidence::ArkRiskVerdict verdict);

    // applyNavigationFilter 作用：
    // - 首页或其它页面带筛选跳转到风险中心时调用（PageNavigationCatalog 自动检测）；
    // - 入参 pageId：只接受 "ark-risk"；入参 filterId：all / attention / cross_view / hooks /
    //   callbacks / driver_integrity / memory；
    // - 处理：先接手共享快照（不会在已有快照或采集进行中时再扫描一次），清空搜索词，再切换筛选；
    // - 返回：识别并应用了筛选为 true，其它页 id 或未知筛选 id 为 false。
    bool applyNavigationFilter(const QString& pageId, const QString& filterId);

    // arkRiskCollectionSessionBootId 作用：返回本次运行的会话标识，须在界面线程首次调用。
    static QString arkRiskCollectionSessionBootId();

    // navigateToProcessDetailFromArkRiskRow 作用：
    // - 输入：风险中心表格的显示行号（由该表右键菜单传入）；
    // - 处理：F-12 先用 Ksword::Evidence::DecideNavigation 判定这条导航请求是否成立
    //   （身份可用、证据 id 在场且仍在快照内、目标页存在、对象仍在），F-09 再用
    //   ResolveProcessNavigation 在跳转瞬间重新校验进程实例身份；两道都过才调用
    //   ks::ui::OpenProcessDetailByIdentity；
    // - 返回：无返回值。任一判据不过只弹出说明，绝不退回裸 PID 跳转——那正是 PID
    //   复用后打开无关进程的入口。
    void navigateToProcessDetailFromArkRiskRow(int tableRow);

private:
    // ========================= UI 初始化 =========================
    void initializeUi();
    void initializePerformancePanel();
    void initializeWmiTab();
    void initializeEtwTab();
    // initializeArkRiskCenterTab 作用：
    // - 构建只读 ARK 风险中心页，聚合 Memory/Process/Driver/Callback/Hook 发现；
    // - 提供 JSON/CSV 导出入口；
    // - 不新增 KernelDock 页面，也不提供危险写按钮。
    void initializeArkRiskCenterTab();

    // ensureDirectKernelCallTabInitialized 作用：
    // - 输入：无，读取 m_directKernelCallHostPage 与 m_directKernelCallWidget；
    // - 处理：首次进入“直接内核调用”页时再创建真实控件和 syscall 映射；
    // - 返回：无返回值，控件挂入宿主布局后由 Qt 父子树释放。
    void ensureDirectKernelCallTabInitialized();
    void ensureKernelCallbackTabInitialized();
    void ensureWinApiTabInitialized();
    // 首次激活行为追踪时从宿主创建只读工作台，无返回值。
    void ensureBehaviorAnalysisTabInitialized();

    // triggerDeferredDiscoveryForCurrentTab 作用：
    // - 输入：无，读取当前内部 Tab；
    // - 处理：仅在用户进入 WMI/ETW 页时触发对应首轮 Provider/会话发现；
    // - 返回：无返回值，实际枚举仍走后台线程。
    void triggerDeferredDiscoveryForCurrentTab();
    void initializeConnections();
    // refreshArkRiskCenterAsync 作用：
    // - 异步汇总多个 ArkDriverClient 只读查询的风险发现；
    // - 按判定、再按 riskScore 排序并回填表格；
    // - 返回值：无。
    void refreshArkRiskCenterAsync();
    // rebuildArkRiskCenterTable 作用：
    // - 按当前过滤条件重建 ARK 风险中心表格；
    // - 只做缓存投影，不再次发起 R0 调用；
    // - 返回值：无。
    void rebuildArkRiskCenterTable();
    // showArkRiskCenterDetailForCurrentRow 作用：
    // - 展示风险中心当前选中行的结构化 JSON 与摘要；
    // - 只读取本地缓存，不访问驱动；
    // - 返回值：无。
    void showArkRiskCenterDetailForCurrentRow() const;
    // exportArkRiskCenterAsJson / exportArkRiskCenterAsCsv 作用：
    // - 将当前风险中心缓存导出为 JSON 或 CSV；
    // - 若缓存为空则提示未集成或无结果；
    // - 返回值：无。
    void exportArkRiskCenterAsJson() const;
    void startArkRiskCenterExport(bool asCsv);
    void updateArkRiskExportActions();
    void exportArkRiskCenterAsCsv() const;

    // ========================= ARK 风险共享快照仓 =========================
    // 实现见 MonitorDock.ArkRiskSnapshot.cpp。首页深度体检与风险中心的每次采集都发布到这里，
    // 风险中心按发布序号接手最新一份，首页一行点进来看到的就是首页那一轮结果，不再扫描第二次。

    // ArkRiskSnapshot：一份已发布、不可变的风险快照。
    struct ArkRiskSnapshot
    {
        ArkRiskCollection collection;      // collection：发布后的采集结果（取消时已合并沿用的分组）。
        std::uint64_t publishSequence = 0; // publishSequence：发布序号，按完成顺序递增。
        std::uint64_t collectionTicket = 0;// collectionTicket：产生本快照的采集票据；驱动不可用快照为 0。
        ArkRiskSnapshotOrigin origin = ArkRiskSnapshotOrigin::RiskCenterRefresh; // origin：发起方。
        QDateTime sampledAtUtc;            // sampledAtUtc：发布时刻（UTC），摘要行显示它。
        bool driverUnavailable = false;    // driverUnavailable：首页探测到驱动不可用时发布的空快照。
    };

    // ArkRiskStoreState：界面线程读取快照仓时拿到的一份状态副本。
    struct ArkRiskStoreState
    {
        std::shared_ptr<const ArkRiskSnapshot> latest; // latest：最新快照；尚未发布过为空。
        int inProgressCount = 0;                       // inProgressCount：进行中的采集数。
        bool homeInProgress = false;                   // homeInProgress：是否有首页深度体检的采集在进行。
    };

    // ArkRiskSnapshotStore：故意泄漏的进程级快照仓，定义只在 MonitorDock.ArkRiskSnapshot.cpp。
    struct ArkRiskSnapshotStore;

    // arkRiskSnapshotStore 作用：返回快照仓单例（首次调用时创建，进程结束也不析构）。
    static ArkRiskSnapshotStore& arkRiskSnapshotStore();

    // beginArkRiskCollection 作用：为一次采集分配进程内唯一票据并登记为进行中，随后通知监听者。
    // 入参 origin：发起方；返回：票据（从 1 开始）。
    static std::uint64_t beginArkRiskCollection(ArkRiskSnapshotOrigin origin);

    // publishArkRiskCollection 作用：把一次采集发布为最新快照；取消的采集按分组沿用上一份结果。
    // 入参 collection：本次原始结果（collectionTicket 必须是 begin 分配的票据）；
    // 入参 origin：发起方；入参 sampledAtUtc：本次采集完成时刻；返回：发布序号。
    static std::uint64_t publishArkRiskCollection(
        const ArkRiskCollection& collection,
        ArkRiskSnapshotOrigin origin,
        const QDateTime& sampledAtUtc);

    // abandonArkRiskCollection 作用：发布前出错时撤销进行中登记并通知监听者；不会抛出异常。
    static void abandonArkRiskCollection(std::uint64_t ticket);

    // arkRiskStoreState 作用：在锁内复制一份最新快照指针与进行中状态。
    static ArkRiskStoreState arkRiskStoreState();

    // addArkRiskSnapshotListener / removeArkRiskSnapshotListener 作用：
    // - 登记 / 注销快照变化监听者；监听者在发布线程上、两把锁都释放后调用，只允许投递；
    // - 返回 / 入参：监听者编号（从 1 开始）。
    static std::uint64_t addArkRiskSnapshotListener(std::function<void()> listener);
    static void removeArkRiskSnapshotListener(std::uint64_t listenerId);

    // ========================= ARK 风险判定界面 =========================
    // 实现见 MonitorDock.ArkRiskVerdict.cpp（筛选标签、摘要、说明条、表头列菜单、进入页面与接手快照）。

    // initializeArkRiskVerdictUi 作用：创建判定筛选标签（放进工具栏第二行）、说明条与采集摘要行，
    // 并安装表头列菜单；入参 filterRow：工具栏第二行；pageLayout：风险中心页根布局（放在结果区下方）。
    void initializeArkRiskVerdictUi(QHBoxLayout* filterRow, QVBoxLayout* pageLayout);

    // installArkRiskHeaderMenu 作用：表头右键菜单逐列勾选显示/隐藏（判定列始终显示）。
    void installArkRiskHeaderMenu();

    // enterArkRiskCenterPage 作用：进入风险中心页时接手最新快照、更新等待状态；
    // 只有完全没有数据、没有采集在进行时才自动刷新一次。
    void enterArkRiskCenterPage();

    // adoptLatestArkRiskSnapshotIfNewer 作用：快照仓里有发布序号更大的快照时换上并重建表格；
    // 返回：确实换上了新快照为 true。
    bool adoptLatestArkRiskSnapshotIfNewer();

    // updateArkRiskWaitingState 作用：首页深度体检在采集且本页没有自己刷新时，标记为“等首页结果”。
    void updateArkRiskWaitingState();

    // onArkRiskSnapshotPublished 作用：快照仓通知（采集开始、发布、撤销）投递到界面线程后的处理。
    void onArkRiskSnapshotPublished();

    // cancelArkRiskRefresh 作用：进度行取消按钮的回调，让本页的采集在下一路来源前停下。
    void cancelArkRiskRefresh();

    // refreshArkRiskSummary 作用：按刷新状态、等待状态与已接手快照重写页底采集摘要行。
    void refreshArkRiskSummary();

    // refreshArkRiskGuidance 作用：当前行被标出（提示 / 可疑 / 高危）时显示原因与建议，否则隐藏说明条。
    void refreshArkRiskGuidance() const;

    // currentArkRiskEntry 作用：返回结果表当前行对应的风险条目（指向已发布快照）；没有当前行返回空。
    // 实现见 MonitorDock.ArkRiskCenter.cpp（模型类型只在那里可见）。
    const ArkRiskCenterEntry* currentArkRiskEntry() const;
    void refreshPerformanceCharts();
    bool sampleCpuUsage(double* cpuUsageOut);
    bool sampleDiskRate(double* readBytesPerSecOut, double* writeBytesPerSecOut);
    bool sampleNetworkRate(double* rxBytesPerSecOut, double* txBytesPerSecOut);
    void appendLineSample(
        QLineSeries* series,
        QValueAxis* axisX,
        QValueAxis* axisY,
        double value);

    QWidget* monitorNavigationPage(const QString& key) const;
    // ========================= WMI 功能 ==========================
    void refreshWmiProvidersAsync();
    void refreshWmiEventClassesAsync();
    // updateWmiSubscribePanelCompactLayout：
    // - 作用：按当前事件类数量动态收敛“WMI订阅”右侧面板中的事件类表高度；
    // - 调用：初始化订阅UI后调用一次，事件类刷新完成后再次调用；
    // - 入参/出参：无（直接读取并更新成员控件尺寸）。
    void updateWmiSubscribePanelCompactLayout();
    void applyWmiProviderFilter();
    void startWmiSubscription();
    void stopWmiSubscription();
    void setWmiSubscriptionPaused(bool paused);
    struct WmiEventSnapshot {
        quint64 sequence = 0;
        QString timestamp;
        QString provider;
        QString className;
        QString pidAndName;
        ks::ui::FieldDocument document;
    };
    void enqueueWmiEventRow(
        const QString& providerName,
        const QString& className,
        const QString& pidAndName,
        const ks::ui::FieldDocument& document);
    void applyWmiEventFilter();
    void clearWmiEventFilter();
    void flushWmiPendingRows();
    void appendWmiEventRow(
        const QString& providerName,
        const QString& className,
        const QString& pidAndName,
        const ks::ui::FieldDocument& document);
    void exportWmiRowsToTsv();
    void updateWmiExportAction();
    void openWmiEventDetailViewerForRow(int row) const;
    void showWmiEventContextMenu(const QPoint& position);

    // ========================= ETW 功能 ==========================
    void refreshEtwProvidersAsync();
    // applyEtwSystemProviderSearchFilter：
    // - 作用：按系统 Provider 搜索框内容隐藏或显示右侧列表行；
    // - 调用：搜索文本变化以及 Provider 刷新完成后调用；
    // - 入参/出参：无（直接读取成员控件并更新行可见性）。
    void applyEtwSystemProviderSearchFilter();
    void refreshEtwSessionsAsync();
    void stopSelectedEtwSessions();
    // flushSelectedEtwSessions：按当前表格选择异步刷新 ETW 会话缓冲区；无参数和返回值。
    void flushSelectedEtwSessions();
    // showEtwSessionContextMenu：在会话表右键位置打开控制菜单；入参为表格局部坐标。
    void showEtwSessionContextMenu(const QPoint& position);
    void startEtwCapture();
    void stopEtwCapture();
    void setEtwCapturePaused(bool paused);
    void updateEtwCaptureActionState();
    // flushEtwPendingRows：
    // - 作用：把 ETW 后台线程积攒的事件批量刷入表格和时间轴缓存；
    // - 入参 captureFinished：true 表示刷新后按停止状态固定时间轴右边界；
    // - 返回：无返回值。
    void flushEtwPendingRows(bool captureFinished);
    // applyEtwTimelineSelection：
    // - 作用：接收 ETW 时间轴控件发出的“已扣除暂停区间”的有效起止时间；
    // - 处理：记录有效时间窗口并复用后置筛选流程隐藏表格行；
    // - 返回：无返回值。
    void applyEtwTimelineSelection(std::uint64_t start100ns, std::uint64_t end100ns);
    // etwRawTimestampToTimelineTimestamp：
    // - 作用：把 ETW 原始绝对 100ns 时间戳转换为扣除暂停区间后的时间轴时间；
    // - 入参 rawTimestamp100ns：事件或范围边界的原始 ETW 时间戳；
    // - 返回：可交给时间轴控件绘制/筛选的有效时间戳。
    std::uint64_t etwRawTimestampToTimelineTimestamp(std::uint64_t rawTimestamp100ns) const;
    // closeEtwTimelinePauseInterval：
    // - 作用：在继续监听时把当前暂停段固化为闭区间；
    // - 入参 resumeTime100ns：恢复监听瞬间的原始系统时间；
    // - 返回：无返回值。
    void closeEtwTimelinePauseInterval(std::uint64_t resumeTime100ns);
    // refreshEtwTimelineRange：
    // - 作用：根据 ETW 监听运行/暂停/停止状态更新时间轴左右边界；
    // - 入参 captureFinished：true 表示右侧固定为停止有效时间，false 表示右侧跟随运行有效时间；
    // - 返回：无返回值。
    void refreshEtwTimelineRange(bool captureFinished);
    // refreshEtwTimelinePoints：
    // - 作用：把 ETW 已捕获事件的轻量点缓存推送给时间轴重绘；
    // - 返回：无返回值。
    void refreshEtwTimelinePoints();
    // isEtwTimelineFilterActive：
    // - 作用：判断用户是否已经通过 ETW 时间轴启用时间窗口筛选；
    // - 返回：true 表示后置筛选需要额外叠加时间范围判断。
    bool isEtwTimelineFilterActive() const;
    // prepareEtwArchiveSession：创建本轮 ETW 全量归档目录并重置 10 秒分段状态。
    bool prepareEtwArchiveSession(QString* errorTextOut);
    // archiveEtwCapturedRow：把一条完成前置筛选和解码的事件写入磁盘归档，再允许进入 UI 镜像队列。
    bool archiveEtwCapturedRow(EtwCapturedEventRow* rowData);
    // finishEtwArchiveSession：将待写数据压缩成块并封存当前分段；可重复调用。
    void finishEtwArchiveSession(bool flushToPhysicalDisk = true);
    // rebuildEtwArchiveFilterAsync：流式扫描已封存分段，只保留最近 kEtwArchiveVisibleRowLimit 条命中结果；完整信息流开启时保留全部命中。
    void rebuildEtwArchiveFilterAsync();
    // scheduleEtwArchiveFilterRebuild：合并连续规则/时间轴变更，避免重复并发扫描归档。
    void scheduleEtwArchiveFilterRebuild();
    // ETW 归档扫描使用计数式生命周期保护，析构时取消并等待后台任务退出。
    bool beginEtwArchiveBackgroundTask();
    void endEtwArchiveBackgroundTask();
    void cancelAndWaitEtwArchiveBackgroundTasks();
    // replaceEtwRowsWithSnapshot：用后台筛选结果替换 UI 窗口，完整归档仍留在磁盘。
    void replaceEtwRowsWithSnapshot(
        std::deque<EtwCapturedEventRow> rows,
        std::uint64_t totalMatchCount,
        std::uint64_t scannedRowCount,
        std::uint64_t scannedMaxSequence);
    void scheduleEtwSnapshotProjection();
    void continueEtwSnapshotProjection();
    struct EtwSnapshotProjection
    {
        std::deque<EtwCapturedEventRow> rows;
        std::deque<EtwCapturedEventRow> retiredRows;
        std::deque<ProcessTraceTimelineEventPoint> points;
        std::size_t liveCursor = 0, pointCursor = 0;
        std::uint64_t totalMatchCount = 0, scannedRowCount = 0, scannedMaxSequence = 0;
        std::uint64_t ticket = 0, generation = 0;
    };
    std::shared_ptr<EtwSnapshotProjection> m_etwSnapshotProjection;
    bool m_etwSnapshotWakeScheduled = false;
    // updateEtwCollapseHeight：
    // - 作用：触发 ETW 独立折叠区重新计算几何尺寸；
    // - 说明：当前折叠区不再使用 QToolBox，因此不会强制保留一个展开页。
    void updateEtwCollapseHeight();
    static void WINAPI etwEventRecordCallback(struct _EVENT_RECORD* eventRecordPtr);
    void enqueueEtwEventFromRecord(const struct _EVENT_RECORD* eventRecordPtr);
    void exportEtwRowsToTsv(bool visibleOnly = true);
    void openEtwEventDetailViewerForRow(int row) const;
    void showEtwEventContextMenu(const QPoint& position);

    // ===================== ETW 完整信息流（实现见 MonitorDock.EtwFullStream.cpp） =====================
    // createEtwFullStreamControls：
    // - 作用：创建“完整信息流”可勾选开关 m_etwFullStreamButton 与状态行 m_etwFullStreamStatusLabel，并连接开关信号；
    // - 调用：ETW 页构造工具行时调用一次，调用方再把两个控件放进工具行和页面布局；
    // - 入参 parentWidget：两个控件的父控件（ETW 页）；返回：无。
    void createEtwFullStreamControls(QWidget* parentWidget);
    // setEtwFullEventStreamEnabled：
    // - 作用：开关切换入口；开启前弹风险确认，取消则把开关恢复为关；关闭时立即恢复原上限；
    // - 调用：开关被用户点击时（UI 线程）；入参 enabled：用户希望的新状态；返回：无。
    void setEtwFullEventStreamEnabled(bool enabled);
    // updateEtwFullStreamStatus：
    // - 作用：开启期间在状态行显示提示文字与“已显示/待显示”条数，关闭时隐藏状态行；
    // - 入参 force：true 立即刷新，false 按 250ms 节流；返回：无。
    void updateEtwFullStreamStatus(bool force);
    // enqueueEtwMirrorRow：
    // - 作用：把一条已归档事件放入 UI 镜像队列；关闭时沿用原上限与 try_lock 跳过，开启时改走中转队列保证不丢；
    // - 调用：只在 ETW 事件回调线程（enqueueEtwEventFromRecord 末尾）调用；
    // - 入参 rowData：已解码并归档的事件行（被移动）；返回：无。
    void enqueueEtwMirrorRow(EtwCapturedEventRow&& rowData);
    // absorbEtwFullStreamSpillLocked：
    // - 作用：把中转队列里的事件按顺序接到主队列尾部；关闭状态下随后按原上限裁剪主队列；
    // - 调用：UI 线程，调用方必须已持有 m_etwPendingMutex；入参/返回：无。
    void absorbEtwFullStreamSpillLocked();
    // trimEtwPendingRowsToLimitLocked：
    // - 作用：主队列超过原上限 kEtwUiPendingRowLimit 时只保留最新的部分，被丢弃的旧事件计入 UI 镜像跳过数（磁盘归档仍完整）；
    // - 调用：UI 线程，调用方必须已持有 m_etwPendingMutex；入参/返回：无。
    void trimEtwPendingRowsToLimitLocked();
    // trimEtwLiveRowsToCount：
    // - 作用：表格行数多于 keepRowCount 时，整体换成最新的 keepRowCount 行，时间轴点同步裁剪，旧数据交给线程池释放；
    // - 调用：UI 线程；关闭完整信息流时、后台筛选结果替换表格后、关闭后首批刷新发现大量旧行时调用；
    //   后台筛选结果正在分批投影时不做任何事（投影游标依赖表格行号），由投影结束时再裁剪；
    // - 入参 keepRowCount：保留的最新行数（小于 0 按 0 处理）；返回：无。
    // - 说明：实现放在 MonitorDock.cpp，因为需要访问同文件内的 ETW 表格模型。
    void trimEtwLiveRowsToCount(int keepRowCount);
    // etwTimelineRefreshIntervalMs：
    // - 作用：返回时间轴点集重推间隔；关闭时固定 250ms，开启且点数超过原上限时按点数放宽，避免每次复制全量点集卡住界面；
    // - 入参：无；返回：毫秒数。
    qint64 etwTimelineRefreshIntervalMs() const;

    // ========================= ETW 双筛选 ========================
    void initializeEtwFilterPanels();
    QWidget* createEtwSimpleFilterPanel(EtwFilterStage stage, QWidget* parentWidget);
    EtwSimpleFilterUiState& etwSimpleFilterUi(EtwFilterStage stage);
    const EtwSimpleFilterUiState& etwSimpleFilterUi(EtwFilterStage stage) const;
    void scheduleEtwSimpleFilterApply(EtwFilterStage stage);
    void clearEtwSimpleFilter(EtwFilterStage stage, bool applyRules = true);
    void updateEtwSimpleFilterStateLabel(EtwFilterStage stage);
    // captureEtwSimpleFilterModel / captureEtwFilterGroupModels：
    // - 作用：只读快照当前控件值，供编译和持久化复用。
    EtwSimpleFilterModel captureEtwSimpleFilterModel(EtwFilterStage stage) const;
    std::vector<EtwFilterRuleGroupModel> captureEtwFilterGroupModels(EtwFilterStage stage) const;
    EtwFilterConfigModel captureEtwFilterConfigModel() const;
    // tryCompileEtwSimpleFilterModel / tryCompileEtwFilterGroupModels：
    // - 作用：不访问 Qt 控件，在临时模型上完成全部语义验证与编译。
    bool tryCompileEtwSimpleFilterModel(
        EtwFilterStage stage,
        const EtwSimpleFilterModel& filterModel,
        EtwSimpleFilterCompiled& compiledFilterOut,
        QString& errorTextOut) const;
    bool tryCompileEtwFilterGroupModels(
        EtwFilterStage stage,
        const std::vector<EtwFilterRuleGroupModel>& groupModelList,
        std::vector<EtwFilterRuleGroupCompiled>& compiledGroupsOut,
        QString& errorTextOut) const;
    bool tryCompileEtwFilterConfigModel(
        const EtwFilterConfigModel& filterModel,
        EtwFilterConfigCompiledModel& compiledModelOut,
        QString& errorTextOut) const;
    bool tryCompileEtwSimpleFilter(
        EtwFilterStage stage,
        EtwSimpleFilterCompiled& compiledFilterOut,
        QString& errorTextOut) const;
    void addEtwFilterRuleGroup(EtwFilterStage stage);
    void removeEtwFilterRuleGroup(EtwFilterStage stage, int groupId);
    void rebuildEtwFilterRuleGroupUi(EtwFilterStage stage);
    void clearEtwFilterGroups(EtwFilterStage stage, bool resetTimelineSelection = false);
    void applyEtwFilterRules(EtwFilterStage stage);
    void applyEtwPostFilterToTable(int firstRow = 0, bool updateStateLabel = true);
    void updateEtwFilterStateLabel(EtwFilterStage stage);
    bool tryCompileEtwFilterGroups(
        EtwFilterStage stage,
        std::vector<EtwFilterRuleGroupCompiled>& compiledGroupsOut,
        QString& errorTextOut) const;
    EtwFilterRuleGroupUiState* findEtwFilterRuleGroupById(EtwFilterStage stage, int groupId);
    const EtwFilterRuleGroupUiState* findEtwFilterRuleGroupById(EtwFilterStage stage, int groupId) const;
    QString etwFilterConfigPath() const;
    // tryParseEtwFilterConfigModel：
    // - 作用：严格解析支持版本的 JSON，并在临时模型中规范化字段和预设值。
    bool tryParseEtwFilterConfigModel(
        const QByteArray& jsonData,
        EtwFilterConfigModel& filterModelOut) const;
    QJsonObject serializeEtwFilterConfigModel(const EtwFilterConfigModel& filterModel) const;
    bool saveEtwFilterConfigModelToPath(
        const EtwFilterConfigModel& filterModel,
        const QString& filePath,
        bool showErrorDialog) const;
    // commitEtwFilterConfigModel：
    // - 作用：在 UI 线程中一次性切换界面、运行时规则和前置线程快照。
    void commitEtwFilterConfigModel(
        const EtwFilterConfigModel& filterModel,
        EtwFilterConfigCompiledModel compiledModel);
    bool saveEtwFilterConfigToPath(const QString& filePath, bool showErrorDialog) const;
    bool loadEtwFilterConfigFromPath(
        const QString& filePath,
        bool showErrorDialog,
        bool persistAsDefault = false);
    void saveEtwFilterConfigToDefaultPath(bool showDialog) const;
    void loadEtwFilterConfigFromDefaultPath(bool showDialog);
    void importEtwFilterConfigFromUserSelectedPath();
    void exportEtwFilterConfigToUserSelectedPath() const;

    // ========================= 停止流程 ==========================
    // stopWmiSubscriptionInternal：
    // - 作用：停止 WMI 订阅，可选同步等待线程退出；
    // - 参数 waitForThread=true 时用于析构安全退出，false 时用于 UI 非阻塞停止。
    void stopWmiSubscriptionInternal(bool waitForThread);

    // stopEtwCaptureInternal：
    // - 作用：停止 ETW 捕获，可选同步等待线程退出；
    // - 参数 waitForThread=true 时用于析构安全退出，false 时用于 UI 非阻塞停止。
    void stopEtwCaptureInternal(bool waitForThread);

    // 原控制线程或停止入口调用：只停止本页拥有的logger，保存真实丢失计数；失败保留句柄供原worker清退。
    bool stopOwnedEtwSession();
    // 原会话Stop及消费结束分别上报累计值；逐项保留最大观测值，不能相加造成重复计数。
    void retainEtwLossCounts(std::uint64_t eventsLost, std::uint64_t logBuffersLost, std::uint64_t realtimeBuffersLost);

private:
    // ========================= 顶层布局 =========================
    QVBoxLayout* m_rootLayout = nullptr;    // 根布局。
    QWidget* m_perfPanel = nullptr;         // 顶部性能图面板。
    QGridLayout* m_perfPanelLayout = nullptr; // 顶部性能图布局。
    QTimer* m_perfUpdateTimer = nullptr;    // 性能图刷新定时器（默认1秒）。
    QTabWidget* m_sideTabWidget = nullptr;  // 侧边栏 Tab 容器。
    ProcessTraceMonitorWidget* m_processTraceWidget = nullptr; // m_processTraceWidget：进程定向监控子页。
    QWidget* m_kernelCallbackHostPage = nullptr; // 内核回调监控延迟加载宿主页。
    KernelCallbackMonitorWidget* m_kernelCallbackWidget = nullptr; // 真正的内核回调监控控件。
    QWidget* m_directKernelCallHostPage = nullptr; // m_directKernelCallHostPage：直接内核调用延迟加载宿主页。
    DirectKernelCallMonitorWidget* m_directKernelCallWidget = nullptr; // m_directKernelCallWidget：直接内核调用监控子页。
    QWidget* m_winApiPage = nullptr;        // m_winApiPage：WinAPI 子页宿主容器。
    WinAPIDock* m_winApiWidget = nullptr;   // m_winApiWidget：真正的 WinAPI 监控控件。
    QWidget* m_behaviorAnalysisPage = nullptr; // 行为追踪 Tab 的惰性宿主。
    ks::behavior_analysis::BehaviorAnalysisWorkspace* m_behaviorAnalysisWidget = nullptr; // 已挂载的只读工作台。
    QWidget* m_arkRiskCenterPage = nullptr;  // m_arkRiskCenterPage：ARK 风险中心页宿主。
    QPushButton* m_arkRiskRefreshButton = nullptr; // 风险中心刷新按钮。
    QPushButton* m_arkRiskExportJsonButton = nullptr; // 风险中心 JSON 导出按钮。
    QPushButton* m_arkRiskExportCsvButton = nullptr; // 风险中心 CSV 导出按钮。
    QLineEdit* m_arkRiskFilterEdit = nullptr; // 风险中心全字段过滤框。
    ks::ui::ResultFilterBar* m_arkRiskVerdictFilterBar = nullptr; // 风险中心判定筛选标签（默认“需关注”）。
    ks::ui::VerdictGuidanceStrip* m_arkRiskGuidanceStrip = nullptr; // 被标出行的原因/建议说明条。
    ks::ui::CollectionSummaryLine* m_arkRiskSummaryLine = nullptr; // 采集摘要行，浮在风险表底部（覆盖层，本页唯一的状态文字）。
    ks::ui::InlineProgressStrip* m_arkRiskProgressStrip = nullptr; // 风险中心刷新时的逐来源进度行。
    QTableView* m_arkRiskTable = nullptr; // 风险中心结果表。
    ks::ui::StructuredFieldView* m_arkRiskDetailEdit = nullptr; // 风险中心详情文本，使用统一只读代码编辑器。

    QChartView* m_cpuChartView = nullptr;      // CPU 条形图视图。
    QChartView* m_memoryChartView = nullptr;   // 内存条形图视图。
    QChartView* m_diskChartView = nullptr;     // 磁盘折线图视图。
    QChartView* m_networkChartView = nullptr;  // 网络折线图视图。
    QBarSet* m_cpuBarSet = nullptr;            // CPU 单柱数据集。
    QBarSet* m_memoryBarSet = nullptr;         // 内存单柱数据集。
    QLineSeries* m_diskReadSeries = nullptr;   // 磁盘读速率折线。
    QLineSeries* m_diskWriteSeries = nullptr;  // 磁盘写速率折线。
    QLineSeries* m_networkRxSeries = nullptr;  // 网络下载速率折线。
    QLineSeries* m_networkTxSeries = nullptr;  // 网络上传速率折线。
    QValueAxis* m_diskAxisX = nullptr;         // 磁盘图 X 轴。
    QValueAxis* m_diskAxisY = nullptr;         // 磁盘图 Y 轴。
    QValueAxis* m_networkAxisX = nullptr;      // 网络图 X 轴。
    QValueAxis* m_networkAxisY = nullptr;      // 网络图 Y 轴。
    int m_perfHistoryLength = 60;                        // 折线图保留点数。
    int m_perfSampleCounter = 0;                         // 当前采样序号。
    std::uint64_t m_lastCpuIdleTime = 0;                // 上次 CPU Idle 时间戳。
    std::uint64_t m_lastCpuKernelTime = 0;              // 上次 CPU Kernel 时间戳。
    std::uint64_t m_lastCpuUserTime = 0;                // 上次 CPU User 时间戳。
    bool m_cpuSampleValid = false;                      // CPU 采样是否已初始化。
    std::uint64_t m_lastNetworkRxBytes = 0;             // 上次网络累计接收字节。
    std::uint64_t m_lastNetworkTxBytes = 0;             // 上次网络累计发送字节。
    qint64 m_lastNetworkSampleMs = 0;                   // 上次网络采样时间（ms）。
    void* m_diskPerfQueryHandle = nullptr;              // PDH 查询句柄（磁盘性能）。
    void* m_diskReadCounterHandle = nullptr;            // PDH 磁盘读计数器句柄。
    void* m_diskWriteCounterHandle = nullptr;           // PDH 磁盘写计数器句柄。

    // ========================= WMI 页 ===========================
    QWidget* m_wmiPage = nullptr;                  // WMI 主页面。
    QVBoxLayout* m_wmiLayout = nullptr;            // WMI 页面布局。
    QWidget* m_wmiTopConfigPanel = nullptr;        // WMI 顶部独立折叠区。
    QHBoxLayout* m_wmiTopConfigLayout = nullptr;   // WMI 顶部折叠区横向布局。
    QWidget* m_wmiProviderPanel = nullptr;         // Provider 面板。
    QVBoxLayout* m_wmiProviderPanelLayout = nullptr; // Provider 面板布局。
    QHBoxLayout* m_wmiProviderControlLayout = nullptr; // Provider 控制栏布局。
    QLineEdit* m_wmiProviderFilterEdit = nullptr;  // Provider 过滤框。
    QPushButton* m_wmiProviderRefreshButton = nullptr; // Provider 刷新按钮。
    QLabel* m_wmiProviderStatusLabel = nullptr;    // Provider 状态文本。
    QTableView* m_wmiProviderTableView = nullptr;  // Provider 表格视图。
    QStandardItemModel* m_wmiProviderModel = nullptr; // Provider 数据模型。
    QSortFilterProxyModel* m_wmiProviderProxyModel = nullptr; // Provider 过滤模型。

    QWidget* m_wmiSubscribePanel = nullptr;        // WMI 订阅面板。
    QVBoxLayout* m_wmiSubscribeLayout = nullptr;   // WMI 订阅布局。
    QHBoxLayout* m_wmiEventClassControlLayout = nullptr; // 事件类控制栏。
    QPushButton* m_wmiSelectAllClassesButton = nullptr;  // 全选按钮。
    QPushButton* m_wmiSelectNoneClassesButton = nullptr; // 全不选按钮。
    QPushButton* m_wmiSelectWin32ClassesButton = nullptr; // 仅Win32按钮。
    QTableWidget* m_wmiEventClassTable = nullptr;  // 事件类选择表。
    QPlainTextEdit* m_wmiWhereEditor = nullptr;    // WHERE 条件编辑框。
    QComboBox* m_wmiWhereTemplateCombo = nullptr;  // WHERE 模板下拉框。
    QHBoxLayout* m_wmiSubscribeControlLayout = nullptr; // 订阅控制栏。
    QPushButton* m_wmiStartSubscribeButton = nullptr; // 开始订阅按钮。
    QPushButton* m_wmiStopSubscribeButton = nullptr;  // 停止订阅按钮。
    QPushButton* m_wmiPauseSubscribeButton = nullptr; // 暂停/继续按钮。
    QPushButton* m_wmiExportButton = nullptr;
    ks::monitor::MonitorCanonicalExport* m_wmiTableExport = nullptr;         // 导出结果按钮。
    QLabel* m_wmiSubscribeStatusLabel = nullptr;    // 订阅状态文本。
    QLineEdit* m_wmiEventGlobalFilterEdit = nullptr; // WMI 全字段筛选框。
    QLineEdit* m_wmiEventProviderFilterEdit = nullptr; // WMI Provider筛选框。
    QLineEdit* m_wmiEventClassFilterEdit = nullptr; // WMI 事件类筛选框。
    QLineEdit* m_wmiEventPidFilterEdit = nullptr; // WMI PID/进程筛选框。
    QLineEdit* m_wmiEventDetailFilterEdit = nullptr; // WMI 详情筛选框。
    QCheckBox* m_wmiEventRegexCheck = nullptr; // WMI 筛选是否启用正则。
    QCheckBox* m_wmiEventCaseCheck = nullptr; // WMI 筛选是否大小写敏感。
    QCheckBox* m_wmiEventInvertCheck = nullptr; // WMI 筛选是否反向匹配。
    QCheckBox* m_wmiEventKeepBottomCheck = nullptr; // WMI 表格是否保持贴底滚动。
    QPushButton* m_wmiEventFilterClearButton = nullptr; // WMI 筛选清空按钮。
    QLabel* m_wmiEventFilterStatusLabel = nullptr; // WMI 筛选结果状态文本。
    ks::monitor::EventFilterProjection* m_wmiFilterProjection = nullptr;
    QTableWidget* m_wmiEventTable = nullptr;        // WMI 事件结果表。

    std::vector<WmiProviderEntry> m_wmiProviders; // Provider 缓存。
    std::atomic_bool m_wmiSubscribeRunning{ false }; // 订阅运行状态。
    std::atomic_bool m_wmiSubscribePaused{ false };  // 订阅暂停状态。
    std::shared_ptr<std::atomic_bool> m_wmiSubscribeStopFlag = std::make_shared<std::atomic_bool>(false); // 订阅停止信号。
    std::unique_ptr<std::thread> m_wmiSubscribeThread; // WMI 后台订阅线程。
    int m_wmiProviderRefreshProgressPid = 0;          // WMI Provider 刷新进度 PID。
    int m_wmiSubscribeProgressPid = 0;                // WMI 订阅进度 PID。
    std::deque<WmiEventSnapshot> m_wmiPendingRows;        // WMI 待刷入 UI 的事件缓存。
    std::mutex m_wmiPendingMutex;                     // WMI 事件缓存互斥锁。
    static constexpr std::size_t kWmiMirrorCapacity = 12000;
    std::shared_ptr<ks::monitor::WmiEventArchive> m_wmiEventArchive;
    std::vector<std::shared_ptr<ks::monitor::WmiEventArchive>> m_wmiEventArchives;
    std::atomic<quint64> m_wmiArchivedRows{0}, m_wmiMirrorSkippedRows{0}, m_wmiCaptureGeneration{0};
    std::atomic_bool m_wmiProgressPosted{false};
    std::atomic<float> m_wmiLatestProgress{0};
    QString m_wmiArchivePath, m_wmiArchiveError;
    QTimer* m_wmiUiUpdateTimer = nullptr;             // WMI UI 节流刷新定时器。

    // ========================= ETW 页 ===========================
    QWidget* m_etwPage = nullptr;                    // ETW 主页面。
    QVBoxLayout* m_etwLayout = nullptr;              // ETW 页面布局。
    QWidget* m_etwCollapseHostWidget = nullptr;      // ETW 独立折叠区宿主。
    QVBoxLayout* m_etwCollapseHostLayout = nullptr;  // ETW 独立折叠区布局。
    QWidget* m_etwProviderPanel = nullptr;           // ETW Provider 面板。
    QVBoxLayout* m_etwProviderPanelLayout = nullptr; // ETW Provider 布局。
    QHBoxLayout* m_etwProviderControlLayout = nullptr; // ETW 控制栏。
    QPushButton* m_etwProviderRefreshButton = nullptr; // ETW 刷新按钮。
    QLabel* m_etwProviderStatusLabel = nullptr;      // ETW 状态标签。
    QWidget* m_etwSessionPanel = nullptr;            // ETW 会话面板。
    QVBoxLayout* m_etwSessionPanelLayout = nullptr;  // ETW 会话布局。
    QHBoxLayout* m_etwSessionControlLayout = nullptr; // ETW 会话控制栏。
    QPushButton* m_etwSessionRefreshButton = nullptr; // ETW 会话刷新按钮。
    QPushButton* m_etwSessionStopButton = nullptr;   // ETW 会话停止按钮。
    QLabel* m_etwSessionStatusLabel = nullptr;       // ETW 会话状态标签。
    QTableWidget* m_etwSessionTable = nullptr;       // ETW 会话表。
    QComboBox* m_etwPresetCategoryCombo = nullptr;   // ETW 预置模板分类筛选下拉框。
    QPushButton* m_etwPresetSelectAllButton = nullptr; // ETW 预置模板可见项全选按钮。
    QPushButton* m_etwPresetClearAllButton = nullptr; // ETW 预置模板可见项全取消按钮。
    QListWidget* m_etwPresetProviderList = nullptr;  // ETW 预置常用 Provider 勾选列表。
    QLineEdit* m_etwSystemProviderSearchEdit = nullptr; // ETW 系统 Provider 搜索框。
    QPushButton* m_etwSystemProviderSelectAllButton = nullptr; // ETW 系统 Provider 可见项全选按钮。
    QPushButton* m_etwSystemProviderClearAllButton = nullptr; // ETW 系统 Provider 可见项全取消按钮。
    QListWidget* m_etwProviderList = nullptr;        // ETW Provider 复选列表。
    QLineEdit* m_etwManualProviderEdit = nullptr;    // 手动输入 Provider。
    QComboBox* m_etwLevelCombo = nullptr;            // 级别设置。
    ks::monitor::EtwCaptureParameterPanel* m_etwCaptureParameterPanel = nullptr; // ETW 捕获参数分区（级别、关键字掩码位、缓冲区）。
    QSpinBox* m_etwBufferSizeSpin = nullptr;         // 缓冲区大小输入。
    QSpinBox* m_etwMinBufferSpin = nullptr;          // 最小缓冲区数输入。
    QSpinBox* m_etwMaxBufferSpin = nullptr;          // 最大缓冲区数输入。
    QHBoxLayout* m_etwCaptureControlLayout = nullptr; // ETW 控制栏布局。
    QPushButton* m_etwStartButton = nullptr;         // ETW 开始按钮。
    QPushButton* m_etwStopButton = nullptr;          // ETW 停止按钮。
    QPushButton* m_etwPauseButton = nullptr;         // ETW 暂停按钮。
    QPushButton* m_etwExportButton = nullptr;        // ETW 导出按钮。
    QLabel* m_etwCaptureStatusLabel = nullptr;       // ETW 状态文本。
    EtwSimpleFilterUiState m_etwPreSimpleFilterUi;    // ETW 简易前置筛选控件。
    EtwSimpleFilterUiState m_etwPostSimpleFilterUi;   // ETW 简易后置筛选控件。
    QWidget* m_etwPreFilterPanel = nullptr;          // 前置筛选面板。
    QWidget* m_etwFilterPanel = nullptr; // 完整筛选正文唯一实例，不包含订阅或采集按钮。
    QWidget* m_etwPostFilterPanel = nullptr;         // 后置筛选面板。
    QVBoxLayout* m_etwPreFilterPanelLayout = nullptr; // 前置筛选布局。
    QVBoxLayout* m_etwPostFilterPanelLayout = nullptr; // 后置筛选布局。
    QPushButton* m_etwPreFilterAddGroupButton = nullptr; // 前置筛选新增组按钮。
    QPushButton* m_etwPreFilterApplyButton = nullptr; // 前置筛选应用按钮。
    QPushButton* m_etwPreFilterClearButton = nullptr; // 前置筛选清空按钮。
    QPushButton* m_etwPreFilterLoadDefaultButton = nullptr; // 前置筛选加载默认配置按钮。
    QPushButton* m_etwPreFilterSaveDefaultButton = nullptr; // 前置筛选保存默认配置按钮。
    QPushButton* m_etwPreFilterImportButton = nullptr; // 前置筛选导入配置按钮。
    QPushButton* m_etwPreFilterExportButton = nullptr; // 前置筛选导出配置按钮。
    QLabel* m_etwPreFilterStateLabel = nullptr;      // 前置筛选状态汇总标签。
    QScrollArea* m_etwPreFilterScrollArea = nullptr; // 前置筛选滚动容器。
    QWidget* m_etwPreFilterGroupHostWidget = nullptr; // 前置筛选规则组宿主。
    QVBoxLayout* m_etwPreFilterGroupHostLayout = nullptr; // 前置筛选规则组布局。
    QPushButton* m_etwPostFilterAddGroupButton = nullptr; // 后置筛选新增组按钮。
    QPushButton* m_etwPostFilterApplyButton = nullptr; // 后置筛选应用按钮。
    QPushButton* m_etwPostFilterClearButton = nullptr; // 后置筛选清空按钮。
    QPushButton* m_etwPostFilterLoadDefaultButton = nullptr; // 后置筛选加载默认配置按钮。
    QPushButton* m_etwPostFilterSaveDefaultButton = nullptr; // 后置筛选保存默认配置按钮。
    QPushButton* m_etwPostFilterImportButton = nullptr; // 后置筛选导入配置按钮。
    QPushButton* m_etwPostFilterExportButton = nullptr; // 后置筛选导出配置按钮。
    QLabel* m_etwPostFilterStateLabel = nullptr;      // 后置筛选状态汇总标签。
    QScrollArea* m_etwPostFilterScrollArea = nullptr; // 后置筛选滚动容器。
    QWidget* m_etwPostFilterGroupHostWidget = nullptr; // 后置筛选规则组宿主。
    QVBoxLayout* m_etwPostFilterGroupHostLayout = nullptr; // 后置筛选规则组布局。
    ProcessTraceTimelineWidget* m_etwTimelineWidget = nullptr; // ETW 事件瀑布流时间轴。
    QTableView* m_etwEventTable = nullptr;         // ETW 事件表。
    QTimer* m_etwUiUpdateTimer = nullptr;            // 高频 ETW 的 UI 批量刷新定时器。
    QTimer* m_etwArchiveFilterDebounceTimer = nullptr; // ETW 全量后置筛选防抖定时器。
    ks::monitor::EtwCaptureArchiveProgress* m_etwArchiveFilterProgress = nullptr; // 全量后置筛选重建的页面内进度（事件表上方）。
    ks::monitor::EtwCaptureArchiveProgress* m_etwArchiveExportProgress = nullptr; // 全量归档 TSV 导出的页面内进度（控制栏下方）。

    std::vector<EtwProviderEntry> m_etwProviders;    // ETW Provider 缓存。
    QHash<QString, QString> m_etwCaptureProviderNames; // 当前 ETW 会话的 GUID 到显示名快照。
    std::vector<EtwSessionEntry> m_etwSessions;      // ETW 会话缓存。
    int m_etwPreFilterNextGroupId = 1;               // 前置筛选规则组递增ID。
    int m_etwPostFilterNextGroupId = 1;              // 后置筛选规则组递增ID。
    std::vector<std::unique_ptr<EtwFilterRuleGroupUiState>> m_etwPreFilterRuleGroupUiList; // 前置筛选UI原始规则组。
    std::vector<std::unique_ptr<EtwFilterRuleGroupUiState>> m_etwPostFilterRuleGroupUiList; // 后置筛选UI原始规则组。
    EtwSimpleFilterCompiled m_etwPreSimpleFilterCompiled; // 已编译的简易前置筛选。
    EtwSimpleFilterCompiled m_etwPostSimpleFilterCompiled; // 已编译的简易后置筛选。
    std::vector<EtwFilterRuleGroupCompiled> m_etwPreFilterCompiledGroupList; // 前置筛选编译规则组。
    std::vector<EtwFilterRuleGroupCompiled> m_etwPostFilterCompiledGroupList; // 后置筛选编译规则组。
    std::shared_ptr<const EtwFilterStageCompiledSnapshot> m_etwPreFilterCompiledSnapshot; // ETW回调使用的前置筛选快照。
    std::mutex m_etwPreFilterSnapshotMutex;          // 前置筛选快照互斥锁。
    std::deque<EtwCapturedEventRow> m_etwPendingRows; // ETW 待刷入 UI 的有界 FIFO 队列。
    std::deque<EtwCapturedEventRow> m_etwCapturedRows; // ETW 已捕获事件缓存（后置筛选仅隐藏）。
    std::deque<ProcessTraceTimelineEventPoint> m_etwTimelineEventPoints; // ETW 时间轴绘制用有效时间点缓存。
    std::mutex m_etwPendingMutex;                    // ETW 待刷入队列互斥锁。
    std::atomic<std::uint64_t> m_etwUiSkippedRows{ 0 }; // 仅 UI 镜像未展示的事件数，归档中仍完整保留。
    // ---------- ETW 完整信息流 ----------
    static constexpr std::size_t kEtwUiPendingRowLimit = 2048;    // 关闭完整信息流时 UI 待刷入队列的原上限。
    static constexpr int kEtwLiveRowLimit = 6000;                 // 关闭完整信息流时实时表格保留的原行数上限。
    static constexpr int kEtwLiveTrimThresholdRows = 6200;        // 实时表格超过该行数才裁剪回 kEtwLiveRowLimit（原滞回阈值）。
    static constexpr std::size_t kEtwArchiveVisibleRowLimit = 6000; // 关闭完整信息流时归档筛选 / 快照投影保留的原命中行数上限。
    QPushButton* m_etwFullStreamButton = nullptr;      // “完整信息流”可勾选开关（工具行内，默认关、不持久化）。
    QLabel* m_etwFullStreamStatusLabel = nullptr;      // 完整信息流开启期间的常驻状态行（工具行下方，关闭时隐藏）。
    std::atomic_bool m_etwFullStreamEnabled{ false };  // 完整信息流开关状态；UI 线程写，ETW 回调线程与归档扫描线程读。
    std::deque<EtwCapturedEventRow> m_etwFullStreamSpillRows; // 中转队列：主队列被 UI 线程占用时，开启状态下的新事件先放这里。
    std::mutex m_etwFullStreamSpillMutex;              // 中转队列互斥锁；UI 线程只在交换整个队列的 O(1) 时间内持有。
    std::atomic<std::size_t> m_etwFullStreamSpillRowCount{ 0 }; // 中转队列当前条数镜像，回调与 UI 用它免锁判断是否为空。
    QElapsedTimer m_etwFullStreamStatusTimer;          // 状态行刷新节流计时器。
    std::atomic<std::uint64_t> m_etwSourceEventsLost{ 0 }; // ETW 会话自身报告的源事件丢失数，必须显式告警。
    std::atomic<std::uint64_t> m_etwSourceLogBuffersLost{ 0 }; // 同一logger报告的日志缓冲丢失，与事件条数分别保存。
    std::atomic<std::uint64_t> m_etwSourceRealtimeBuffersLost{ 0 }; // 同一logger报告的实时缓冲丢失，不能伪换算成事件数。
    QElapsedTimer m_etwTimelineRefreshTimer;         // 时间轴重绘节流计时器。
    ks::monitor::EtwArchiveMetadata m_etwArchiveMetadata; // GUI metadata never takes the IO mutex.
    QString m_etwArchiveDirectory;                  // 当前捕获会话的全量归档目录。
    QString m_etwArchiveActiveSegmentPath;          // 当前正在写入的 10 秒分段。
    QStringList m_etwArchiveClosedSegmentPaths;     // 已封存、可供后台筛选读取的分段。
    QByteArray m_etwArchiveWriteBuffer;              // 未压缩聚合缓冲区，约 1 MiB 时写成 Zstandard 块。
    std::mutex m_etwArchiveMutex;                    // 写入、封存与筛选快照互斥锁。
    std::uintptr_t m_etwArchiveFileHandle = 0;       // Win32 归档文件句柄，0 表示未打开。
    std::uint64_t m_etwArchiveSegmentStart100ns = 0; // 当前分段首条事件时间。
    std::uint64_t m_etwArchiveNextSequence = 0;      // 本轮全量归档事件序号。
    std::uint32_t m_etwArchiveSegmentIndex = 0;      // 分段文件递增编号。
    std::atomic_bool m_etwArchiveWriteFailed{ false }; // 任一归档写入失败后停止继续接收事件。
    std::atomic<std::uint64_t> m_etwArchiveFilterTicket{ 0 }; // 后台全量筛选取消票据。
    std::atomic<std::uint64_t> m_etwSessionRefreshTicket{ 0 }; // ETW 会话枚举请求票据，阻止旧 detached 结果回填。
    std::atomic<std::uint64_t> m_etwArchiveSessionGeneration{ 0 }; // 捕获会话代次，阻止旧任务读取新会话。
    std::mutex m_etwArchiveTaskMutex;                // 后台筛选/导出任务生命周期互斥锁。
    std::condition_variable m_etwArchiveTaskCondition; // 析构等待后台归档任务退出。
    std::size_t m_etwArchiveBackgroundTaskCount = 0; // 当前仍可能访问本对象的归档后台任务数。
    bool m_etwArchiveTaskShutdown = false;            // 析构开始后禁止创建新归档后台任务。
    std::atomic_bool m_etwCaptureRunning{ false };   // ETW 捕获运行状态。
    std::atomic_bool m_etwCapturePaused{ false };    // ETW 捕获暂停状态。
    std::atomic_bool m_etwCaptureStopFlag{ false };  // ETW 捕获停止信号。
    std::unique_ptr<std::thread> m_etwCaptureThread; // ETW 后台线程。
    int m_etwCaptureProgressPid = 0;                 // ETW 捕获进度 PID。
    int m_etwSessionRefreshProgressPid = 0;          // ETW 会话刷新/结束进度 PID。
    std::atomic<std::uint64_t> m_etwSessionHandle{ 0 }; // ETW 会话句柄（TRACEHANDLE）。
    std::mutex m_etwSessionStopMutex;                // 串行领取logger及Stop返回统计，防止两个清退入口漏读在途失败或计数。
    std::atomic<std::uint32_t> m_etwSessionStopStatus{ 0 }; // 原生停止错误保留至真实清退成功，不能被消费成功覆盖。
    std::atomic<std::uint64_t> m_etwTraceHandle{ 0 };   // ETW 消费句柄（TRACEHANDLE）。
    QString m_etwSessionName;                        // ETW 会话名（Stop/Query 复用）。
    std::uint64_t m_etwCaptureStartTime100ns = 0;     // ETW 时间轴左边界时间。
    std::uint64_t m_etwCaptureStopTime100ns = 0;      // ETW 时间轴停止时右边界时间。
    std::uint64_t m_etwTimelinePauseTime100ns = 0;    // ETW 暂停时冻结的时间轴右边界。
    std::vector<std::pair<std::uint64_t, std::uint64_t>> m_etwTimelinePauseIntervals; // ETW 已完成暂停区间列表。
    std::uint64_t m_etwTimelineSelectionStart100ns = 0; // ETW 有效时间轴框选起点。
    std::uint64_t m_etwTimelineSelectionEnd100ns = 0;   // ETW 有效时间轴框选终点。
    bool m_etwTimelineUserSelectionActive = false;    // 用户是否已启用 ETW 时间框选。
    bool m_wmiInitialDiscoveryDone = false;          // m_wmiInitialDiscoveryDone：WMI 页是否已触发首轮发现。
    bool m_etwInitialDiscoveryDone = false;          // m_etwInitialDiscoveryDone：ETW 页是否已触发首轮发现。
    bool m_arkRiskCenterInitialDiscoveryDone = false; // 风险中心是否已完成首轮汇总。
    bool m_arkRiskRefreshInProgress = false;         // 风险中心后台刷新互斥标记。
    std::uint64_t m_arkRiskRefreshTicket = 0;        // 风险中心刷新票据。
    std::shared_ptr<const std::vector<ArkRiskCenterEntry>> m_arkRiskCenterEntries = std::make_shared<const std::vector<ArkRiskCenterEntry>>();
    std::shared_ptr<ks::ui::AsyncUiDispatcher> m_arkRiskDispatcher;
    ks::ui::CompleteExportOperation* m_arkRiskExportOperation = nullptr;
    std::uint64_t m_arkRiskEntriesVersion = 0;
    std::uint64_t m_arkRiskProjectionTicket = 0;
    bool m_arkRiskProjectionRunning = false;
    bool m_arkRiskProjectionScheduled = false;
    bool m_arkRiskProjectionDue = false; // 风险中心缓存。
    // m_arkRiskCancelFlag：本页当前这次刷新的取消标记，每次刷新新建一份；析构时也置位。
    std::shared_ptr<std::atomic_bool> m_arkRiskCancelFlag;
    // m_arkRiskAdoptedSnapshot：本页已接手的共享快照，摘要行读它的来源状态与采集时间。
    std::shared_ptr<const ArkRiskSnapshot> m_arkRiskAdoptedSnapshot;
    // m_arkRiskAdoptedSequence：已接手快照的发布序号；0 表示还没有任何数据。
    std::uint64_t m_arkRiskAdoptedSequence = 0;
    // m_arkRiskWaitingForCollection：首页深度体检正在采集、本页在等它的结果。
    bool m_arkRiskWaitingForCollection = false;
    // m_arkRiskSnapshotListenerId：在快照仓登记的监听者编号；0 表示未登记。
    std::uint64_t m_arkRiskSnapshotListenerId = 0;
    // m_arkRiskVisibleRowCount：最近一次投影后表格显示的行数（受筛选与搜索影响）。
    int m_arkRiskVisibleRowCount = 0;
    // m_arkRiskFilterCounts：最近一次投影算出的 7 个筛选 id 的计数（不受搜索影响）。
    QHash<QString, int> m_arkRiskFilterCounts;
    // m_arkRiskTally：最近一次投影算出的非状态行判定计数（高危/可疑/提示/低风险，另计无法检查，不计入总数）。
    Ksword::Evidence::ArkRiskTally m_arkRiskTally;
};
