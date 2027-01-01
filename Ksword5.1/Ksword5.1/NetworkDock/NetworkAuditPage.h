#pragma once

// ============================================================
// NetworkAuditPage.h
// 作用：
// 1) 提供网络审计页，集中展示 TCP/UDP cross-view、AFD、WFP、NDIS 和 NSI 摘要；
// 2) TCP/UDP cross-view 合并原“连接管理”页的刷新、筛选、复制、进程动作、扫描与终止动作；
// 3) 其余审计分区保持只读，不提供 disable / detach / bypass 动作。
// ============================================================

#include "../Framework.h"
#include "../ksword/network/network_connection_tools.h"

#include <QHash>
#include <QIcon>
#include <QWidget>
#include <QJsonValue>
#include <QSet>
#include <QStringList>
#include <string>

#include <cstdint>
#include <atomic> // std::atomic_bool：防止并发刷新重入。
#include <functional> // std::function：把原连接管理页的进程动作回调给 NetworkDock。
#include <memory> // std::unique_ptr：异步快照对象托管。
#include <vector> // std::vector：批量快照行缓存。

namespace ks::ui { class AsyncOperation; class InlineProgressStrip; }
namespace ks::i18n { class SourceTextSnapshot; }

class QImage;
class QLabel;
class QLineEdit;
class QMenu;
class QPoint;
class QPushButton;
class QSplitter;
class QShowEvent;
class QEvent;
class QTabWidget;
class QTableWidget;
class QTableView;
class QTableWidgetItem;
class QTimer;
class QVBoxLayout;
class QHBoxLayout;
struct NetworkAuditAsyncState;

class NetworkAuditPage final : public QWidget
{
public:
    // ProcessActionHandler：
    // - 输入：Cross-View 当前行的 PID；
    // - 处理：由 NetworkDock 注入“跟踪进程/打开进程详情”的既有实现；
    // - 返回：无。
    using ProcessActionHandler = std::function<void(std::uint32_t)>;
    using UdpEndpointBlockRuleHandler = std::function<void(std::uint32_t, const QString&)>;

    // TcpConnectionBlockRuleHandler：
    // - 输入 processId：弹菜单前冻结的 PID；
    // - 输入 localEndpointText / remoteEndpointText：弹菜单前冻结的本地、远端端点文本；
    // - 输入 inbound：按连接状态推断的方向，true 表示入站（LISTEN），false 表示出站；
    // - 处理：由 NetworkDock 注入，只打开防火墙规则编辑框预填阻断规则，用户确认后才保存；
    // - 返回：无。
    using TcpConnectionBlockRuleHandler =
        std::function<void(std::uint32_t, const QString&, const QString&, bool)>;

    // PortDiagnosisHandler：
    // - 输入 localPort：弹菜单前冻结的本地端口（1~65535）；
    // - 输入 tcp：true 表示来自 TCP 表，false 表示来自 UDP 表；
    // - 处理：由 NetworkDock 注入“切到端口诊断页并预填端口”的实现，只预填不执行诊断；
    // - 返回：无。
    using PortDiagnosisHandler = std::function<void(quint16, bool)>;

    // ProgramQosHandler：
    // - 输入 imagePath：弹菜单前按本行 PID 冻结的程序完整路径；
    // - 处理：由 NetworkDock 注入“切到 QoS 管理页并把路径填进新建限速草稿”的实现，只预填不保存；
    // - 返回：无。
    using ProgramQosHandler = std::function<void(const QString&)>;

    // 构造函数：
    // - 输入 parent：Qt 父控件，可为空；
    // - 处理：构建只读审计页 UI；首轮异步刷新在页面首次显示时触发；
    // - 返回：无。
    explicit NetworkAuditPage(QWidget* parent = nullptr);

    // 析构函数：
    // - 处理：先撤销异步 worker 的 owner，再由 Qt 释放子控件；
    // - 返回：无。
    ~NetworkAuditPage() override;

    // requestInitialRefresh 作用：
    // - 在页面首次成为当前页时启动首轮只读审计；
    // - 重复调用不会启动并发任务；
    // - 无返回值。
    void requestInitialRefresh();

    // 详情页先挂载、后传入 PID；首次查询须等目标范围确定。
    void deferInitialRefreshUntilProcessScope();

    // focusProcessIds 作用：
    // - 合并原连接管理页的“按进程跳转”能力；
    // - 传入空集合表示清除过滤，并切换到 TCP/UDP Cross-View；
    // - 返回：无。
    void focusProcessIds(const QSet<quint32>& processIds);

    // activateCrossView 作用：
    // - 切换到 TCP/UDP Cross-View；
    // - 供进程详情中的网络子页复用；
    // - 返回：无。
    void activateCrossView();

    // setTrackProcessHandler 作用：
    // - 合并原连接管理页“跟踪此进程”动作；
    // - handler 为空时右键菜单会禁用该动作；
    // - 返回：无。
    void setTrackProcessHandler(ProcessActionHandler handler);

    // setOpenProcessDetailHandler 作用：
    // - 合并原连接管理页“转到进程详细信息”动作；
    // - handler 为空时右键菜单会禁用该动作；
    // - 返回：无。
    void setOpenProcessDetailHandler(ProcessActionHandler handler);

    // setUdpEndpointBlockRuleHandler：
    // - 作用：由 NetworkDock 注入“NSI UDP endpoint -> 防火墙阻断规则”的预填动作；
    // - handler 为空时 UDP 菜单不显示该写操作。
    void setUdpEndpointBlockRuleHandler(UdpEndpointBlockRuleHandler handler);

    // setTcpConnectionBlockRuleHandler：
    // - 作用：由 NetworkDock 注入 TCP 行“预填阻断规则”的实现；
    // - 调用方式：与 UDP 预填一样在审计页创建后注入一次；
    // - 入参 handler：为空时 TCP 菜单不显示该项；
    // - 返回：无。
    void setTcpConnectionBlockRuleHandler(TcpConnectionBlockRuleHandler handler);

    // setPortDiagnosisHandler：
    // - 作用：由 NetworkDock 注入 TCP/UDP 表右键“诊断此端口”的跳转实现；
    // - 调用方式：只有同一 Dock 内存在端口诊断页时才注入；
    // - 入参 handler：为空时右键菜单不显示“诊断此端口”；
    // - 返回：无。
    void setPortDiagnosisHandler(PortDiagnosisHandler handler);

    // setProgramQosHandler：
    // - 作用：由 NetworkDock 注入 TCP/UDP 表右键“为此程序限速”的跳转实现；
    // - 调用方式：只有同一 Dock 内存在 QoS 管理页时才注入；
    // - 入参 handler：为空时右键菜单不显示“为此程序限速”；
    // - 返回：无。
    void setProgramQosHandler(ProgramQosHandler handler);

protected:
    void showEvent(QShowEvent* event) override;
    void changeEvent(QEvent* event) override;

private:
    // One value row, not a second model/framework. The complete source snapshots
    // and TCP control records remain in the immutable displayed source snapshot.
    struct CrossViewValueRow
    {
        std::string identity;
        QStringList fields;
        QStringList searchFields;
        quint32 processId = 0;
        qulonglong sourceIndex = 0;
    };
    void configureCrossViewValueTable(QTableView* table, const QStringList& headers, bool tcp);
    using CrossViewValue = std::shared_ptr<const CrossViewValueRow>;

    // CrossViewRow：TCP/UDP 交叉视图的一行聚合结果。
    struct CrossViewRow
    {
        std::uint32_t processId = 0;
        QString processName;
        std::uint32_t tcpCount = 0;
        std::uint32_t udpCount = 0;
        QString tcpSummary;
        QString udpSummary;
    };

    // TcpEndpointRow：TCP 明细表的一行，合并 R3 连接表与 R0 endpoint 审计行。
    struct TcpEndpointRow
    {
        std::uint32_t processId = 0; // processId：连接拥有者 PID，未知时为 0。
        QString processName;         // processName：R3 进程名或 R0 PID 提示。
        QString localEndpointText;   // localEndpointText：本地 IP:Port。
        QString remoteEndpointText;  // remoteEndpointText：远端 IP:Port。
        QString stateText;           // stateText：TCP 状态或协议状态。
        QString detailText;          // detailText：来源、对象地址、字段掩码等可复制明细。
        bool isR0Snapshot = false;    // isR0Snapshot：true 表示驱动只读快照行。
        bool canTerminate = false;    // canTerminate：仅 R3 IPv4 活动连接允许 DELETE_TCB。
        ks::network::TcpConnectionRecord connectionRecord; // connectionRecord：终止动作使用的原始四元组。
    };

    // UdpEndpointRow：UDP 明细表的一行，展示本地端点与来源诊断。
    struct UdpEndpointRow
    {
        std::uint32_t processId = 0; // processId：端点拥有者 PID，未知时为 0。
        QString processName;         // processName：R3 进程名或 R0 PID 提示。
        QString localEndpointText;   // localEndpointText：本地 IP:Port。
        QString sourceText;          // sourceText：R3/R0 数据来源。
        QString detailText;          // detailText：对象地址、字段掩码等可复制明细。
    };

    // AfdHandleRow：AFD 关联句柄的一行展示结果。
    struct AfdHandleRow
    {
        std::uint32_t processId = 0;
        QString processName;
        QString handleValueText;
        QString typeName;
        QString objectName;
        QString sourceText;
        QString diffText;
        QString accessText;
        QString detailText;
    };

    // WfpProviderRow：WFP provider 一行展示结果。
    struct WfpProviderRow
    {
        QString nameText;
        QString descriptionText;
        QString guidText;
        QString flagsText;
        QString serviceNameText;
        QString dataSizeText;
        QString serviceJumpName; // serviceJumpName：可用于服务页定位的服务短名；只有系统 WFP 枚举直接给出 serviceName 时填写。
    };

    // WfpSubLayerRow：WFP sublayer 一行展示结果。
    struct WfpSubLayerRow
    {
        QString nameText;
        QString descriptionText;
        QString guidText;
        QString flagsText;
        QString providerGuidText;
        QString weightText;
    };

    // WfpCalloutRow：WFP callout 一行展示结果。
    struct WfpCalloutRow
    {
        QString nameText;
        QString descriptionText;
        QString guidText;
        QString flagsText;
        QString providerGuidText;
        QString layerGuidText;
        QString calloutIdText;
    };

    // WfpFilterRow：WFP filter 一行展示结果。
    struct WfpFilterRow
    {
        QString nameText;
        QString descriptionText;
        QString guidText;
        QString flagsText;
        QString providerGuidText;
        QString layerGuidText;
        QString subLayerGuidText;
        QString weightText;
        QString actionText;
        QString conditionText;
        QString filterIdText;
    };

    // NdisAdapterRow：NDIS miniport/adapter 一行展示结果。
    struct NdisAdapterRow
    {
        QString nameText;
        QString descriptionText;
        QString ifIndexText;
        QString statusText;
        QString macText;
        QString linkSpeedText;
        QString connectionStateText;
        QString ownerDriverJumpText; // ownerDriverJumpText：驱动快照给出的所属驱动名（已去掉 \Driver\ 前缀），用于驱动页过滤；未知时为空。
    };

    // NdisBindingRow：NDIS binding 一行展示结果。
    struct NdisBindingRow
    {
        QString adapterNameText;
        QString displayNameText;
        QString componentIdText;
        QString enabledText;
        QString instanceIdText;
        QString ownerDriverJumpText; // ownerDriverJumpText：驱动快照给出的所属驱动名，用于驱动页过滤；系统枚举行与未知时为空。
    };

    // NdisProtocolRow：NDIS protocol / interface 一行展示结果。
    struct NdisProtocolRow
    {
        QString interfaceAliasText;
        QString ifIndexText;
        QString addressFamilyText;
        QString connectionStateText;
        QString interfaceMetricText;
        QString mtuText;
        QString ownerDriverJumpText; // ownerDriverJumpText：驱动快照给出的所属驱动名，用于驱动页过滤；系统枚举行与未知时为空。
    };

    // NdisUnknownRow：驱动无法证明具体 NDIS 对象边界时保留的降级证据。
    // 这类行不得投影成 Miniport/Filter/Protocol/Binding 中的任意一种。
    struct NdisUnknownRow
    {
        QString kindText;
        QString componentText;
        QString ownerModuleText;
        QString objectAddressText;
        QString detailText;
        QString ownerDriverJumpText; // ownerDriverJumpText：所属驱动名（已去掉 \Driver\ 前缀），用于驱动页过滤；未知时为空。
    };

    // NsiSummaryRow：NSI 摘要的一行展示结果。
    struct NsiSummaryRow
    {
        QString metricText;
        QString valueText;
    };

    // R0NetworkSummaryRow：R0 网络审计 wrapper 的一行摘要。
    // 输入：由 buildAuditSnapshot 调用 ArkDriverClient 后填充。
    // 处理：UI 只展示 ok/unsupported/unavailable、计数、截断和 message。
    // 返回：结构体无函数返回，refreshNsiSummaryTable 会把它转换成表格行。
    struct R0NetworkSummaryRow
    {
        QString nameText;
        QString statusText;
        QString countText;
        QString truncatedText;
        QString messageText;
    };

    // AuditSnapshot：一次刷新需要的全部只读审计快照。
    struct AuditSnapshot
    {
        std::vector<TcpEndpointRow> tcpEndpointRows;
        std::vector<UdpEndpointRow> udpEndpointRows;
        std::vector<CrossViewRow> crossViewRows;
        std::vector<AfdHandleRow> afdRows;
        std::vector<WfpProviderRow> wfpProviderRows;
        std::vector<WfpSubLayerRow> wfpSubLayerRows;
        std::vector<WfpCalloutRow> wfpCalloutRows;
        std::vector<WfpFilterRow> wfpFilterRows;
        std::vector<NdisAdapterRow> ndisAdapterRows;
        std::vector<NdisBindingRow> ndisBindingRows;
        std::vector<NdisProtocolRow> ndisProtocolRows;
        std::vector<NdisUnknownRow> ndisUnknownRows;
        std::vector<NsiSummaryRow> nsiSummaryRows;
        std::vector<R0NetworkSummaryRow> r0SummaryRows;
        QString r0TcpStatusText;
        QString r0UdpStatusText;
        QString statusText;
        QString detailText;
    };

    // Immutable preparation belongs to the exact canonical source and language epoch.
    struct CrossViewPresentation
    {
        std::shared_ptr<const AuditSnapshot> source;
        std::uint64_t sourceGeneration = 0;
        std::uint64_t languageGeneration = 0;
        QSet<quint32> processIds;
        QString r0TcpStatusText;
        QString r0UdpStatusText;
        std::vector<CrossViewValue> tcpRows;
        std::vector<CrossViewValue> udpRows;
        std::vector<CrossViewValue> summaryRows;
    };
    void requestCrossViewPreparation();
    static std::shared_ptr<const CrossViewPresentation> prepareCrossViewValues(
        const std::shared_ptr<const AuditSnapshot>& source,
        const ks::i18n::SourceTextSnapshot& language,
        std::uint64_t sourceGeneration, std::uint64_t languageGeneration,
        const QString& r0TcpStatusText, const QString& r0UdpStatusText,
        const QSet<quint32>& processIds,
        const std::function<bool()>& isCanceled);
    const std::vector<TcpEndpointRow>& tcpEndpointCache() const;

    // initializeUi 作用：
    // - 构建顶部控制栏和四个审计分区；
    // - 输入：无；
    // - 返回：无。
    void initializeUi();
    void initializeCrossViewConnections();
    void updateProcessFilterLabel();
    bool ensureCurrentAuditPage();
    void addLazyAuditTableTab(QTabWidget* tabs, QTableView* NetworkAuditPage::* member,
        const QStringList& headers, const QString& id, bool fullToolbar);

    // initializeConnections 作用：
    // - 连接刷新按钮和表格交互；
    // - 输入：无；
    // - 返回：无。
    void initializeConnections();

    // refreshAllSnapshotsAsync 作用：
    // - 后台一次性采集全部只读审计快照；
    // - forceRefresh 表示用户主动刷新；
    // - 返回：无，结果通过 UI 线程回投。
    void refreshAllSnapshotsAsync(bool forceRefresh);

    // refreshCrossViewAsync 作用：
    // - 原连接管理页的 2.2 秒自动刷新只枚举 R3 TCP/UDP；
    // - 保留最近一次完整审计取得的 R0 行，避免反复采集 AFD/WFP/NDIS；
    // - 返回：无。
    void refreshCrossViewAsync();

    // applySnapshot 作用：
    // - 保存完整规范快照，只投影当前可见分支；
    // - 输入 snapshot：后台线程采集结果；
    // - 返回：无。
    void applySnapshot(std::shared_ptr<AuditSnapshot> snapshot,
        std::shared_ptr<const CrossViewPresentation> prepared);

    // R3 高频刷新合并最近 R0；非连接分区保留最近一次完整审计结果。
    void applyCrossViewSnapshot(std::shared_ptr<AuditSnapshot> snapshot,
        std::shared_ptr<const CrossViewPresentation> prepared);

    // Show/切页/回投共用入口；菜单屏障后只消费当前分支的最新 dirty 快照。
    void presentVisibleSnapshot();

    // refreshCrossViewTable 作用：
    // - 提交后台准备好的完整 TCP/UDP/汇总值，不在 GUI 聚合或构造搜索文本；
    // - 输入 prepared：与规范源及语言代次一致的不可变准备结果；
    // - 返回：无。
    void refreshCrossViewTable(std::shared_ptr<const CrossViewPresentation> prepared);

    // terminateSelectedTcpConnection 作用：
    // - 终止 Cross-View 中选中的 R3 IPv4 TCP 活动连接；
    // - R0 快照行、IPv6、LISTEN 等会给出明确不可用原因；
    // - 返回：无。
    void terminateSelectedTcpConnection();

    // showCrossViewContextMenu 作用：
    // - 为 TCP/UDP 表提供复制、刷新、进程跟踪、进程详情、扫描、终止和清除 PID 筛选；
    // - 菜单显式应用主题样式；
    // - 返回：无。
    void showCrossViewContextMenu(QTableView* tableWidget, const QPoint& localPosition);

    // appendAuditRowJumpActions 作用：
    // - 给 WFP Provider 与 NDIS 四张表的右键菜单追加“转到服务”“在驱动页定位模块”；
    // - 调用方式：由惰性审计表的复制菜单在弹出前调用，此时读取右键所在行并冻结跳转目标；
    // - 输入 table：右键来源表；menu：即将弹出的菜单；row：右键所在模型行；
    // - 返回：无；其它表或行无效时不追加任何项。
    void appendAuditRowJumpActions(QTableView* table, QMenu& menu, int row);

    // resolveProcessIcon 作用：
    // - 只读取 PID 图标缓存，绝不在建表主链路里做 OpenProcess / Shell 图标提取；
    // - 缓存未命中时先返回占位图标，并提交一次后台解析任务；
    // - 输入 processId：目标进程 PID；
    // - 返回：缓存图标或占位图标。
    QIcon resolveProcessIcon(std::uint32_t processId);

    // scheduleProcessIconResolution 作用：
    // - 把某个 PID 的可执行路径查询与 Shell 图标提取提交到全局线程池；
    // - 同一 PID 通过 m_processIconPendingPidSet 去重，避免建表三张表重复投递；
    // - 输入 processId：目标进程 PID；
    // - 返回：无。只能在 UI 线程调用。
    void scheduleProcessIconResolution(std::uint32_t processId);

    // applyProcessIconResolutionResult 作用：
    // - 接收后台线程回投的图标位图，构造 QIcon 写入缓存并补齐已经落表的同 PID 行；
    // - 输入 processId：目标进程 PID；
    // - 输入 iconImage：后台提取到的位图，空位图表示解析失败并回退占位图标；
    // - 返回：无。只能在 UI 线程调用。
    void applyProcessIconResolutionResult(std::uint32_t processId, QImage iconImage);

    // updateCrossViewActionState 作用：
    // - 按 TCP 选择与 PID 筛选状态更新按钮；
    // - 返回：无。
    void updateCrossViewActionState();

    // applyCrossViewSearchFilter 作用：
    // - 按当前搜索词实时隐藏 TCP、UDP 和进程汇总表中不匹配的行；
    // - 搜索与已有 PID 筛选叠加，不修改快照缓存和 UserRole 行索引；
    // - 返回：无。
    void applyCrossViewSearchFilter();

    // refreshAfdTable 作用：
    // - 重建 AFD 相关句柄表格；
    // - 输入 snapshot：来自后台的 AFD 句柄结果；
    // - 返回：无。
    void refreshAfdTable(const std::shared_ptr<AuditSnapshot>& snapshot);

    // refreshWfpTables 作用：
    // - 重建 WFP provider / sublayer / callout / filter 四张只读表；
    // - 输入 snapshot：来自后台的 WFP 目录结果；
    // - 返回：无。
    void refreshWfpTables(const std::shared_ptr<AuditSnapshot>& snapshot, QTableView* targetTable);

    // refreshNdisTables 作用：
    // - 重建 NDIS miniport / binding / protocol 表；
    // - 输入 snapshot：来自后台的 NDIS 结果；
    // - 返回：无。
    void refreshNdisTables(const std::shared_ptr<AuditSnapshot>& snapshot, QTableView* targetTable);

    // refreshNsiSummaryTable 作用：
    // - 重建 NSI 与 R0 网络审计摘要表；
    // - 输入 snapshot：来自后台的完整快照；
    // - 返回：无。
    void refreshNsiSummaryTable(const AuditSnapshot& snapshot);

    // AuditStageCallback：采集阶段回调，在采集线程调用。
    // - 参数：阶段序号（从 0 开始）、阶段总数、阶段中文源文字面量（UI 线程再翻译）。
    using AuditStageCallback = std::function<void(int, int, const QString&)>;

    // buildAuditSnapshot 作用：
    // - 在后台线程中采集所有只读审计数据；
    // - crossViewOnly 为 true 时只采集 TCP/UDP；stageCallback 可为空，每进入一个采集阶段调用一次；
    // - 返回：完整快照与状态文本。
    static AuditSnapshot buildAuditSnapshot(bool crossViewOnly = false,
        const AuditStageCallback& stageCallback = {});

    // runPowerShellTextSync 作用：
    // - 同步执行 PowerShell 并返回 stdout 文本；
    // - scriptText 为要执行的脚本；
    // - timeoutMs 为等待超时时间；
    // - 返回：stdout；失败时返回诊断文本。
    static QString runPowerShellTextSync(const QString& scriptText, int timeoutMs, QString* errorTextOut = nullptr);

    // createCell 作用：
    // - 创建统一的只读表格单元格；
    // - 输入 cellText：单元格文本；
    // - 返回：可直接写入表格的 item。
    static QTableWidgetItem* createCell(const QString& cellText);

    // guidToText 作用：
    // - 把 GUID 格式化为可读字符串；
    // - 输入 guid：Windows GUID；
    // - 返回：字符串化 GUID。
    static QString guidToText(const GUID& guid);

    // bytesToHexText 作用：
    // - 把一段字节数格式化为十六进制显示；
    // - 输入 value：待格式化数值；
    // - 返回：十六进制字符串。
    static QString bytesToHexText(std::uint64_t value);

    // objectToText 作用：
    // - 把 PowerShell JSON 值转换为稳定文本；
    // - 输入 value：JSON 值；
    // - 返回：稳定展示文本。
    static QString objectToText(const QJsonValue& value);

    // compareContainsAfd 作用：
    // - 判断对象名称是否属于 AFD 相关对象；
    // - 输入 objectNameText：对象名；
    // - 返回：true=命中 AFD。
    static bool compareContainsAfd(const QString& objectNameText);

    // top-level tabs / controls.
    QVBoxLayout* m_rootLayout = nullptr;
    QHBoxLayout* m_headerLayout = nullptr;
    QPushButton* m_refreshButton = nullptr;
    QLabel* m_statusLabel = nullptr;
    ks::ui::InlineProgressStrip* m_refreshProgressStrip = nullptr; // m_refreshProgressStrip：完整刷新的分阶段进度行，位于页头。
    QTabWidget* m_sectionTabWidget = nullptr;

    // TCP / UDP cross-view.
    QWidget* m_crossViewPage = nullptr;
    QSplitter* m_crossViewSplitter = nullptr;
    QSplitter* m_crossViewTopSplitter = nullptr;
    QHBoxLayout* m_crossControlLayout = nullptr;
    QTimer* m_crossSearchTimer = nullptr;
    bool m_crossFilterDirty = false;
    bool m_initialProcessScopePending = false;
    QLineEdit* m_crossSearchEdit = nullptr;        // m_crossSearchEdit：Cross-View 三张表的实时文本筛选。
    QPushButton* m_crossAutoRefreshButton = nullptr;
    QPushButton* m_crossTerminateButton = nullptr;
    QPushButton* m_clearProcessFilterButton = nullptr;
    QLabel* m_crossFilterLabel = nullptr;
    QTableView* m_tcpTable = nullptr;
    QTableView* m_udpTable = nullptr;
    QTableView* m_crossSummaryTable = nullptr;

    // AFD view.
    QWidget* m_afdPage = nullptr;
    QTableView* m_afdTable = nullptr;

    // WFP view.
    QWidget* m_wfpPage = nullptr;
    QTabWidget* m_wfpTabWidget = nullptr;
    QTableView* m_wfpProviderTable = nullptr;
    QTableView* m_wfpSubLayerTable = nullptr;
    QTableView* m_wfpCalloutTable = nullptr;
    QTableView* m_wfpFilterTable = nullptr;

    // NDIS view.
    QWidget* m_ndisPage = nullptr;
    QTabWidget* m_ndisTabWidget = nullptr;
    QTableView* m_ndisAdapterTable = nullptr;
    QTableView* m_ndisBindingTable = nullptr;
    QTableView* m_ndisProtocolTable = nullptr;
    QTableView* m_ndisUnknownTable = nullptr;

    // NSI summary.
    QWidget* m_nsiPage = nullptr;
    QTableWidget* m_nsiSummaryTable = nullptr;

    std::shared_ptr<AuditSnapshot> m_latestAuditSnapshot; // 最新完整规范数据；采集不受页面隐藏影响。
    QHash<QWidget*, std::function<void()>> m_auditPageFactories;
    bool m_constructingAuditPage = false;
    QSet<QTableView*> m_dirtyAuditTables; // 未投影表只保留规范数据，不构造隐藏 item。
    bool m_projectionRequestedWhileBusy = false;
    bool m_projectionInProgress = false; // 防止投影期间同步 Show/currentChanged 重入。
    QTimer* m_crossAutoRefreshTimer = nullptr; // 原连接管理页自动刷新能力。
    QSet<quint32> m_processFilterSet; // 进程页带入的独立 PID 筛选。
    ks::ui::AsyncOperation* m_crossPreparation = nullptr;
    ks::ui::AsyncOperation* m_crossFilterOperation = nullptr;
    ks::ui::AsyncOperation* m_crossDiffOperation = nullptr;
    std::shared_ptr<const CrossViewPresentation> m_crossDiffRequestedSource;
    std::shared_ptr<const AuditSnapshot> m_crossPrepareRequestedSource;
    std::uint64_t m_crossSourceGeneration = 0;
    std::uint64_t m_crossLanguageGeneration = 0;
    std::uint64_t m_crossPrepareRequestedLanguage = 0;
    QSet<quint32> m_crossPrepareRequestedProcessIds;
    std::shared_ptr<const CrossViewPresentation> m_preparedCrossView;
    std::shared_ptr<const CrossViewPresentation> m_displayedCrossView; // TCP索引与已显示完整源同代。
    QString m_r0TcpStatusText; // 最近一次完整 R0 TCP 查询的协议状态，不把零行误报为成功。
    QString m_r0UdpStatusText; // 最近一次完整 R0 UDP 查询的协议状态。
    QHash<quint32, QIcon> m_processIconCache; // PID -> 真实进程图标缓存。
    QSet<quint32> m_processIconPendingPidSet; // 正在后台解析图标的 PID，避免重复投递。
    ProcessActionHandler m_trackProcessHandler; // 原连接页“跟踪此进程”实现。
    ProcessActionHandler m_openProcessDetailHandler; // 原连接页“转到进程详细信息”实现。
    UdpEndpointBlockRuleHandler m_udpEndpointBlockRuleHandler; // NSI UDP endpoint 的未来流量阻断预填。
    TcpConnectionBlockRuleHandler m_tcpConnectionBlockRuleHandler; // TCP 行阻断规则预填；为空时不显示该项。
    PortDiagnosisHandler m_portDiagnosisHandler; // TCP/UDP 行“诊断此端口”的切页预填实现；为空时不显示该项。
    ProgramQosHandler m_programQosHandler; // TCP/UDP 行“为此程序限速”的切页预填实现；为空时不显示该项。
    std::shared_ptr<NetworkAuditAsyncState> m_asyncState; // 跨线程回投共享状态；析构先清空 owner。
    std::atomic_bool m_refreshInProgress{ false };
    std::atomic_bool m_initialRefreshRequested{ false };
};
