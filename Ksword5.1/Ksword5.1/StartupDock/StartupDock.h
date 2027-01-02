#pragma once

// ============================================================
// StartupDock.h
// 作用：
// 1) 提供类似 Autoruns 的“启动项”集中管理入口；
// 2) 统一展示登录项、服务、驱动、计划任务与高级注册表持久化项；
// 3) 提供刷新、导出、复制、打开文件位置/注册表位置等操作。
// ============================================================

#include "../Framework.h"
#include "../UI/PageNavigationTabCatalog.h"
#include "../ksword/startup/startup.h"

#include <QDateTime>
#include <QHash>
#include <QIcon>
#include <QPersistentModelIndex>
#include <QRgb>     // QRgb：记录上次套用的判定配色，主题没变时跳过重设。
#include <QSet>
#include <QVector>
#include <QWidget>

#include <atomic>   // std::atomic_bool：后台刷新运行状态。
#include <array>
#include <cstddef>  // std::size_t：分批落表进度坐标。
#include <cstdint>  // std::uint32_t：PID、状态值与标识字段。
#include <deque>    // std::deque：按枚举完成顺序缓存阶段结果。
#include <memory>   // std::unique_ptr：后台线程对象托管。
#include <functional>
#include <thread>   // std::thread：后台枚举线程。
#include <vector>   // std::vector：启动项缓存与分页表格重建。

class QAbstractItemView; // 页内详情当前绑定的分类表格或注册表树（两者的共同基类）。
class QCheckBox;
class QComboBox;
class QHBoxLayout;
class QLabel;
class QLineEdit;
class QPushButton;
class QEvent;
class QShowEvent;
class QHideEvent;
class QSplitter; // 分类标签区与页内详情之间的纵向分隔器。
class QTabWidget;
class QTableWidget;
class QTableWidgetItem;
class QTimer;
class QTreeWidget;
class QTreeWidgetItem;
class QVBoxLayout;

namespace ks::ui { class AsyncOperation; }
namespace ks::ui { class ResultFilterBar; class VerdictGuidanceStrip; class CollectionSummaryLine; }
namespace ks::ui { class InlineProgressStrip; } // 刷新进度行，定义见 UI/InlineProgressStrip.h。
namespace ks::ui { class StructuredFieldView; } // 页内详情字段视图，定义见 UI/StructuredFieldView.h。

class StartupDock final : public QWidget
{
    Q_OBJECT

public:
    static ks::ui::PageNavigationCatalog navigationCatalog(const StartupDock* existing = nullptr);
    QWidget* activateNavigationDescriptor(const QString& id);

    // 构造函数：
    // - 作用：初始化 UI、连接交互并执行首轮刷新。
    // - 参数 parent：Qt 父控件。
    explicit StartupDock(QWidget* parent = nullptr);

    // 析构函数：
    // - 作用：停止刷新定时器并释放资源。
    ~StartupDock() override;

protected:
    // showEvent：
    // - 作用：在页签首次真正显示时再触发首轮枚举；
    // - 避免主窗口启动阶段被启动项全量扫描阻塞。
    void showEvent(QShowEvent* event) override;
    void changeEvent(QEvent* event) override;
    void hideEvent(QHideEvent* event) override;

public:
    // StartupCategory：
    // - 作用：定义启动项所属大类，供总览与分标签过滤复用。
    enum class StartupCategory : int
    {
        All = 0,       // 总览。
        Logon,         // 登录项（Run/RunOnce/Startup Folder）。
        Services,      // SCM 服务（自动、手动或已禁用）。
        Drivers,       // SCM 驱动（引导、系统、自动、手动或已禁用）。
        Tasks,         // 计划任务。
        ImageHijack,   // IFEO / SilentProcessExit 映像劫持检测结果。
        Registry,      // 高级注册表持久化项。
        Wmi,           // WMI 持久化项。
        Hidden         // 隐藏项：两种系统视图对不上的自启动来源。
    };

    // StartupEntry：
    // - 作用：统一承载一条启动项记录；
    // - 供所有枚举器输出和所有表格渲染复用。
    struct StartupEntry
    {
        ks::startup::StartupEntry backendEntry; // backendEntry：完整后端记录，修改和删除只使用结构化定位信息。
        QString uniqueIdText;           // uniqueIdText：全局唯一键，便于缓存定位。
        StartupCategory category = StartupCategory::All; // category：所属分类。
        QString categoryText;           // categoryText：分类显示文本。
        QString itemNameText;           // itemNameText：条目名称。
        QString publisherText;          // publisherText：发布者/公司名。
        QString imagePathText;          // imagePathText：目标文件路径或宿主路径。
        QString commandText;            // commandText：命令行或数据文本。
        QString locationText;           // locationText：来源位置（注册表键/文件夹/任务路径）。
        QString locationGroupText;      // locationGroupText：注册表树一级节点对应的注册表位置。
        QString registryValueNameText;  // registryValueNameText：注册表值删除时使用的真实值名。
        QString userText;               // userText：归属用户或上下文。
        QString detailText;             // detailText：补充说明。
        QString sourceTypeText;         // sourceTypeText：来源类型（Run/Service/Task...）。
        bool enabled = true;            // enabled：是否未被禁用；SCM 精确模式保存在 backendEntry。
        bool canOpenFileLocation = false; // canOpenFileLocation：是否支持打开文件位置。
        bool canOpenRegistryLocation = false; // canOpenRegistryLocation：是否支持打开注册表位置。
        bool canDelete = false;         // canDelete：是否支持删除来源项。
        bool deleteRegistryTree = false; // deleteRegistryTree：删除时是否删除整个注册表子键。
        QIcon itemIcon;                 // itemIcon：条目图标。
    };

    // StartupColumn：
    // - 作用：统一定义表格列索引，避免硬编码魔法数。
    enum class StartupColumn : int
    {
        Name = 0,       // 名称。
        Publisher,      // 发布者。
        ImagePath,      // 镜像路径。
        Command,        // 命令行/数据。
        Location,       // 来源位置。
        User,           // 用户/上下文。
        Enabled,        // 启用状态。
        Type,           // 来源类型。
        Detail,         // 补充说明。
        Verdict,        // 判定（小图标列）：逻辑列放在最后，显示时移到名称前面，不打乱既有列索引。
        Count           // 列总数。
    };

    // toStartupColumn：
    // - 作用：把列枚举转换为 int 索引，供多实现文件共用。
    static int toStartupColumn(StartupColumn column);

    // applyNavigationFilter 作用：
    // - 首页体检或功能目录跳转到启动项页后，清空文字搜索并切换判定筛选标签；
    // - “隐藏微软项”保持用户的选择，它藏起的需关注条数由页底摘要行写明；
    // - 入参 pageId：目标页目录 id（分类切换已由导航完成，这里不再处理）；filterId：筛选 id；
    // - 返回：识别并应用了筛选为 true；不认识的 id 返回 false，且不改搜索框。
    bool applyNavigationFilter(const QString& pageId, const QString& filterId);

private:
    ks::ui::PageNavigationTabCatalog m_navigationTabs;

    struct TableRebuildTarget
    {
        StartupCategory category = StartupCategory::All;
        QTableWidget* tableWidget = nullptr;
        std::deque<int> visibleEntryIndexList;
        std::size_t nextRowIndex = 0;
        int baseRow = 0;
    };

    struct RegistryGroupRebuildTarget
    {
        QString locationText;
        std::deque<int> totalEntryIndexList;
        std::deque<int> visibleEntryIndexList;
        QTreeWidgetItem* groupItem = nullptr;
        std::size_t nextEntryIndex = 0;
        bool initialized = false;
    };

    struct ProjectionPreparation
    {
        enum class Phase { Clear, Catalog, Scan, Groups, Ready };
        Phase phase = Phase::Clear;
        std::size_t nextEntry = 0, nextGroup = 0;
        qsizetype nextCatalog = 0;
        QStringList catalog;
        std::deque<QString> locations;
        QSet<QString> knownLocations;
        QHash<QString, std::deque<int>> total, visible;
        bool hideEmptyPaths = false;
    };

    struct RegistryProjectionGroup
    {
        QTreeWidgetItem* item = nullptr;
        std::size_t total = 0;
        std::size_t visible = 0;
    };

    struct RefreshStageResult
    {
        std::size_t stageIndex = 0;
        std::size_t stageCount = 0;
        std::vector<StartupEntry> entryList;
        QVector<StartupEntry> canonicalRows;
        std::size_t appendedCount = 0;
    };

    // ===================== 初始化 =====================
    void initializeUi();
    void initializeToolbar();
    void initializeTabs();
    void initializeConnections();
    void applyTranslatedHeaders();

    // ===================== 枚举与刷新 =====================
    void refreshAllStartupEntries();
    void requestAsyncRefresh(bool forceRefresh);
    struct StartupRefreshSession;
    void drainRefreshSession();
    void enqueueRefreshStageResult(RefreshStageResult stageResult);
    void processNextRefreshStageResult();
    void markBackendEnumerationCompleted();
    void completeRefreshAfterUiCommit();
    void rebuildAllTables(bool processesRefreshStage = false, bool invalidateProjection = true, int appendFrom = -1);
    void ensureCurrentCategoryProjection();
    bool isCategoryProjectionReady(StartupCategory category) const;
    void scheduleFilterRefresh();
    bool continueProjectionPreparation();
    void retireProjectionIndices();
    void continueIncrementalTableRebuild();
    void finishIncrementalTableRebuild();
    void initializeRegistryTreeGroup(RegistryGroupRebuildTarget* target);

    // ===================== 枚举器 =====================
    void appendLogonEntries(std::vector<StartupEntry>* entryListOut);
    void appendServiceEntries(std::vector<StartupEntry>* entryListOut);
    void appendDriverEntries(std::vector<StartupEntry>* entryListOut);
    void appendTaskEntries(std::vector<StartupEntry>* entryListOut);
    void appendAdvancedRegistryEntries(std::vector<StartupEntry>* entryListOut);
    void appendWinsockEntries(std::vector<StartupEntry>* entryListOut);
    void appendWmiEntries(std::vector<StartupEntry>* entryListOut);
    void appendHiddenEntries(std::vector<StartupEntry>* entryListOut);

    // ===================== 交互 =====================
    void showEntryContextMenu(StartupCategory category, QTableWidget* tableWidget, const QPoint& localPos);
    void showRegistryContextMenu(const QPoint& localPos);
    void showSelectedEntryDetails(StartupCategory category, QTableWidget* tableWidget);
    void openSelectedFileLocation(StartupCategory category, QTableWidget* tableWidget);
    // locateSelectedFileInFileDock：
    // - 作用：在 KSword 文件页进入当前启动项映像文件所在目录并选中文件；
    // - 调用：底部动作栏“在文件页定位”按钮、表格/注册表树双击与回车激活；右键菜单直接使用弹菜单前冻结的路径；
    // - 参数 category/tableWidget：当前分类及其表格，注册表分类传 nullptr 并读取树当前节点；
    // - 返回：无；没有路径或路径不完整时弹出说明。
    void locateSelectedFileInFileDock(StartupCategory category, QTableWidget* tableWidget);
    void openSelectedFileProperties(StartupCategory category, QTableWidget* tableWidget);
    void openSelectedRegistryLocation(StartupCategory category, QTableWidget* tableWidget);
    void copySelectedRow(StartupCategory category, QTableWidget* tableWidget);
    using StartupKnownActionResults = std::vector<std::pair<std::size_t, ks::startup::ActionResult>>;
    void submitStartupAction(std::vector<ks::startup::StartupEntry> entries, bool remove, bool enabled,
        const QString& title, const QStringList& targets, std::function<void(const StartupKnownActionResults&)> completion);
    void reconcileStartupActionReceipt();
    void reportUnknownStartupAction();
    void setStartupEntryEnabled(StartupEntry entry, bool enabled);
    void setStartupEntriesEnabled(std::vector<StartupEntry> entryList, bool enabled);
    void deleteStartupEntry(StartupEntry entry);
    void deleteStartupEntries(std::vector<StartupEntry> entryList);
    void exportCurrentView();
    void reconcileExportReceipt();
    void settleExportReceipt(const QString& errorText);
    void applyFilterAndRefresh();

    // ===================== 工具栏“启用 / 禁用 / 删除所选”（实现见 StartupDock.SelectionActions.cpp） =====================
    // StartupSelectionAction：工具栏上的三种所选动作。
    enum class StartupSelectionAction
    {
        Enable,  // Enable：启用所选。
        Disable, // Disable：禁用所选。
        Delete   // Delete：永久删除所选。
    };
    // StartupSelectionSnapshot：当前分类里被选中的条目（只记下标，点击时才复制条目）。
    struct StartupSelectionSnapshot
    {
        bool fromRegistryTree = false; // fromRegistryTree：来自高级注册表树（单选，走单项处理函数，与树右键菜单一致）。
        std::vector<int> entryIndices; // entryIndices：选中条目在 m_entryList 中的下标，按表格行顺序。
        QString emptyReason;           // emptyReason：entryIndices 为空时给用户看的原因（已翻译）。
    };
    // initializeSelectionActionButtons：创建三个图标按钮（不接信号），由 initializeToolbar 放进工具行。
    void initializeSelectionActionButtons();
    // connectSelectionActionButtons：接好点击与选中变化信号，由 initializeConnections 在分类表格创建后调用。
    void connectSelectionActionButtons();
    // captureSelectionSnapshot：按当前分类读取选中条目；列表未就绪或没有可操作条目时写明原因。
    StartupSelectionSnapshot captureSelectionSnapshot() const;
    // selectionActionBlockReason：判断动作能否用于所选条目；返回空字符串表示可以执行，否则返回原因。
    QString selectionActionBlockReason(StartupSelectionAction action, const StartupSelectionSnapshot& snapshot) const;
    // refreshSelectionActionButtons：按当前选中与操作状态刷新三个按钮的可用状态与悬停说明。
    void refreshSelectionActionButtons();
    // runSelectionAction：点击时重新冻结所选条目，调用右键菜单使用的同一套处理函数。
    void runSelectionAction(StartupSelectionAction action);

    // ===================== 工具 =====================
    static QString categoryToText(StartupCategory category);
    int findEntryIndexByTableRow(StartupCategory category, int row) const;
    int findEntryIndexByRegistryTreeItem(const QTreeWidgetItem* treeItem) const;
    bool isRegistryBackedStartupEntry(const StartupEntry& entry) const;
    // entryBelongsToCategoryView 作用：判断条目是否属于某个分类页实际列出的范围；
    // - 调用方式：落表扫描、筛选计数与页底摘要共用，保证“计数的条目”就是“表格/树里列出的条目”；
    // - 传入：entry 为待判断的条目；category 为分类页（总览收全部，高级注册表收有注册表位置的登录项与注册表项）；
    // - 传出：属于该分类页的范围时为 true（不看判定筛选、文字搜索与“隐藏微软项”）。
    bool entryBelongsToCategoryView(const StartupEntry& entry, StartupCategory category) const;
    bool entryMatchesCurrentFilter(const StartupEntry& entry) const;
    // entryHiddenByMicrosoftOption 作用：判断条目是否因勾选“隐藏微软项”而不显示；
    // - 调用方式：entryMatchesCurrentFilter 与页底摘要共用同一条规则；
    // - 传入：entry 为待判断的条目；
    // - 传出：选项已勾选且发布者含 Microsoft/Windows 时为 true。
    bool entryHiddenByMicrosoftOption(const StartupEntry& entry) const;
    QTableWidget* currentCategoryTable() const;
    StartupCategory currentCategory() const;
    QIcon resolveEntryIcon(const StartupEntry& entry);
    static QString entryIconKey(const StartupEntry& entry);
    void trackEntryIcon(const StartupEntry& entry, const QPersistentModelIndex& index);
    void reconcileEntryIconBatch();
    void scheduleEntryIconDrain();
    void drainEntryIcons();
    void appendEntryRow(QTableWidget* tableWidget, int rowIndex, const StartupEntry& entry, int entryIndex);
    void appendRegistryTreeLeaf(QTreeWidgetItem* parentItem, const StartupEntry& entry, int entryIndex);

private:
    // ===================== 顶层布局 =====================
    QVBoxLayout* m_rootLayout = nullptr;      // m_rootLayout：根布局。
    QWidget* m_toolbarWidget = nullptr;       // m_toolbarWidget：顶部工具栏容器。
    QHBoxLayout* m_toolbarLayout = nullptr;   // m_toolbarLayout：顶部工具栏布局。
    QTabWidget* m_sideTabWidget = nullptr;    // m_sideTabWidget：左侧分类标签容器。

    // ===================== 工具栏控件 =====================
    QPushButton* m_refreshButton = nullptr;   // m_refreshButton：刷新按钮。
    QPushButton* m_exportButton = nullptr;    // m_exportButton：导出按钮。
    QPushButton* m_copyButton = nullptr;      // m_copyButton：复制按钮。
    QPushButton* m_enableSelectedButton = nullptr;  // m_enableSelectedButton：启用所选启动项。
    QPushButton* m_disableSelectedButton = nullptr; // m_disableSelectedButton：禁用所选启动项。
    QPushButton* m_deleteSelectedButton = nullptr;  // m_deleteSelectedButton：永久删除所选启动项（危险动作）。
    QLineEdit* m_filterEdit = nullptr;        // m_filterEdit：关键词过滤输入框。
    QCheckBox* m_hideMicrosoftCheck = nullptr; // m_hideMicrosoftCheck：隐藏微软项开关。
    QCheckBox* m_hideEmptyPathCheck = nullptr; // m_hideEmptyPathCheck：隐藏无条目注册表路径开关。
    ks::ui::ResultFilterBar* m_verdictFilterBar = nullptr; // m_verdictFilterBar：判定筛选标签（带计数）。
    ks::ui::VerdictGuidanceStrip* m_verdictGuidanceStrip = nullptr; // m_verdictGuidanceStrip：选中被标出条目时显示的“原因 / 建议”说明条。
    ks::ui::CollectionSummaryLine* m_summaryLine = nullptr; // m_summaryLine：采集摘要行，浮在当前分类表格（或注册表树）底部（覆盖层，切换分类时换宿主）。
    QDateTime m_lastRefreshFinishedAt;                      // m_lastRefreshFinishedAt：最近一次采集完成时间。

    // entryMatchesVerdictFilter 作用：判断条目是否满足当前判定筛选标签。
    bool entryMatchesVerdictFilter(const StartupEntry& entry) const;
    // refreshVerdictSummary 作用：重算当前分类的判定计数、筛选标签文字与页底摘要行。
    // 页底摘要行是本页唯一的状态文字：采集中、已停止（不完整）、失败与完成都由它显示。
    void refreshVerdictSummary();
    // refreshActionFooter 作用：按当前分类表格或高级注册表树的选中条目刷新“原因 / 建议”说明条；
    // 被标出的条目显示说明，其余情况整条隐藏（名字沿用旧动作栏，投影完成时也调用它）；
    // 末尾再调用 refreshEntryDetailPane，让页内详情跟随同一个选中条目。
    void refreshActionFooter();
    // initializeVerdictUi 作用：创建筛选标签、说明条与摘要行并接好信号（initializeUi 调用一次）。
    void initializeVerdictUi();
    // selectedGuidanceEntryIndex 作用：按说明条的选中规则找出当前分类里被选中的条目；
    // - 调用方式：refreshActionFooter 与 refreshEntryDetailPane 共用，保证说明条和页内详情说的是同一条；
    // - 传入 viewOut：可为空；非空时写入选中规则所属的视图（当前分类表格或高级注册表树）；
    // - 返回：条目在 m_entryList 中的下标；没有选中、选中的是树的位置/占位节点或视图正在重建时返回 -1。
    int selectedGuidanceEntryIndex(QAbstractItemView** viewOut) const;

    // ===================== 页内详情（实现见 StartupDock.DetailPane.cpp） =====================
    // initializeEntryDetailPane 作用：把分类标签区与页内详情放进同一个纵向分隔器，并按全局详情方案登记；
    // - 调用方式：initializeUi 在添加工具行之后调用一次，代替原先直接把分类标签区加进根布局；
    // - 说明条与摘要行随后由 initializeVerdictUi 加在分隔器下方。
    void initializeEntryDetailPane();
    // currentEntryView 作用：返回当前分类实际列出条目的视图；
    // - 返回：高级注册表页为注册表树，其余分类为对应表格；控件未创建时为空。
    QAbstractItemView* currentEntryView() const;
    // bindEntryDetailToCurrentView 作用：把共用的页内详情重新绑定到当前分类的视图并刷新内容；
    // - 调用方式：创建详情时与每次切换分类标签时调用；分隔器和两个面板不变，展开状态保留。
    void bindEntryDetailToCurrentView();
    // refreshEntryDetailPane 作用：按当前选中条目或注册表节点刷新页内详情；
    // - 调用方式：refreshActionFooter 末尾、切换分类与切换语言时调用；
    // - 同一条目只更新字段值并保留滚动与展开，换条目时重置显示；没有选中时显示提示。
    void refreshEntryDetailPane();
    // scheduleVerdictThemeRefresh 作用：收到调色板变化后排队一次判定配色重设；
    // 调用方式：changeEvent 在 PaletteChange / ApplicationPaletteChange 时调用，多次触发只排一次。
    void scheduleVerdictThemeRefresh();
    // refreshVerdictTheme 作用：按当前主题重设所有分类表格的判定行淡底色，以及注册表树的判定文字色与淡底色；
    // 调用方式：只由 scheduleVerdictThemeRefresh 排队调用；配色与上次相同时直接返回，不改单元格。
    void refreshVerdictTheme();
    bool m_verdictThemeRefreshScheduled = false; // m_verdictThemeRefreshScheduled：是否已排队一次判定配色重设。
    std::array<QRgb, 5> m_appliedVerdictThemeColors{}; // m_appliedVerdictThemeColors：上次套用的判定配色（高危/可疑底色、高危/可疑/其余文字色）。
    bool m_refreshStopRequested = false; // m_refreshStopRequested：用户已点停止、本轮枚举正在收尾；每次刷新开始时清零。

    // ===================== 页内详情 =====================
    QSplitter* m_entryDetailSplitter = nullptr; // m_entryDetailSplitter：上为分类标签区、下为页内详情的纵向分隔器。
    ks::ui::StructuredFieldView* m_entryDetailView = nullptr; // m_entryDetailView：所有分类共用的页内详情字段视图。
    QString m_entryDetailIdentity; // m_entryDetailIdentity：详情当前展示对象的身份键（e:条目唯一键 / n:节点位置与类型 / 空=提示）。

    // ===================== 分类页表格 =====================
    QWidget* m_allPage = nullptr;             // m_allPage：总览页。
    QWidget* m_logonPage = nullptr;           // m_logonPage：登录项页。
    QWidget* m_servicesPage = nullptr;        // m_servicesPage：服务页。
    QWidget* m_driversPage = nullptr;         // m_driversPage：驱动页。
    QWidget* m_tasksPage = nullptr;           // m_tasksPage：计划任务页。
    QWidget* m_imageHijackPage = nullptr;     // m_imageHijackPage：映像劫持检测页。
    QWidget* m_registryPage = nullptr;        // m_registryPage：高级注册表页。
    QWidget* m_wmiPage = nullptr;             // m_wmiPage：WMI 持久化页。
    QWidget* m_hiddenPage = nullptr;          // m_hiddenPage：隐藏项页。

    QTableWidget* m_allTable = nullptr;       // m_allTable：总览表。
    QTableWidget* m_logonTable = nullptr;     // m_logonTable：登录项表。
    QTableWidget* m_servicesTable = nullptr;  // m_servicesTable：服务表。
    QTableWidget* m_driversTable = nullptr;   // m_driversTable：驱动表。
    QTableWidget* m_tasksTable = nullptr;     // m_tasksTable：任务表。
    QTableWidget* m_imageHijackTable = nullptr; // m_imageHijackTable：映像劫持检测表。
    QTreeWidget* m_registryTree = nullptr;    // m_registryTree：高级注册表树（按注册表位置分组）。
    QTableWidget* m_wmiTable = nullptr;       // m_wmiTable：WMI 持久化表。
    QTableWidget* m_hiddenTable = nullptr;    // m_hiddenTable：隐藏项表。

    // ===================== 数据缓存 =====================
    QVector<StartupEntry> m_entryList;    // m_entryList：全部启动项缓存。
    std::unique_ptr<ks::ui::AsyncOperation> m_exportOperation;
    bool m_exportPendingReceipt = false;
    QString m_exportReceiptPath;
    std::unique_ptr<ks::ui::AsyncOperation> m_iconOperation;
    QHash<QString, QString> m_pendingIconPaths;
    QStringList m_activeIconKeys;
    QSet<QString> m_requestedIconKeys;
    QHash<QString, QVector<QPersistentModelIndex>> m_iconWaiters;
    bool m_iconDrainScheduled = false;
    QHash<QString, QIcon> m_iconCache;        // m_iconCache：路径到图标缓存。
    QTimer* m_refreshTimer = nullptr;         // m_refreshTimer：自动刷新定时器。
    QTimer* m_filterRefreshTimer = nullptr;
    bool m_filterRefreshPending = false;
    bool m_projectionInvalidationPending = false;
    quint64 m_projectionRevision = 1;
    std::array<quint64, 9> m_renderedProjectionRevision{};
    std::array<std::size_t, 9> m_renderedCanonicalCounts{};
    std::array<int, 9> m_renderedRowCounts{};
    QHash<QString, RegistryProjectionGroup> m_registryProjectionGroups;
    QHash<QString, qsizetype> m_registryProjectionGroupOrder;
    qsizetype m_registryProjectionNextOrder = 0;
    int m_renderedRegistryGroupCount = 0;
    bool m_appendRegistryProjection = false;
    StartupCategory m_projectionBuildCategory = StartupCategory::All;
    quint64 m_projectionBuildRevision = 0;
    bool m_projectionBuildActive = false;
    QTimer* m_tableRebuildTimer = nullptr;    // m_tableRebuildTimer：分时落表调度器。
    std::shared_ptr<ProjectionPreparation> m_projectionPreparation;
    std::vector<TableRebuildTarget> m_tableRebuildTargets; // m_tableRebuildTargets：待分批填充的表格。
    std::deque<RegistryGroupRebuildTarget> m_registryRebuildTargets; // m_registryRebuildTargets：待分批填充的注册表分组。
    std::size_t m_tableRebuildTargetIndex = 0; // m_tableRebuildTargetIndex：当前表格任务索引。
    std::size_t m_registryRebuildTargetIndex = 0; // m_registryRebuildTargetIndex：当前注册表分组索引。
    std::size_t m_tableRebuildCompletedUnits = 0; // m_tableRebuildCompletedUnits：已完成落表工作量。
    std::size_t m_tableRebuildTotalUnits = 0; // m_tableRebuildTotalUnits：本轮总落表工作量。
    int m_lastTableRebuildProgressPercent = -1; // m_lastTableRebuildProgressPercent：避免重复上报同一百分比。
    bool m_tableRebuildInProgress = false; // m_tableRebuildInProgress：当前是否正按时间片填充视图。
    bool m_tableRebuildProcessesRefreshStage = false; // m_tableRebuildProcessesRefreshStage：当前是否在应用一批枚举结果。
    bool m_rebuildRegistryFirst = false; // m_rebuildRegistryFirst：当前可见页是注册表时优先填充树。
    std::deque<RefreshStageResult> m_pendingRefreshStageResults; // m_pendingRefreshStageResults：等待逐次添加的阶段结果。
    std::size_t m_activeRefreshStageIndex = 0; // m_activeRefreshStageIndex：当前正在落表的零基阶段索引。
    std::size_t m_activeRefreshStageCount = 0; // m_activeRefreshStageCount：本轮枚举阶段总数。
    std::size_t m_activeRefreshStageEntryCount = 0; // m_activeRefreshStageEntryCount：当前阶段新增条目数。
    std::size_t m_appliedRefreshStageCount = 0; // m_appliedRefreshStageCount：已完整落表的阶段数。
    bool m_backendEnumerationCompleted = false; // m_backendEnumerationCompleted：九个后端阶段是否全部结束。
    bool m_refreshSnapshotStarted = false; // m_refreshSnapshotStarted：首批到达后是否已切换离开旧快照。
    bool m_initialRefreshDone = false;        // m_initialRefreshDone：是否已完成首次懒加载。
    std::atomic_bool m_refreshInProgress{ false }; // m_refreshInProgress：后台刷新是否进行中。
    std::atomic_bool m_refreshQueued{ false };     // m_refreshQueued：刷新过程中是否又收到新请求。
    std::atomic_bool m_startupActionInProgress{ false }; // m_startupActionInProgress：可逆启停动作是否进行中。
    std::atomic_bool m_destroying{ false };        // m_destroying：析构已开始，后台线程不再投递 UI 回调。
    std::unique_ptr<ks::ui::AsyncOperation> m_refreshOperation;
    std::shared_ptr<StartupRefreshSession> m_refreshSession;
    QTimer* m_refreshDrainTimer = nullptr;
    enum class RefreshTerminalState { None, Stopped, Failed };
    RefreshTerminalState m_refreshTerminalState = RefreshTerminalState::None;
    bool m_currentRefreshSucceeded = false;
    QString refreshStatusText(const QString& status) const;
    QString refreshSummaryText() const;  // m_refreshThread：后台枚举线程对象。
    std::unique_ptr<ks::ui::AsyncOperation> m_actionOperation;
    bool m_actionPendingReceipt = false;
    QString m_actionReceiptTitle;
    QStringList m_actionReceiptTargets;   // m_actionThread：受管理的启动项修改工作线程。
    int m_progressPid = 0;                         // m_progressPid：启动项枚举进度任务 PID。

    // ===================== 刷新进度行 =====================
    // m_refreshProgressStrip：工具行下方的全量刷新进度行（阶段 k/9、已找到条数、停止按钮），每次刷新复用。
    ks::ui::InlineProgressStrip* m_refreshProgressStrip = nullptr;
    // initializeRefreshProgressStrip 作用：创建刷新进度行，接好后台进度回调与停止动作；构造函数调用一次。
    void initializeRefreshProgressStrip();
};
