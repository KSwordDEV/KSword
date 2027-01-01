#include "../UI/StructuredFieldView.h"
#pragma once

// ============================================================
// DriverDock.h
// 作用：
// 1) 提供驱动服务枚举与状态查看能力；
// 2) 提供驱动服务注册、更新、挂载、卸载、删除能力；
// 3) 提供已加载内核模块枚举能力；
// 4) 通过 KswordARK R0 回调捕获内核 DbgPrint/DbgPrintEx/KdPrintEx 输出；
// 5) 提供只读 DriverObject / DeviceObject / MajorFunction / FastIo 诊断页；
// 6) 提供 Module Cross-View、Driver Integrity 和 Unloaded/PiDDB 证据页。
// ============================================================

#include "../Framework.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../UI/AsyncUiDispatcher.h"
#include "../UI/PageNavigationCatalog.h"

#include <QDateTime>   // QDateTime：内核模块证据的采集完成时间，供页底摘要行显示。
#include <QPointer>
#include <QPersistentModelIndex>
#include <QStringList>
#include <QWidget>

#include <array>    // std::array：五个对象投影各自记录已消费的快照与语言代次。
#include <exception>
namespace ks::ui { class AsyncOperation; }

#include <atomic>   // std::atomic_bool：调试捕获线程运行标记。
#include <deque>    // 最近调试记录按固定容量保留，避免头删搬移。
#include <mutex>    // 捕获线程只接纳值数据，文档仍由 GUI 线程拥有。
#include <cstdint>  // std::uint32_t/std::uint64_t：状态值与地址值。
#include <memory>   // std::shared_ptr：独立捕获会话及规范缓冲生命周期。
#include <string>   // std::string：错误文本桥接与日志输出。
#include <thread>   // std::thread：后台调试输出捕获线程。
#include <vector>   // std::vector：驱动服务与模块快照容器。

namespace ks::ui { class AsyncOperation; class AsyncOperationToken; }
namespace ks::ui { class ResultFilterBar; class VerdictGuidanceStrip; class CollectionSummaryLine; }
namespace ks::ui { class InlineProgressStrip; } // 页面内进度行（服务刷新、模块证据、模块 Dump）。
namespace ks::ui { class NumericValueEdit; } // 共享数值输入框（完整性与 Cross-View 页的模块基址）。
// 驱动完整性与 Module Cross-View 两页的列表骨架实现（友元）与页面状态，定义在 DriverDock.IntegrityVerdict.h。
class DriverIntegrityVerdictPages;
struct DriverIntegrityVerdictState;

// Qt 前置声明：减少头文件编译耦合。
class QAction;
class QCheckBox;
class QIcon;
class QButtonGroup;
class QComboBox;
class CodeEditorWidget;
class QColor;
class QEvent;
class QHBoxLayout;
class QLabel;
class QLineEdit;
class QPushButton;
class QRadioButton;
class QShowEvent;
class QSplitter;
class QSpinBox;
class QTableWidget;
class QTabWidget;
class QVBoxLayout;
class KernelThreadAuditTab;
namespace ks::ui { class AsyncOperation; }

// DriverDock：
// - 驱动页主控件；
// - 内含“概览/操作/调试输出”三个页签；
// - 所有驱动管理动作均通过 SCM API 实现。
class DriverDock final : public QWidget
{
    Q_OBJECT

public:
    // 构造函数：
    // - 作用：初始化 UI、绑定信号槽并执行首轮刷新。
    // - 参数 parent：Qt 父控件指针。
    explicit DriverDock(QWidget* parent = nullptr);

    // 析构函数：
    // - 作用：断开 GUI 回投并请求独立捕获会话异步清理。
    ~DriverDock() override;

    // attachKswordSelfDriverPage：
    // - 输入 page：KernelDock 持有的“Ksword自身驱动”容器；
    // - 输入 fallbackOwner：DriverDock 析构时接回页面的原始所有者；
    // - 处理：将动态偏移/驱动状态作为驱动 Dock 一级页展示，不复制业务逻辑；
    // - 输出：无，重复调用同一页面时保持幂等。
    void attachKswordSelfDriverPage(QWidget* page, QWidget* fallbackOwner);
    static ks::ui::PageNavigationCatalog navigationCatalog(const DriverDock* existing = nullptr);
    QWidget* activateNavigationDescriptor(const QString& id);

    // focusKernelModuleByText：
    // - 作用：供其它页面跳转使用，切到“内核模块”页并把模块名填进过滤框；
    // - 调用方式：MainWindow::focusDriverKernelModule 转调；
    // - 入参 moduleText：模块文件名（例如 xxx.sys），作为过滤词；
    // - 返回：无；过滤框的 textChanged 会排队刷新表格过滤。
    void focusKernelModuleByText(const QString& moduleText);
    // ModuleSignatureVerdict：
    // - 作用：供首页体检复用的驱动签名结论，不暴露页面内部的证据结构；
    // - Trusted：嵌入签名或系统目录签名可信；Invalid：签名无效；
    //   PathUnavailable：映像路径无法解析或文件不存在；Canceled：校验途中被取消。
    enum class ModuleSignatureVerdict : int
    {
        Trusted = 0,
        Invalid,
        PathUnavailable,
        Canceled
    };

    // verifyKernelModuleSignatureForSummary：
    // - 作用：对一个已加载内核模块的原始映像路径做与“内核模块”页相同的签名校验；
    // - 调用方式：后台线程调用（WinVerifyTrust + 系统目录查找可能较慢）；
    // - 入参 rawImagePath：EnumDeviceDrivers 得到的内核可见路径（如 \SystemRoot\...）；
    // - 入参 token：取消令牌，取消后尽快返回 Canceled；
    // - 返回：签名结论。
    static ModuleSignatureVerdict verifyKernelModuleSignatureForSummary(
        const QString& rawImagePath,
        const ks::ui::AsyncOperationToken& token);

    // applyNavigationFilter 作用：带筛选跳转后切换目标页的判定筛选标签，不认识的页或 id 只跳转不筛选。
    // kernel_modules（先清空文字搜索）：all / attention / invalid_signature / suspicious_evidence / unverifiable；
    // integrity：all / attention / flagged / unverifiable；module_cross_view：all / attention / mismatch / unverifiable。
    // 入参 pageId：页面目录 id；filterId：筛选 id。返回：是否切换到该筛选。
    bool applyNavigationFilter(const QString& pageId, const QString& filterId);

protected:
    // showEvent：
    // - 首次显示时再执行驱动服务/模块枚举；
    // - 避免主窗口启动阶段同步扫描 SCM 和内核模块。
    void showEvent(QShowEvent* event) override;

    // changeEvent：
    // - 作用：语言切换后重绘 DriverDock 的表头；
    // - 处理：控件文本由 LanguageManager 绑定更新，表头由本类集中重建；
    // - 返回：无。
    void changeEvent(QEvent* event) override;
    bool eventFilter(QObject* watched, QEvent* event) override;

private:
    // 两页列表骨架实现（DriverDock.IntegrityVerdict.h）需要读写本类的页面控件与完整性缓存。
    friend class DriverIntegrityVerdictPages;
    static QString navigationTitle(const char* id);
    QWidget* navigationPage(const QString& id) const;
    int addNavigationPage(QTabWidget* tabs, QWidget* page, const char* id, const QIcon& icon);

    // DriverServiceRecord：
    // - 作用：描述一条驱动服务记录的展示字段。
    struct DriverServiceRecord
    {
        QString serviceName;           // 服务名（唯一键，SCM 主键）。
        QString displayName;           // 显示名（可为空）。
        QString binaryPath;            // 驱动镜像路径（ImagePath）。
        QString description;           // 服务描述文本（可为空）。
        std::uint32_t currentState = 0;// 当前服务状态（SERVICE_* 常量值）。
        std::uint32_t startType = 0;   // 启动类型（BOOT/SYSTEM/AUTO/DEMAND/DISABLED）。
        std::uint32_t errorControl = 0;// 错误控制级别（IGNORE/NORMAL/SEVERE/CRITICAL）。
        std::uint32_t serviceType = 0; // 服务类型（目标应为 SERVICE_KERNEL_DRIVER）。
    };

    // LoadedKernelModuleRecord：
    // - 作用：描述一条已加载内核模块（驱动映像）记录。
    struct LoadedKernelModuleRecord
    {
        QString moduleName;            // 模块文件名（如 xxx.sys）。
        QString imagePath;             // 内核可见路径（通常为 \SystemRoot\...）。
        std::uint64_t baseAddress = 0; // 基址（十六进制展示）；为 0 表示系统没有返回地址，该模块记为“无法检查”。
    };

    enum class LoadedModuleSignatureState : std::uint32_t
    {
        Pending = 0U,
        PathUnavailable,
        InvalidTrust,
        TrustedEmbedded,
        TrustedCatalog
    };

    // LoadedModuleSignatureEvidence：
    // - 只缓存不依赖当前语言的签名语义、错误码和文件标识；
    // - UI 线程按当前语言生成表格、筛选文本、提示与详情，语言切换无需重新扫描。
    struct LoadedModuleSignatureEvidence
    {
        LoadedModuleSignatureState state = LoadedModuleSignatureState::Pending;
        QString verificationPath;
        QString fileIdentifier;
        QString catalogPath;
        QString signerCertificateName;
        std::int32_t embeddedTrustStatus = 0;
        std::int32_t catalogTrustStatus = 0;
        std::uint32_t catalogLookupError = 0U;
        bool catalogAttempted = false;
        bool catalogTrustStatusAvailable = false;
    };

    // LoadedModuleEvidenceRecord：
    // - 作用：保存单个已加载模块的 R0 证据聚合结果；
    // - 数据只用于 DriverDock 展示，不触发卸载、移除或修复动作。
    struct LoadedModuleEvidenceRecord
    {
        QString moduleName;            // moduleName：被聚合的模块名。
        LoadedModuleSignatureEvidence signatureEvidence; // signatureEvidence：语言无关的 embedded/catalog 信任证据。
        QString driverObjectName;      // driverObjectName：成功解析到的 DriverObject 名称。
        QString driverObjectStatusText;// driverObjectStatusText：DriverObject 查询状态展示文本。
        QString driverStartMatchText;  // driverStartMatchText：DriverStart 与模块基址比对文本。
        QString majorFunctionStatusText;// majorFunctionStatusText：MajorFunction 外跳摘要。
        QString iatEatStatusText;      // iatEatStatusText：IAT/EAT 可疑项摘要。
        QString inlineHookStatusText;  // inlineHookStatusText：Inline Hook 可疑项摘要。
        QString callbackStatusText;    // callbackStatusText：Callback 引用摘要。
        ks::ui::FieldDocument detailDocument; // Native evidence fields; text is exported on demand.
        std::uint64_t driverObjectAddress = 0; // driverObjectAddress：只读证据查询返回的精确对象地址。
        std::uint64_t communicationRejectDispatchAddress = 0; // communicationRejectDispatchAddress：R0 系统拒绝入口。
        bool queryAttempted = false;   // queryAttempted：是否已经尝试聚合。
        bool driverObjectResolved = false; // driverObjectResolved：DriverObject 是否解析成功。
        bool driverStartKnown = false; // driverStartKnown：DriverStart 是否有有效值。
        bool driverStartMatchesBase = false; // driverStartMatchesBase：DriverStart 是否等于模块基址。
        bool communicationStateKnown = false; // communicationStateKnown：通信控制 QUERY 是否返回有效业务状态。
        bool communicationActive = false; // communicationActive：是否仍有本功能拥有的致盲槽位。
        bool communicationConflict = false; // communicationConflict：是否有第三方改写导致的粘性冲突。
        bool hasMajorFunctionExternalJump = false; // hasMajorFunctionExternalJump：是否存在 MajorFunction 外跳。
        bool hasIatEatSuspicious = false; // hasIatEatSuspicious：是否存在 IAT/EAT 可疑项。
        bool hasInlineHookSuspicious = false; // hasInlineHookSuspicious：是否存在 Inline Hook 可疑项。
        bool hasCallbackReference = false; // hasCallbackReference：是否存在回调引用该模块。
        bool hasScanError = false;     // hasScanError：是否存在 IO/协议/解析错误。
        std::uint32_t communicationActiveMask = 0; // communicationActiveMask：当前由系统拒绝入口接管的槽位。
        std::uint32_t communicationOwnedMask = 0; // communicationOwnedMask：当前仍由本功能拥有恢复资格的槽位。
        std::uint32_t communicationConflictMask = 0; // communicationConflictMask：不可自动恢复的粘性冲突槽位。
        std::uint32_t communicationGeneration = 0; // communicationGeneration：R0 记录代次。
        std::uint32_t majorFunctionIntentionalBlindCount = 0; // majorFunctionIntentionalBlindCount：已由本功能有意致盲的外跳数。
        std::uint32_t majorFunctionExternalCount = 0; // majorFunctionExternalCount：外跳 MajorFunction 数量。
        std::uint32_t iatEatSuspiciousCount = 0; // iatEatSuspiciousCount：IAT/EAT 可疑项数量。
        std::uint32_t inlineHookSuspiciousCount = 0; // inlineHookSuspiciousCount：Inline Hook 可疑项数量。
        std::uint32_t callbackReferenceCount = 0; // callbackReferenceCount：引用该模块的回调数量。
    };

    // DebugOutputLineRecord：区分应用生成的本地化提示与驱动原始输出。
    struct DebugOutputLineRecord
    {
        QString timePrefix;
        QString sourceText;
        QString localizedSuffixSource;
        bool translateSourceText = false;
        std::uint64_t sequence = 0;
    };

    struct DebugOutputSnapshot
    {
        std::vector<DebugOutputLineRecord> records;
        std::uint64_t lastSequence = 0;
        bool visible = false;
        bool replace = false;
    };

    // 规范源仍按原策略保留最近 2000 条；隐藏只延后文档投影，不停止读取。
    class DebugOutputBuffer final
    {
    public:
        bool append(std::vector<DebugOutputLineRecord> records);
        void setVisible(bool visible);
        void deliveryDropped(bool projectionWake);
        bool takeDroppedDelivery();
        DebugOutputSnapshot snapshot(std::uint64_t afterSequence, bool force, bool clearWake);
        std::uint64_t clear();

    private:
        std::mutex m_mutex;
        std::deque<DebugOutputLineRecord> m_records;
        std::uint64_t m_nextSequence = 1;
        bool m_visible = false;
        bool m_wakePending = false;
        bool m_deliveryDropped = false;
    };

    // DriverSelectionSource：
    // - 作用：记录用户最近一次在哪张表里选中了驱动；
    // - 完整性、模块 Cross-View、对象信息页的“填充/填入”按钮据此决定读取驱动服务表还是内核模块表。
    enum class DriverSelectionSource : int
    {
        None = 0, // None：尚无用户选择，按驱动服务表处理。
        Service,  // Service：最近一次选择来自驱动服务表。
        Module    // Module：最近一次选择来自内核模块表。
    };

private:
    // ========================= UI 初始化 =========================
    // initializeUi：
    // - 作用：构建驱动页顶层布局与三个子页签。
    void initializeUi();

    // initializeServiceTab：
    // - 作用：构建“驱动服务”页（SCM 服务列表与服务筛选）。
    void initializeServiceTab();

    // initializeKernelModuleTab：
    // - 作用：构建“内核模块”页（已加载模块与统一详情编辑器）。
    void initializeKernelModuleTab();

    // initializeOperateTab：
    // - 作用：构建“驱动操作”页（注册/挂载/卸载/删除）。
    void initializeOperateTab();

    // initializeDebugOutputTab：
    // - 作用：构建“调试输出”页（R0 回调控制与输出框）。
    void initializeDebugOutputTab();

    // initializeObjectInfoTab：
    // - 构建 Phase-9 “对象信息”页；
    // - 通过 ArkDriverClient 查询 DriverObject、MajorFunction 和 DeviceObject 链。
    void initializeObjectInfoTab();

    // initializeModuleCrossViewTab：
    // - 构建只读 Module Cross-View 证据页；
    // - 主要展示 DriverObject / DriverSection / DeviceChain / Service 相关证据；
    // - 不提供修复、补丁或任意写按钮。
    void initializeModuleCrossViewTab();

    // initializeIntegrityTab：
    // - 构建“驱动完整性”页；
    // - 展示 DriverObject、MajorFunction、FastIo、LDR 和 CPU entry evidence；
    // - 不提供卸载、修复或任意写操作。
    void initializeIntegrityTab();

    // initializeUnloadedPiddbTab：
    // - 按 issue 截图构建“已卸载驱动”页；
    // - 支持 MmUnloadedDrivers / PiDDBCacheTable / g_KernelHashBucketList 三来源；
    // - 查询/过滤/详情保持只读；PiDDB 来源另提供强确认的精确表项管理动作。
    void initializeUnloadedPiddbTab();

    // initializeSystemThreadTab：
    // - 构建“系统线程”一级页；
    // - 复用 KernelThreadAuditTab 与 ArkDriverClient 现有线程协议。
    void initializeSystemThreadTab();

    // initializeConnections：
    // - 作用：连接全部控件信号与业务槽函数。
    void initializeConnections();

    // applyTranslatedHeaders：按当前语言重建 DriverDock 所有已创建表格的列标题。
    void applyTranslatedHeaders();

    // ========================= 数据刷新 =========================
    // refreshDriverServiceRecords：
    // - 作用：刷新驱动服务缓存并重建服务表格。
    void refreshDriverServiceRecords();

    // refreshLoadedKernelModuleRecords：
    // - 作用：刷新已加载内核模块缓存并重建模块表格。
    void refreshLoadedKernelModuleRecords();

    // refreshLoadedModuleEvidenceAsync：
    // - 作用：使用现有 ArkDriverClient R0 查询能力聚合模块证据；
    // - 处理逻辑：后台线程查询 DriverObject/Hook/Callback，再回投 UI；
    // - 返回：无；结果写入 m_loadedModuleEvidenceCache。
    void refreshLoadedModuleEvidenceAsync();

    // 使旧只读采集失效，但由共享控制器等待实际 worker 退出后再启动最新请求。
    void cancelLoadedModuleEvidenceQuery();

    // rebuildLoadedModuleEvidenceViews：
    // - 作用：把当前证据缓存回填到模块表格和详情区；
    // - 处理逻辑：逐行按源索引更新证据列，并刷新当前选中模块详情；
    // - 返回：无。
    void rebuildLoadedModuleEvidenceViews();

    // ===================== 内核模块统一列表骨架 =====================
    // initializeModuleVerdictUi 作用：创建判定列委托、筛选标签、“原因 / 建议”说明条与摘要行（建表后调用一次）。
    void initializeModuleVerdictUi();
    // applyModuleVerdictItem 作用：按证据给某一行写入判定徽章与判定类别。
    void applyModuleVerdictItem(int rowIndex, const LoadedModuleEvidenceRecord& evidence);
    // moduleRowMatchesVerdictFilter 作用：判断某行是否满足当前判定筛选标签。
    bool moduleRowMatchesVerdictFilter(int rowIndex) const;
    // refreshModuleVerdictSummary 作用：重算判定计数、筛选标签文字与页底摘要行。
    // 摘要行是内核模块页唯一的采集状态显示：采集中、模块枚举失败、证据刷新失败或取消、
    // 尚未检查、拿不到地址与证据读取出错都写在这里；语言切换时按缓存重新生成，无需重跑后台扫描。
    void refreshModuleVerdictSummary();
    // refreshModuleActionFooter 作用：按当前选中模块刷新“原因 / 建议”说明条；
    // 被标出的模块显示说明，其余情况整条隐藏（名字沿用旧动作栏，证据刷新末尾也调用它）。
    void refreshModuleActionFooter();
    // refreshModuleVerdictTheme 作用：主题切换后按当前主题重设内核模块表的判定整行底色、
    // 数字签名列与证据列文字色；只改颜色，不改文字、选中行和排序。
    // 调用方式：changeEvent 收到调色板变化时调用；颜色与上次着色一致时直接返回。
    void refreshModuleVerdictTheme();

    // showSelectedModuleEvidenceDetail：
    // - 作用：展示当前选中模块的证据明细；
    // - 处理逻辑：从表格行映射到证据缓存，填充 CodeEditorWidget；
    // - 返回：无。
    void showSelectedModuleEvidenceDetail();

    // querySelectedDriverObjectInfo：
    // - 根据对象页输入的 \Driver\Name 查询 R0 DriverObject；
    // - 后台执行，完成后回填基础字段、MajorFunction 表和 DeviceObject 表。
    void querySelectedDriverObjectInfo();

    // applyDriverObjectQueryResult：
    // - 回填 Phase-9 DriverObject 查询结果；
    // - 参数 result 为 ArkDriverClient 解析后的结构化响应。
    void applyDriverObjectQueryResult(const ksword::ark::DriverObjectQueryResult& result);

    // rebuildDriverObjectEvidenceViews：
    // - 作用：按当前 DriverObject 查询结果和完整性缓存刷新 DriverObject / DriverExtension / FastIo 子页；
    // - 处理逻辑：只做本地表格投影，不重新访问驱动；
    // - 返回：无。
    void rebuildDriverObjectEvidenceViews();

    // refreshDriverObjectQueryPresentation：只更新已接受快照的查询状态与公共摘要，不改变查询生命周期。
    void refreshDriverObjectQueryPresentation();

    // refreshFastIoEvidenceTheme：保留表项和地址身份，只在真实主题变化后更新已存在行的风险刷子。
    void refreshFastIoEvidenceTheme(bool freshlyProjected = false);

    // fillObjectDriverNameFromSelection：
    // - 作用：对象信息页“填充”按钮；按最近一次选择的驱动服务或内核模块填入 DriverObject 名称，不发起查询；
    // - 调用方式：m_fillObjectDriverNameButton 的 clicked 信号调用；目标由 resolveDriverTargetFromSelection 推导；
    // - 处理：服务行按服务名推导；模块行只取证据中与模块基址一致的驱动对象，对应不上时保持输入框原样；
    // - 返回：无；结果与原因写入对象信息页状态栏。
    void fillObjectDriverNameFromSelection();

    // prefillObjectDriverName：
    // - 作用：把驱动对象名写入对象信息页的 DriverObject 输入框，并在状态栏提示点击查询，不自动查询；
    // - 调用方式：“填充”按钮以 switchToObjectPage=false 调用；服务表、模块表右键“填充 DriverObject 名称”
    //   以 true 调用，名称使用菜单弹出前固定的快照；
    // - 输入 driverObjectName：驱动对象完整名，为空时不写入；switchToObjectPage：是否先切到对象信息页；
    // - 返回：true 表示已写入；名称为空、控件缺失或需要切页但对象信息页不可用时返回 false。
    bool prefillObjectDriverName(const QString& driverObjectName, bool switchToObjectPage);

    // noteDriverSelectionSource：
    // - 作用：记录用户最近一次在哪张表中选中了驱动；
    // - 调用方式：服务表/模块表 itemSelectionChanged 中调用；右键菜单弹出前以 force=true 调用；
    // - 输入 table：发生选择变化的表格；source：该表格对应的来源；
    //   force：为 true 时不检查焦点（右键本身就是用户选择）；
    // - 返回：无；非强制调用只认持有焦点的表格，刷新或过滤自动选中的行不计入。
    void noteDriverSelectionSource(const QTableWidget* table, DriverSelectionSource source, bool force = false);

    // serviceDriverObjectName：
    // - 作用：按 SCM 服务名推导驱动对象名；文件系统/识别器驱动在 \FileSystem\ 下，其余在 \Driver\ 下；
    // - 调用方式：服务表右键菜单与完整性页“填充”按钮调用；
    // - 输入 serviceName：SCM 服务短名；stoppedOut：可为 nullptr，返回服务缓存中该驱动是否已停止；
    // - 返回：驱动对象完整名；服务名为空时返回空串。
    QString serviceDriverObjectName(const QString& serviceName, bool* stoppedOut) const;

    // moduleDriverObjectName：
    // - 作用：从模块证据缓存读取与模块基址一致的驱动对象名，不按文件名猜测；
    // - 调用方式：模块表右键菜单、完整性页与对象信息页“填充”按钮调用；
    // - 输入 moduleRowIndex：内核模块表行号；reasonOut：可为 nullptr，取不到名称时写入原因；
    // - 返回：驱动对象完整名；证据未采集或没有一致的驱动对象时返回空串。
    QString moduleDriverObjectName(int moduleRowIndex, QString* reasonOut) const;

    // prefillIntegrityTarget：
    // - 作用：把目标驱动对象名与模块基址写入“驱动完整性”页，不自动发起查询；
    // - 调用方式：模块表右键“检查完整性”以 switchToIntegrityPage=true 调用；“填充”按钮以 false 调用；
    // - 输入 driverObjectName：可为空；moduleBase：0 表示清空基址框；
    //   targetLabel：状态栏中显示的目标名；switchToIntegrityPage：是否先切到完整性页；
    // - 返回：无；需要切页但完整性页不可用时不写入任何内容。
    void prefillIntegrityTarget(
        const QString& driverObjectName,
        std::uint64_t moduleBase,
        const QString& targetLabel,
        bool switchToIntegrityPage);

    // fillIntegrityTargetFromSelection：
    // - 作用：完整性页“填充”按钮；按最近一次选择的驱动服务或内核模块填入名称与基址；
    // - 调用方式：m_integrityFillFromSelectionButton 的 clicked 信号调用；
    // - 返回：无；两张表都没有选中行时在完整性页状态栏提示。
    void fillIntegrityTargetFromSelection();

    // resolveDriverTargetFromSelection：
    // - 作用：按最近一次选择的驱动服务或内核模块推导查询目标（驱动对象名、模块基址、状态栏显示名）；
    // - 调用方式：完整性页、模块 Cross-View 页与对象信息页的“填充/填入”按钮共用，只读界面选择与本地缓存；
    // - 输入/输出 driverObjectNameOut：驱动对象名，可能为空（模块没有一致的驱动对象时）；
    //   moduleBaseOut：模块基址，0 表示不填基址；targetLabelOut：状态栏显示名；三个指针都不能为 nullptr；
    // - 返回：true 表示取到目标；两张表都取不到时返回 false，输出保持清空。
    bool resolveDriverTargetFromSelection(
        QString* driverObjectNameOut,
        std::uint64_t* moduleBaseOut,
        QString* targetLabelOut) const;

    // fillModuleCrossViewTargetFromSelection：
    // - 作用：模块 Cross-View 页“填入”按钮；把最近选中的驱动写入本页名称框和基址框，不发起查询；
    // - 调用方式：m_moduleCrossViewFillFromSelectionButton 的 clicked 信号调用；
    // - 返回：无；两张表都取不到目标时在本页状态栏提示。
    void fillModuleCrossViewTargetFromSelection();

    // prefillModuleCrossViewTargetFromIntegrity：
    // - 作用：本页名称框和基址框都为空、而完整性页已经填写时，把完整性页的目标带过来，只填写不查询；
    // - 调用方式：模块 Cross-View 页每次显示时调用；
    // - 返回：无；本页已有任何输入时保持用户填写的内容。
    void prefillModuleCrossViewTargetFromIntegrity();

    // refreshDriverIntegrityAsync：
    // - 异步调用 ArkDriverClient::queryDriverIntegrity / queryKernelCpuIntegrity；
    // - 参数 cpuOnly 为 true 时只请求 CPU/IDT/MSR 证据；
    // - 参数 fromModuleCrossView 为 true 时读取模块 Cross-View 页自己的名称框和基址框，
    //   输入问题写在该页状态栏；为 false 时读取完整性页输入框（原有行为）；
    // - 返回：无，结果回填 m_driverIntegrityCache，两页共用同一份结果。
    void refreshDriverIntegrityAsync(bool cpuOnly, bool fromModuleCrossView = false);

    // rebuildDriverIntegrityTable：
    // - 按当前缓存和判定筛选标签重绘完整性证据表，末尾刷新详情、计数、页底摘要与说明条；
    // - 不重新访问驱动；
    // - 返回：无。
    void rebuildDriverIntegrityTable();

    // rebuildModuleCrossViewTable（定义在 DriverDock.CrossViewVerdict.cpp）：
    // - 作用：按当前 Driver Integrity 缓存与判定筛选标签重绘 Module Cross-View 证据表；
    // - 处理逻辑：只显示 ModuleView / PsLoadedModules / DriverObject / DriverSection / DeviceChain / Service 等证据；
    // - 返回：无。
    void rebuildModuleCrossViewTable();

    // refreshUnloadedDriversAsync：
    // - 作用：后台调用 ArkDriverClient 查询当前选中的已卸载驱动来源；
    // - 处理逻辑：来源切换或刷新按钮触发，旧 ticket 结果不会覆盖新来源；
    // - 返回：无，结果回投 UI 线程。
    void refreshUnloadedDriversAsync();

    // applyUnloadedDriverQueryResult：
    // - 输入：查询 ticket 与 ArkDriverClient 统一结果；
    // - 处理逻辑：校验 ticket、更新缓存/状态并重绘过滤视图；
    // - 返回：无。
    void applyUnloadedDriverQueryResult(
        std::uint64_t ticket,
        ksword::ark::UnloadedDriverQueryResult result);

    // rebuildUnloadedPiddbTable：
    // - 作用：按当前来源缓存、字段下拉框、关键词和正则开关重绘表格；
    // - 处理逻辑：只做本地过滤，不重新访问驱动；
    // - 返回：无。
    void rebuildUnloadedPiddbTable();
    void refreshUnloadedFilterStatus();

    // selectedPiDdbEntryIdentity：
    // - 作用：把截图页当前选中的 PiDDB 统一行转换为删除协议所需的精确身份；
    // - 处理逻辑：同时校验当前来源、查询状态、缓存索引和必需字段；
    // - 返回：仅在所选行可安全进入 R0 预检时返回 true。
    bool selectedPiDdbEntryIdentity(ksword::ark::PiDdbEntry* identity) const;

    // deleteSelectedPiDdbEntry：
    // - 作用：对当前选中的 PiDDB 行执行精确身份预检和强确认删除；
    // - 处理逻辑：复用 R0 preflight、固定短语确认和删除后同锁复核；
    // - 返回：无；成功后重新查询当前 PiDDB 来源。
    void deleteSelectedPiDdbEntry();
    void confirmPiDdbDelete(const ksword::ark::PiDdbEntry& expected,
        const ksword::ark::PiDdbDeleteResult& preflight);
    void updatePiDdbDeleteButtonState();
    void refreshUnloadedDeleteHint(); // 只同步禁用提示，不改变按钮状态。
    void showPiDdbDeleteException(const ksword::ark::PiDdbEntry& expected, std::exception_ptr failure);
    static ksword::ark::PiDdbDeleteResult executePiDdbRequest(
        const ksword::ark::PiDdbEntry& expected, bool commit);
    enum class PiDdbDeletePhase { Idle, Preflighting, WaitingConfirmation, Committing };
    PiDdbDeletePhase m_piDdbDeletePhase = PiDdbDeletePhase::Idle;
    std::unique_ptr<ks::ui::AsyncOperation> m_piDdbPreflightOperation;
    std::unique_ptr<ks::ui::AsyncOperation> m_piDdbCommitOperation;

    // showSelectedDriverIntegrityDetail：
    // - 展示当前选中完整性证据行的详情文本；
    // - 处理逻辑：通过表格 UserRole 中的缓存索引读取 m_driverIntegrityCache；
    // - 返回：无。
    void showSelectedDriverIntegrityDetail();

    // showUnloadedPiddbContextMenu：
    // - 输入：已卸载驱动表格内的局部坐标；
    // - 处理逻辑：弹出详情/复制/刷新菜单，不提供删除或清理动作；
    // - 返回：无，用户选择后执行本地 UI 操作。
    void showUnloadedPiddbContextMenu(const QPoint& localPosition);

    // showSelectedUnloadedPiddbDetailDialog：
    // - 输入：无，读取当前选中的已卸载驱动表格行；
    // - 处理逻辑：用缓存索引展开原始来源字段，并放入 CodeEditorWidget 弹窗；
    // - 返回：无，弹窗关闭后不修改任何 R0/R3 状态。
    void showSelectedUnloadedPiddbDetailDialog();

    // copySelectedUnloadedPiddbRow：
    // - 输入：无，读取当前选中表格行；
    // - 处理逻辑：把可见列序列化为 TSV 后写入剪贴板；
    // - 返回：无。
    void copySelectedUnloadedPiddbRow();

    // copyVisibleUnloadedPiddbRows：
    // - 输入：无，遍历当前筛选后的全部可见行；
    // - 处理逻辑：把表头和全部可见行序列化为 TSV 后写入剪贴板；
    // - 返回：无。
    void copyVisibleUnloadedPiddbRows();

    // showServiceTableContextMenu：
    // - 在驱动服务列表右键弹出操作菜单；
    // - 同时提供 SCM 停止和分级 R0 DriverObject 强制卸载。
    void showServiceTableContextMenu(const QPoint& localPosition);

    // showModuleTableContextMenu：
    // - 在已加载模块列表右键弹出操作菜单；
    // - 模块证据仍可刷新/复制；R0 强卸载默认使用非破坏性清理 flags。
    void showModuleTableContextMenu(const QPoint& localPosition);

    // querySelectedModuleKernelSignature：
    // - 使用模块表路径和基址调用 R0 签名证据查询；
    // - 结果写入模块证据详情区，不调用 WinTrust。
    void querySelectedModuleKernelSignature();

    // dumpSelectedModuleMemory：
    // - 输入为进入右键菜单前捕获的模块名、路径和基址快照；
    // - 由 R0 校验已加载模块身份与映像大小；
    // - useHvm 为真时要求每个读取分片使用 HVM 私有窗口，不接受回退或补零。
    // - 后台分页读取内核映像，只在完整成功后以不覆盖的原子重命名提交用户所选文件。
    void dumpSelectedModuleMemory(
        const QString& moduleName,
        const QString& rawPath,
        std::uint64_t moduleBase,
        bool useHvm = false);

    // stopDriverServiceFromServiceRow：
    // - 从服务列表选中行读取 SCM 服务名并通过 ControlService(SERVICE_CONTROL_STOP) 停止；
    // - 不调用 R0 DriverObject 强卸载，避免对活动驱动执行不安全强拆。
    void stopDriverServiceFromServiceRow(int rowIndex);

    // scUnloadAndCleanupDriver：
    // - 输入为进入右键菜单前捕获的不可变 SCM 服务名与规范化驱动路径；
    // - 严格等待 SERVICE_STOPPED，停后再次验证配置路径和独占引用；
    // - 仅在 DeleteService 成功后删除驱动文件，任一前置门槛失败均不触碰注册表或文件。
    void scUnloadAndCleanupDriver(
        const QString& serviceName,
        const QString& normalizedBinaryPath);

    // forceUnloadDriverFromServiceRow：
    // - 将当前服务名规范化为 \Driver\Name 并调用 ArkDriverClient；
    // - false 仅直接调用 DriverUnload；true 执行固定顺序的 DriverObject 强拆。
    void forceUnloadDriverFromServiceRow(int rowIndex, bool destructiveCleanup = false);

    // forceUnloadDriverFromModuleRow：
    // - 使用模块基址请求 R0 反查 DriverObject 并执行分级强制卸载；
    // - removeCallbacksFirst 为 true 时请求 R0 在 DriverObject 处理成功后移除可验证回调；
    // - destructiveCleanup 为 true 时才允许持久中和/删 DeviceObject/ObMakeTemporaryObject。
    void forceUnloadDriverFromModuleRow(int rowIndex, bool removeCallbacksFirst = false, bool destructiveCleanup = false);

    // controlDriverCommunication：
    // - 使用确认前复制的模块基址、canonical DriverObject 和对象地址作为不可变目标；
    // - restoreCommunication 为 true 时按 R0 保存记录执行可恢复撤销；
    // - 不重读可能刷新的表格行，操作异步执行并在完成后刷新模块证据。
    void controlDriverCommunication(
        std::uint64_t moduleBase,
        const QString& moduleName,
        const QString& driverObjectName,
        std::uint64_t expectedDriverObjectAddress,
        bool restoreCommunication);

    // queryDriverObjectForModuleEvidence：
    // - 作用：按模块名推导 DriverObject 名称并查询 R0 对象诊断；
    // - 处理逻辑：依次尝试 \Driver、\FileSystem、\FileSystem\Filters 候选；
    // - 返回：true 表示解析到 DriverObject，false 表示无可用对象。
    static bool queryDriverObjectForModuleEvidence(
        const LoadedKernelModuleRecord& moduleRecord,
        ksword::ark::DriverObjectQueryResult& resultOut,
        QString& attemptedNamesTextOut,
        const ks::ui::AsyncOperationToken& token);

    // collectEvidenceForLoadedModules：
    // - 作用：批量收集一轮模块证据；
    // - 处理逻辑：复用 ArkDriverClient 现有接口，不新增 R0 协议；
    // - 返回：每个模块对应一个 LoadedModuleEvidenceRecord。
    static std::vector<LoadedModuleEvidenceRecord> collectEvidenceForLoadedModules(
        const std::vector<LoadedKernelModuleRecord>& moduleRecords,
        const ks::ui::AsyncOperationToken& token);

    // verifyLoadedModuleSignature：
    // - 先验证 embedded Authenticode，再用系统 Catalog 进行 catalog-only fallback；
    // - 仅完整链与 whole-chain revocation 都成功时标记可信，离线/未知均保持无效。
    static LoadedModuleSignatureEvidence verifyLoadedModuleSignature(
        const QString& rawImagePath,
        const ks::ui::AsyncOperationToken& token);

    // buildPendingModuleEvidenceRecord：
    // - 作用：构造尚未聚合证据时的占位记录；
    // - 处理逻辑：所有证据列填入“待扫描”，详情区说明后台查询方式；
    // - 返回：LoadedModuleEvidenceRecord 占位对象。
    static LoadedModuleEvidenceRecord buildPendingModuleEvidenceRecord(
        const LoadedKernelModuleRecord& moduleRecord);

    // moduleEvidenceStatusColor：
    // - 作用：按证据状态选择表格前景色；
    // - 处理逻辑：可疑为红色，解析失败/引用为橙色，正常为绿色；
    // - 返回：可直接设置到 QBrush 的 QColor。
    static QColor moduleEvidenceStatusColor(const LoadedModuleEvidenceRecord& evidence);

    // moduleSignatureForegroundColor：
    // - 作用：数字签名列的文字色；尚未校验为次要色，可信为成功色，其余为错误色；
    // - 调用方式：建表回填与主题切换重新着色共用，保证两处颜色规则一致；
    // - 返回：按当前主题取值的 QColor，调用时取色，不要缓存。
    static QColor moduleSignatureForegroundColor(const LoadedModuleEvidenceRecord& evidence);

    static bool moduleSignatureCheckAttempted(
        const LoadedModuleEvidenceRecord& evidence);
    static bool moduleSignatureTrusted(
        const LoadedModuleEvidenceRecord& evidence);
    static QString moduleSignatureStatusText(
        const LoadedModuleEvidenceRecord& evidence);
    static ks::ui::FieldDocument moduleSignatureDetailText(
        const LoadedModuleEvidenceRecord& evidence);
    static QString localizedModuleEvidenceText(const QString& sourceText);

    // 输入仅排队计算缓存文本的匹配掩码；发布新数据才生成表项。
    enum class TableFilterTarget { Services, Modules, Unloaded };
    using TableFilterRows = std::vector<QStringList>;
    void queueDriverTableFilter(TableFilterTarget target, bool debounce = true);
    void applyDriverTableFilterResult(TableFilterTarget target, std::uint64_t ticket,
        std::shared_ptr<const std::vector<std::uint8_t>> matches, const QString& error);
    void updateDriverOverviewFilteredCounts();

    // rebuildDriverServiceTableByFilter：
    // - 作用：发布服务缓存表项并排队更新过滤投影。
    void rebuildDriverServiceTableByFilter();

    // rebuildLoadedModuleTable：
    // - 作用：按当前缓存重建已加载模块表格。
    void rebuildLoadedModuleTable();

    // syncOperateFormBySelectedService：
    // - 作用：把选中服务行参数同步到操作表单；
    // - 调用方式：只在双击（或无鼠标模式下回车）服务行时调用；单击切换选择不再回填，
    //   避免用户在操作页填了一半的内容被静默替换。
    void syncOperateFormBySelectedService();

    // ============ 驱动服务启停确认与表单回填（DriverDock.ServiceControlGuard.cpp）============
    // DriverServiceActionOrigin：
    // - 作用：标明一次挂载请求来自哪个入口；
    // - 决定进度行显示在哪一页，以及服务未注册（错误 1060）时是否提供“注册并挂载”。
    enum class DriverServiceActionOrigin : int
    {
        OperatePage = 0, // OperatePage：驱动操作页的“挂载”按钮，服务名与驱动文件取自表单。
        ServiceList      // ServiceList：驱动服务列表右键“标准启动”，服务名取自右键前固定的行快照。
    };

    // DriverServiceControlKind：需要先确认再执行的服务动作种类。
    enum class DriverServiceControlKind : int
    {
        Load = 0, // Load：挂载（启动）驱动服务。
        Unload,   // Unload：卸载（停止）驱动服务。
        Register  // Register：注册新服务或更新已有服务的配置。
    };

    // findCachedDriverService：
    // - 作用：按服务名（忽略大小写）在最近一次枚举的服务缓存里查找记录；
    // - 传入 serviceName：SCM 服务短名；传出：找到时返回缓存记录指针（下次刷新前有效），否则 nullptr。
    const DriverServiceRecord* findCachedDriverService(const QString& serviceName) const;

    // confirmDriverServiceControl：
    // - 作用：执行挂载、卸载、注册/更新前弹出共享确认框，写清服务名、驱动文件与后果；
    // - 调用方式：操作页按钮与服务列表右键在置忙、派发后台任务之前调用；
    // - 传入 kind：动作种类；serviceName：目标服务名；formBinaryPath：操作页填写的驱动文件（右键入口传空）；
    // - 传出：用户点了动作按钮返回 true；取消、关窗返回 false。
    bool confirmDriverServiceControl(
        DriverServiceControlKind kind,
        const QString& serviceName,
        const QString& formBinaryPath);

    // confirmRegisterAndLoadDriverService：
    // - 作用：挂载遇到服务未注册时，用共享确认框询问是否“注册并挂载”；
    // - 传入 serviceName：服务名；binaryPath：将要写入的驱动文件（已去引号）；
    // - 传出：用户选择“注册并挂载”返回 true，其余返回 false。
    bool confirmRegisterAndLoadDriverService(const QString& serviceName, const QString& binaryPath);

    // handleMissingDriverServiceOnLoad：
    // - 作用：挂载返回错误 1060（服务未注册）后的处理；操作页入口提供“注册并挂载”，其它入口只写原因与做法；
    // - 调用方式：挂载结果回到 UI 线程后调用；
    // - 传入 operationEvent：本次挂载的日志事件；serviceName：挂载的服务名；origin：挂载入口；
    // - 传出：无；结果写入操作日志，用户同意时转入注册流程并在成功后挂载。
    void handleMissingDriverServiceOnLoad(
        const kLogEvent& operationEvent,
        const QString& serviceName,
        DriverServiceActionOrigin origin);

    // driverServiceLoadFailureText：
    // - 作用：把挂载失败整理成“原因 + 怎么办 + 错误码”的一句话，常见错误码给出具体做法；
    // - 传入 serviceName：服务名；errorCode：Win32 错误码（0 表示没有系统错误码）；
    //   errorText：服务层返回的原始错误文本；origin：挂载入口（影响 1060 的说法）；
    // - 传出：可直接写入操作日志的文本。
    static QString driverServiceLoadFailureText(
        const QString& serviceName,
        std::uint32_t errorCode,
        const QString& errorText,
        DriverServiceActionOrigin origin);

    // fillOperateFormFromService：
    // - 作用：按服务名从缓存取出配置，回填操作页的六个字段；
    // - 调用方式：双击服务行、服务列表右键“填入驱动操作页”时调用；
    // - 传入 serviceName：SCM 服务短名；传出：找到并回填返回 true，缓存中没有该服务返回 false。
    bool fillOperateFormFromService(const QString& serviceName);

    // prefillServiceNameFromDriverFile：
    // - 作用：浏览选中 .sys 后，服务名为空或仍是上次按文件名自动填的值时，按文件名预填服务名；
    // - 传入 filePath：用户选中的驱动文件路径；传出：无。
    void prefillServiceNameFromDriverFile(const QString& filePath);

    // applyServiceLifecycleActionState：
    // - 作用：按服务缓存状态设置服务列表右键“标准启动 / 标准卸载”的可用性，灰显时把原因写进悬停提示；
    // - 传入 startAction/stopAction：两个菜单项；serviceName：右键前固定的服务名；
    //   controlBusy：是否已有服务控制操作在进行；传出：无。
    void applyServiceLifecycleActionState(
        QAction* startAction,
        QAction* stopAction,
        const QString& serviceName,
        bool controlBusy) const;

    // refreshSelectedServiceStateToForm：
    // - 作用：按表单服务名回查 SCM 并刷新状态日志。
    void refreshSelectedServiceStateToForm();
    void recoverServiceFormDeliveryState();

    // ========================= 驱动操作 =========================
    // registerOrUpdateDriverService：
    // - 作用：注册新驱动服务，或更新已存在服务配置；
    // - 传入 loadAfterRegister：为 true 时表示来自“注册并挂载”，用户已在确认框同意，
    //   不再弹注册确认，注册成功后直接挂载同一个服务；按钮点击使用默认 false。
    void registerOrUpdateDriverService(bool loadAfterRegister = false);

    // loadSelectedDriverService：
    // - 作用：启动（挂载）表单中的目标驱动服务；先弹确认框，再交给 startDriverService。
    void loadSelectedDriverService();

    // startDriverService：
    // - 作用：启动（挂载）指定驱动服务的现成实现，不再弹确认框；
    // - 调用方式：操作页挂载按钮确认后、服务列表右键“标准启动”确认后、“注册并挂载”注册成功后调用；
    // - 传入 serviceNameText：服务名；binaryPathText：签名错误提示里显示的驱动文件（可为空）；
    //   origin：请求入口，决定进度行位置与服务未注册时的处理；
    // - 传出：无；结果写入操作日志，随后刷新服务与模块列表。
    void startDriverService(
        const QString& serviceNameText,
        const QString& binaryPathText,
        DriverServiceActionOrigin origin);

    // unloadSelectedDriverService：
    // - 作用：停止（卸载）表单中的目标驱动服务。
    void unloadSelectedDriverService();

    // deleteSelectedDriverService：
    // - 作用：删除表单中的目标驱动服务。
    void deleteSelectedDriverService();

    // ========================= 调试输出 =========================
    // startDebugOutputCapture：
    // - 作用：启动 R0 内核调试输出捕获线程。
    void startDebugOutputCapture();

    // stopDebugOutputCapture：
    // - 作用：请求停止并立即返回；会话异步完成 R0 STOP 与句柄回收。
    void stopDebugOutputCapture();

    struct DebugCaptureSession;
    // 析构前先断开共享回投门禁，再请求独立会话异步完成 STOP。
    void releaseDebugOutputCapture();
    void scheduleDebugOutputFlush();

    // updateDebugCaptureButtonState：
    // - 作用：刷新调试捕获按钮启用状态与提示文本。
    void updateDebugCaptureButtonState();

    // ========================= 输出辅助 =========================
    // appendOperateLogLine：
    // - 作用：向“驱动操作日志”窗口追加一行带时间戳文本。
    // - 参数 logText：待追加的日志正文。
    void appendOperateLogLine(const QString& logText);

    // appendDebugOutputLine：
    // - 作用：追加驱动原始输出；仅可选后缀参与语言切换。
    void appendDebugOutputLine(
        const QString& debugText,
        const QString& localizedSuffixSource = QString());

    // appendLocalizedDebugOutputLine：追加应用生成的提示，并保留规范源文本供热切换。
    void appendLocalizedDebugOutputLine(const QString& sourceText);

    // refreshDebugOutputLines：按当前语言重建应用提示，驱动原始消息保持不变。
    void refreshDebugOutputLines();
    void enqueueDebugOutputLines(std::vector<DebugOutputLineRecord> records);
    void flushDebugOutputLines(bool clearWake = true);
    void reconcileDebugOutputDelivery();

    // clearDebugOutputLines：同步清空界面与用于重翻译的记录。
    void clearDebugOutputLines();

    // ========================= 静态工具函数 =========================
    // queryDriverServiceRecords：
    // - 作用：从 SCM 枚举全部驱动服务并填充输出容器。
    // - 参数 recordListOut：输出服务记录列表。
    // - 参数 errorTextOut：失败时输出错误文本，可空。
    // - 返回：true=成功；false=失败。
    static bool queryDriverServiceRecords(
        std::vector<DriverServiceRecord>& recordListOut,
        std::string* errorTextOut = nullptr);

    // queryLoadedKernelModuleRecords：
    // - 作用：枚举当前已加载内核模块并填充输出容器。
    // - 参数 recordListOut：输出模块记录列表。
    // - 参数 errorTextOut：失败时输出错误文本，可空。
    // - 返回：true=成功；false=失败。
    static bool queryLoadedKernelModuleRecords(
        std::vector<LoadedKernelModuleRecord>& recordListOut,
        std::string* errorTextOut = nullptr);

    // serviceStateToText：
    // - 作用：把服务状态值转换为中文文本。
    static QString serviceStateToText(std::uint32_t stateValue);

    // startTypeToText：
    // - 作用：把启动类型值转换为中文文本。
    static QString startTypeToText(std::uint32_t startTypeValue);

    // errorControlToText：
    // - 作用：把错误控制值转换为中文文本。
    static QString errorControlToText(std::uint32_t errorControlValue);

    // formatWin32ErrorText：
    // - 作用：把 Win32 错误码格式化为“十进制 + 文本”。
    static QString formatWin32ErrorText(std::uint32_t win32ErrorCode);

    // trimQuotedText：
    // - 作用：去掉路径文本首尾成对双引号。
    static QString trimQuotedText(const QString& textValue);

private:
    // ========================= 顶层布局 =========================
    QVBoxLayout* m_rootLayout = nullptr; // 根布局。
    QTabWidget* m_tabWidget = nullptr;   // 子页签容器。
    KernelThreadAuditTab* m_systemThreadAuditTab = nullptr; // 系统线程一级审计页。
    QWidget* m_kswordSelfDriverPage = nullptr; // 从 KernelDock 迁移的自身驱动容器。
    QPointer<QWidget> m_kswordSelfDriverFallbackOwner; // 析构时接回自身驱动容器的所有者。
    int m_kswordSelfDriverTabIndex = -1; // 自身驱动页在 DriverDock 中的索引。

    // ========================= 页签1：驱动服务 =========================
    QWidget* m_servicePage = nullptr;                // 驱动服务页容器。
    QVBoxLayout* m_serviceLayout = nullptr;          // 驱动服务页主布局。
    QWidget* m_overviewPage = nullptr;               // 兼容旧布局状态的服务页别名容器。
    QVBoxLayout* m_overviewLayout = nullptr;         // 服务页主布局兼容指针。
    QHBoxLayout* m_overviewToolLayout = nullptr;     // 服务页工具栏布局。
    QLineEdit* m_serviceFilterEdit = nullptr;        // 服务列表过滤输入框。
    QPushButton* m_refreshServiceButton = nullptr;   // 刷新服务按钮。
    QLabel* m_overviewStatusLabel = nullptr;         // 服务页状态标签。
    QTableWidget* m_serviceTable = nullptr;          // 驱动服务表格。

    // ========================= 页签2：内核模块 =========================
    QWidget* m_kernelModulePage = nullptr;           // 内核模块页容器。
    QVBoxLayout* m_kernelModuleLayout = nullptr;     // 内核模块页主布局。
    QHBoxLayout* m_kernelModuleToolLayout = nullptr; // 内核模块工具栏布局。
    QPushButton* m_refreshModuleButton = nullptr;    // 刷新模块按钮。
    QPushButton* m_refreshModuleEvidenceButton = nullptr; // 刷新模块证据按钮。
    QLineEdit* m_moduleFilterEdit = nullptr;         // 内核模块列表过滤输入框。
    QTableWidget* m_moduleTable = nullptr;            // 已加载模块表格。
    ks::ui::StructuredFieldView* m_moduleEvidenceDetailEditor = nullptr; // 模块证据详情编辑器。
    ks::ui::ResultFilterBar* m_moduleVerdictFilterBar = nullptr;   // 内核模块判定筛选标签（带计数）。
    ks::ui::VerdictGuidanceStrip* m_moduleGuidanceStrip = nullptr; // 选中被标出模块时显示的“原因 / 建议”说明条。
    ks::ui::CollectionSummaryLine* m_moduleSummaryLine = nullptr;  // 内核模块采集摘要行，浮在模块表底部（覆盖层，本页唯一的采集状态显示）。

    // ModuleEvidenceInterruption：最近一次模块证据刷新没有正常结束的原因，摘要行据此标注“不完整”。
    enum class ModuleEvidenceInterruption : int
    {
        None = 0, // 上次刷新正常结束，或还没有刷新过。
        Failed,   // 后台采集出错，没有拿到新结果。
        Canceled  // 用户在进度行取消了本次刷新。
    };
    ModuleEvidenceInterruption m_moduleEvidenceInterruption = ModuleEvidenceInterruption::None; // 最近一次证据刷新的中断原因；新刷新开始或结果提交时复位。
    QDateTime m_moduleEvidenceSampledAt;             // 当前显示的模块证据完成采集的时间；模块列表重新枚举后清空，摘要行“采集于”使用。
    QString m_moduleEnumerationErrorText;            // 最近一次模块枚举失败的原始错误信息（含 Win32 说明）；枚举成功后清空。
    std::array<std::uint32_t, 6> m_moduleVerdictThemeColors{}; // 内核模块表上次着色用的主题颜色（ARGB），颜色未变的调色板事件据此跳过。
    bool m_hasModuleVerdictTheme = false;            // m_moduleVerdictThemeColors 是否已记录过一次着色颜色。
    std::unique_ptr<ks::ui::AsyncOperation> m_moduleEvidenceOperation; // 单个活动采集和最新待处理快照。
    bool m_moduleEvidenceQuerying = false;           // 仅为 UI 状态；实际单飞由控制器拥有。
    std::uint64_t m_moduleEvidenceQueryTicket = 0;   // 模块证据查询序号。
    std::uint64_t m_moduleSignatureQueryTicket = 0;  // 签名详情查询序号，拒绝过期回填。
    bool m_moduleDumpRunning = false;                // 模块 R0 Dump 后台任务运行标记。
    bool m_scCleanupRunning = false;                 // SCM 卸载并清理文件/服务注册后台任务标记。
    ks::ui::InlineProgressStrip* m_serviceRefreshStrip = nullptr; // 服务页工具栏下方的“正在枚举驱动服务”进度行（首次刷新时创建）。
    ks::ui::InlineProgressStrip* m_moduleEvidenceStrip = nullptr; // 内核模块页的证据采集进度行（已校验模块数 / 总数，可取消）。
    ks::ui::InlineProgressStrip* m_moduleDumpStrip = nullptr;     // 内核模块页的模块内存导出进度行（字节百分比，可取消）。

    // ========================= 页签2：驱动操作 =========================
    QWidget* m_operatePage = nullptr;                 // 操作页容器。
    QVBoxLayout* m_operateLayout = nullptr;           // 操作页主布局。
    QLineEdit* m_serviceNameEdit = nullptr;           // 服务名输入框。
    QLineEdit* m_displayNameEdit = nullptr;           // 显示名输入框。
    QLineEdit* m_binaryPathEdit = nullptr;            // 驱动路径输入框。
    QLineEdit* m_descriptionEdit = nullptr;           // 服务描述输入框。
    QComboBox* m_startTypeCombo = nullptr;            // 启动类型下拉框。
    QComboBox* m_errorControlCombo = nullptr;         // 错误控制下拉框。
    QPushButton* m_browsePathButton = nullptr;        // 浏览路径按钮。
    ks::ui::AsyncOperation* m_serviceStatusOperation = nullptr; // Replaceable status reads only.
    ks::ui::AsyncOperation* m_serviceRegistrationOperation = nullptr; // Accepted writes, never cancel on edit/hide.
    std::uint64_t m_serviceFormRevision = 0;
    bool m_serviceFormOwnsBusy = false;
    QString m_serviceFormSubmittedName;
    QString m_autoFilledServiceName;                  // 上次浏览驱动文件时按文件名自动填入的服务名；用户改过或从列表回填后不再覆盖。
    QPushButton* m_registerOrUpdateButton = nullptr;  // 注册/更新按钮。
    QPushButton* m_loadDriverButton = nullptr;        // 挂载按钮。
    QPushButton* m_unloadDriverButton = nullptr;      // 卸载按钮。
    QPushButton* m_deleteServiceButton = nullptr;     // 删除服务按钮。
    QPushButton* m_refreshStateButton = nullptr;      // 刷新状态按钮。
    CodeEditorWidget* m_operateLogOutput = nullptr;     // 操作日志输出框。

    // ========================= 页签3：调试输出 =========================
    QWidget* m_debugOutputPage = nullptr;             // 调试输出页容器。
    QVBoxLayout* m_debugOutputLayout = nullptr;       // 调试输出页主布局。
    QHBoxLayout* m_debugToolLayout = nullptr;         // 调试输出工具栏布局。
    QPushButton* m_startCaptureButton = nullptr;      // 启动捕获按钮。
    QPushButton* m_stopCaptureButton = nullptr;       // 停止捕获按钮。
    QPushButton* m_clearDebugOutputButton = nullptr;  // 清空输出按钮。
    QPushButton* m_copyDebugOutputButton = nullptr;   // 复制输出按钮。
    QLabel* m_debugCaptureStatusLabel = nullptr;      // 捕获状态标签。
    CodeEditorWidget* m_debugOutputEdit = nullptr;      // 调试输出文本框。
    std::shared_ptr<DebugOutputBuffer> m_debugOutputBuffer = std::make_shared<DebugOutputBuffer>();
    std::uint64_t m_debugOutputRenderedSequence = 0;
    bool m_debugOutputTranslationDirty = false;
    bool m_debugOutputFlushScheduled = false; // GUI-only: recovery and normal wakes share the existing 50ms timer.

    // ========================= 页签4：对象信息 =========================
    QWidget* m_objectInfoPage = nullptr;              // 对象信息页容器。
    QVBoxLayout* m_objectInfoLayout = nullptr;        // 对象信息页主布局。
    QHBoxLayout* m_objectInfoToolLayout = nullptr;    // 对象信息页工具栏布局。
    QLineEdit* m_objectDriverNameEdit = nullptr;      // \Driver\Name 输入框。
    QPushButton* m_fillObjectDriverNameButton = nullptr; // 按最近选中的驱动服务或内核模块填充名称的按钮。
    QPushButton* m_queryObjectInfoButton = nullptr;   // R0 查询按钮。
    QPushButton* m_objectEvidenceRefreshButton = nullptr; // 刷新 Driver/Integrity 证据按钮。
    QLabel* m_objectInfoStatusLabel = nullptr;        // 查询状态标签。
    ks::ui::StructuredFieldView* m_objectInfoSummaryEdit = nullptr;// DriverObject 摘要。
    QTabWidget* m_objectDetailTabWidget = nullptr;    // DriverObject 细分页签容器。
    QWidget* m_driverObjectPage = nullptr;            // DriverObject 诊断页。
    QWidget* m_deviceObjectPage = nullptr;            // DeviceObject 诊断页。
    QWidget* m_driverExtensionPage = nullptr;         // DriverExtension 诊断页。
    QWidget* m_majorFunctionPage = nullptr;           // MajorFunction 诊断页。
    QWidget* m_fastIoPage = nullptr;                  // FastIo 诊断页。
    ks::ui::StructuredFieldView* m_driverObjectPageSummaryEdit = nullptr; // DriverObject 页摘要。
    QTableWidget* m_driverObjectEvidenceTable = nullptr;      // DriverObject / DriverSection 证据表。
    QTableWidget* m_majorFunctionTable = nullptr;     // MajorFunction 表。
    QTableWidget* m_deviceObjectTable = nullptr;      // DeviceObject/AttachedDevice 表。
    QTableWidget* m_driverExtensionEvidenceTable = nullptr;   // DriverExtension / DeviceChain 证据表。
    QTableWidget* m_fastIoEvidenceTable = nullptr;             // FastIo 证据表。
    QLabel* m_driverExtensionStatusLabel = nullptr;   // DriverExtension 页状态标签。
    QLabel* m_fastIoStatusLabel = nullptr;            // FastIo 页状态标签。
    bool m_objectInfoQuerying = false;                // 查询中标记。
    std::uint64_t m_objectInfoQueryTicket = 0;        // 查询序号。

    struct DriverObjectProjectionRevision
    {
        std::uint64_t object = 0;
        std::uint64_t integrity = 0;
        std::uint64_t language = 0;
    };
    // 顺序与现有五个页面指针映射对应；只消费当前可见页，不替换原表格或其模型。
    std::array<DriverObjectProjectionRevision, 5> m_driverObjectProjectionRevisions{};
    std::uint64_t m_driverObjectEvidenceRevision = 1;
    std::uint64_t m_driverIntegrityEvidenceRevision = 1;
    std::uint64_t m_driverObjectLanguageRevision = 1;
    bool m_driverObjectEvidenceProjecting = false;
    std::array<std::uint32_t, 4> m_fastIoRiskThemeColors{};
    bool m_fastIoRiskThemeDarkMode = false;
    bool m_hasFastIoRiskTheme = false;

    // ========================= 页签5：模块 Cross-View =========================
    QWidget* m_moduleCrossViewPage = nullptr;         // 模块 Cross-View 页容器。
    QVBoxLayout* m_moduleCrossViewLayout = nullptr;   // 模块 Cross-View 主布局。
    QHBoxLayout* m_moduleCrossViewToolLayout = nullptr; // 模块 Cross-View 工具栏布局。
    QLineEdit* m_moduleCrossViewDriverNameEdit = nullptr; // 本页要对比的 \Driver\Name 输入框。
    ks::ui::NumericValueEdit* m_moduleCrossViewModuleBaseEdit = nullptr; // 本页要对比的模块基址输入框（默认十六进制，留空为 0）。
    QPushButton* m_moduleCrossViewFillFromSelectionButton = nullptr; // 从驱动列表选中项填入本页目标。
    QPushButton* m_moduleCrossViewRefreshButton = nullptr; // 刷新按钮。
    QLabel* m_moduleCrossViewStatusLabel = nullptr;    // 草稿与输入提示标签（为空时隐藏）；采集状态在页底摘要行。
    QTableWidget* m_moduleCrossViewTable = nullptr;    // 模块 Cross-View 表。

    // ========================= 页签5：驱动完整性 =========================
    QWidget* m_integrityPage = nullptr;               // 驱动完整性页容器。
    QVBoxLayout* m_integrityLayout = nullptr;         // 完整性页主布局。
    QHBoxLayout* m_integrityToolLayout = nullptr;     // 完整性页工具栏布局。
    QLineEdit* m_integrityDriverNameEdit = nullptr;   // 可选 \Driver\Name 输入框。
    ks::ui::NumericValueEdit* m_integrityModuleBaseEdit = nullptr; // 可选模块基址输入框（默认十六进制，留空为 0）。
    QPushButton* m_integrityFillFromSelectionButton = nullptr; // 从当前选择填充 DriverObject 名称。
    QPushButton* m_integrityRefreshButton = nullptr;  // 查询 DriverObject/LDR/FastIo/CPU 证据。
    QPushButton* m_integrityCpuOnlyButton = nullptr;  // 查询 CPU entry evidence。
    std::shared_ptr<DriverIntegrityVerdictState> m_integrityVerdictState; // 两页骨架控件与采集状态（筛选、说明条、摘要行、采集时间），首次建页时创建。
    QSpinBox* m_integrityMaxRowsSpin = nullptr;       // 最大返回行数。
    QLabel* m_integrityStatusLabel = nullptr;         // 草稿与输入提示标签（为空时隐藏）；采集状态在页底摘要行。
    QTableWidget* m_integrityTable = nullptr;         // 完整性证据表。
    ks::ui::StructuredFieldView* m_integrityDetailEdit = nullptr; // 完整性详情编辑器，只读展示原始 R0 明细。
    bool m_integrityQuerying = false;                 // 完整性查询中标记。
    std::uint64_t m_integrityQueryTicket = 0;         // 完整性查询序号。
    QString m_driverIntegrityResultTarget;            // 当前完整性结果对应的目标（名称/基址）；没有目标或查询失败时为空。
    DriverSelectionSource m_lastDriverSelectionSource = DriverSelectionSource::None; // 最近一次用户选择驱动的表格。

    // ========================= 页签6：已卸载驱动 =========================
    QWidget* m_unloadedPiddbPage = nullptr;           // 已卸载驱动页容器。
    QVBoxLayout* m_unloadedPiddbLayout = nullptr;     // 已卸载驱动主布局。
    QHBoxLayout* m_unloadedPiddbSourceLayout = nullptr; // 三来源单选布局。
    QHBoxLayout* m_unloadedPiddbFilterLayout = nullptr; // 字段/关键词/正则/数量布局。
    QPushButton* m_unloadedPiddbRefreshButton = nullptr; // 重新查询当前来源按钮。
    QPushButton* m_unloadedPiddbDeleteButton = nullptr; // 仅精确 PiDDB 行可用的强确认管理按钮。
    QButtonGroup* m_unloadedPiddbSourceGroup = nullptr; // 三来源互斥组。
    QRadioButton* m_unloadedPiddbMmSourceRadio = nullptr; // MmUnloadedDrivers 来源。
    QRadioButton* m_unloadedPiddbPiDdbSourceRadio = nullptr; // PiDDBCacheTable 来源。
    QRadioButton* m_unloadedPiddbCiSourceRadio = nullptr; // g_KernelHashBucketList 来源。
    QComboBox* m_unloadedPiddbFieldCombo = nullptr;   // 过滤字段下拉框。
    QLineEdit* m_unloadedPiddbFilterEdit = nullptr;   // 关键词或正则输入框。
    QCheckBox* m_unloadedPiddbRegexCheck = nullptr;   // 是否使用正则表达式。
    QLabel* m_unloadedPiddbCountLabel = nullptr;      // 当前可见行数量。
    QLabel* m_unloadedPiddbStatusLabel = nullptr;     // 当前来源查询状态。
    QTableWidget* m_unloadedPiddbTable = nullptr;     // 六列已卸载驱动表。
    ksword::ark::UnloadedDriverQueryResult m_lastUnloadedDriverResult; // 最近查询元信息。
    std::vector<ksword::ark::UnloadedDriverEntry> m_unloadedDriverCache; // 当前来源原始行。
    bool m_unloadedDriverQuerying = false;            // 后台查询中标记。
    std::uint64_t m_unloadedDriverQueryTicket = 0;    // 来源切换/查询序号。

    // ========================= 数据缓存 =========================
    // 不可变展示文本快照只在数据/语言发布时替换，后台搜索不访问 QWidget。
    std::shared_ptr<const TableFilterRows> m_serviceFilterRows;
    std::shared_ptr<const TableFilterRows> m_moduleFilterRows;
    std::shared_ptr<const TableFilterRows> m_unloadedFilterRows;
    std::shared_ptr<std::atomic_uint64_t> m_serviceFilterTicket = std::make_shared<std::atomic_uint64_t>(0);
    std::shared_ptr<std::atomic_uint64_t> m_moduleFilterTicket = std::make_shared<std::atomic_uint64_t>(0);
    std::shared_ptr<std::atomic_uint64_t> m_unloadedFilterTicket = std::make_shared<std::atomic_uint64_t>(0);
    int m_visibleServiceCount = 0;
    int m_visibleModuleCount = 0;
    bool m_serviceEnumerationFailed = false;
    bool m_moduleEnumerationFailed = false;
    QPersistentModelIndex m_moduleFilterRestoreIndex;
    bool m_selectFirstFilteredModule = false;
    std::vector<DriverServiceRecord> m_driverServiceCache;      // 驱动服务缓存。
    std::vector<LoadedKernelModuleRecord> m_loadedModuleCache;  // 已加载模块缓存。
    std::vector<LoadedModuleEvidenceRecord> m_loadedModuleEvidenceCache; // 模块证据缓存。
    ksword::ark::DriverObjectQueryResult m_lastDriverObjectQueryResult; // 最近一次 DriverObject 查询结果缓存。
    std::vector<ksword::ark::DriverIntegrityEvidenceEntry> m_driverIntegrityCache; // 驱动完整性证据缓存。
    ksword::ark::DriverIntegrityResult m_lastDriverIntegrityResult; // 最近一次完整性查询元信息。
    bool m_hasDriverObjectQueryResult = false;          // 是否已有 DriverObject 查询结果可回填。
    bool m_initialRefreshDone = false;                          // 首次显示时是否已完成首轮刷新。

    // ========================= 调试捕获线程状态 =========================
    std::shared_ptr<ks::ui::AsyncUiDispatcher> m_debugCaptureDispatcher;
    std::shared_ptr<DebugCaptureSession> m_debugCaptureSession; // STOP 和句柄关闭完成前不替换。
};
