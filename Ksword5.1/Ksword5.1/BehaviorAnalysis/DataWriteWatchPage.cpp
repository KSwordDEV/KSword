#include "../Framework.h"
#include "DataWriteWatchPage.h"
#include "CaptureExecutionBinding.h"
#include "RuleConditionEditor.h"
#include "NativeStopMemoryArchive.h"
#include "ProcessGroupMemoryPane.h"
#include "PrivateAddressWatchFields.h"
#include "PrivateExecutionRangePane.h"
#include "PrivateExecutionCandidatesPane.h"
#include "NativeSessionApiPane.h"
#include "ApiTransferPresentation.h"
#include "NativeExecutionPresentation.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"

#include "../../../KswordCLI/BehaviorAnalysis/Control/OwnedDataWatchSession.h"
#include "../../../KswordCLI/BehaviorAnalysis/Control/OwnedExecutionGroup.h" // 浮动动作复用原owner的完整停点及绑定匹配。
#include "../../../KswordCLI/BehaviorAnalysis/Project/CooperativeApiCapture.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectApiCheckpoint.h"
#include "../Framework/BackgroundTaskRegistry.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/AsyncCleanupRegistry.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ThemedMessageBox.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QComboBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QGroupBox>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QPointer>
#include <QSignalBlocker>
#include <QStandardItemModel>
#include <QStringList>
#include <QThreadPool>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <limits>
#include <optional>
#include <utility>

namespace ks::behavior_analysis
{
namespace
{
    namespace native = ks::cli::behavior_analysis::control;
    namespace rules = Ksword::BehaviorAnalysis::Rules;
    using ks::i18n::sourceText;
    using ks::ui::StatusRole;

    enum class Action { Start, Query, Continue, Step, CancelStep, Close, ReadMemory, SaveMemory, DumpMemory, SaveExecution, FollowExecution, FollowImageExecution, AddRange, CaptureApi, Pause, ReadCandidates };

    // 将当前控制状态和同轮判断核对后，决定是否展示真实可继续的写入停点。
    bool IsHeldWrite(const native::NativeControlResult& control, const native::DataWatchConditionReport& condition,
        bool hasCondition)
    {
        // 恢复失败即使仍携带原停止责任，也不能重新开放继续、步进或内存读取。
        if (control.status != native::NativeControlStatus::Held ||
            (condition.last && condition.last->failureStage) || !native::DataWatchHeldStop(control))
        {
            return false;
        }
        const auto& decision = condition.last; // 旧判断不能授予新事件继续资格。
        return native::IsDataWatchStepStop(control) || control.stopReason == native::NativeStopReason::ManualPause ||
            !hasCondition || (control.responsibility && decision &&
            control.group && decision->event == control.responsibility->event &&
            decision->groupId == control.responsibility->groupId &&
            decision->groupId == control.group->groupId &&
            decision->stateRevision == control.group->stateRevision &&
            decision->evaluation.truth == rules::Truth::True &&
            decision->evaluation.fault == rules::EvaluationFault::None);
    }

    // 将原owner冻结的有限写入字节投影为可读十六进制，不读取目标内存。
    QString FormatImageWriteBytes(const std::vector<std::uint8_t>& bytes)
    {
        QString formatted; // 保存同一观察快照中的字节文本。
        for (const auto byte : bytes) // 当前快照中的一个字节，不触发目标读取。
        {
            if (!formatted.isEmpty()) formatted += QLatin1Char(' ');
            formatted += QStringLiteral("%1").arg(static_cast<unsigned int>(byte), 2, 16, QLatin1Char('0')).toUpper();
        }
        return formatted.isEmpty() ? sourceText(QStringLiteral("无字节")) : formatted;
    }

    // 输入待展示的原停点副本，向同一规范文档追加登记来源；空值或强实例不符均保持未知。
    void AppendThreadEnrollment(ks::ui::FieldDocument& document, const native::NativeControlResult* state)
    {
        const native::NativeThreadEnrollment* enrollment = nullptr; // 只指向该副本已冻结的原owner线程账。
        if (state && state->pending && state->responsibility &&
            state->pending->event == state->responsibility->event && state->threadEnrollment)
        {
            const auto thread = std::find_if(state->frozenThreads.begin(), state->frozenThreads.end(), [&](const auto& member)
            {
                return member.identity == state->responsibility->actualEventThread &&
                    member.tid == state->pending->tid && member.creationTime;
            }); // 同时核对事件责任、进程/线程实例、TID与创建FILETIME，不按TID单独认领。
            const auto& source = *state->threadEnrollment; // 不借当前绑定数量或dataChange填旧停点。
            if (thread != state->frozenThreads.end() && source.thread.identity == thread->identity &&
                source.thread.tid == thread->tid && source.thread.creationTime == thread->creationTime)
            {
                enrollment = &source;
            }
        }
        document.field(QStringLiteral("线程登记来源"), enrollment
                ? QStringLiteral("原所有者同次事件线程账") : QStringLiteral("未知"), true)
            .field(QStringLiteral("登记时已有停点数"), enrollment
                ? QString::number(enrollment->enrolledAfterStop) : sourceText(QStringLiteral("未知")))
            .field(QStringLiteral("事件时已登记线程数"), enrollment
                ? QString::number(enrollment->enrolledThreads) : sourceText(QStringLiteral("未知")));
        if (enrollment)
        {
            // 来源坐标随原文档参与搜索、复制和导出；0是已知值，不使用真假转换过滤。
            document.field(QStringLiteral("登记来源进程实例 ID"), QString::fromStdString(enrollment->thread.identity.processInstanceId))
                .field(QStringLiteral("登记来源线程实例 ID"), QString::fromStdString(enrollment->thread.identity.threadId))
                .field(QStringLiteral("命中线程 TID"), QString::number(enrollment->thread.tid))
                .field(QStringLiteral("线程创建 FILETIME"), QString::number(enrollment->thread.creationTime))
                .field(QStringLiteral("登记来源事件序号"), QString::number(state->pending->event.serial))
                .field(QStringLiteral("登记来源停点 ID"), QString::fromStdString(state->responsibility->stopId));
        }
    }

    // 将控制状态与同一回合的条件回执一起交回 UI。
    struct WatchResult
    {
        native::NativeControlResult control; // 停点、清退和过程身份。
        native::DataWatchConditionReport condition; // 最近一次求值与本轮计数。
        ProcessGroupSessionSnapshot memory; // 原session同回合的内存及独立归档投影。
        NativeExecutionArchiveView execution; // raw-native独立流回执与去重结果。
        std::shared_ptr<const Ksword::BehaviorAnalysis::NativeBoundApiResult> api; // 原writer同采样API采集回执。
        std::shared_ptr<const Ksword::BehaviorAnalysis::ProjectApiCheckpoint> apiCheckpoint; // 同一writer已提交的最新水位。
        std::shared_ptr<const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt> apiRules; // 同一已提交前缀的规则回执。
        std::shared_ptr<const Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt> apiTransfers; // 同一已提交前缀的转移快照。
        std::shared_ptr<const NativeExecutionCandidatesResult> candidates; // 同document只读候选及原请求身份。
        std::wstring conditionSource; // 原会话实际采用的冻结条件，含项目定义继承值。
        std::optional<native::SuspendedImageLaunchReceipt> launch; // 启动核心实际里程碑，与API进度分开。
        native::OwnerIdentity identity; // 已有session.Identity的同worker纯值，首次停点前也可识别会话。
        bool exceptionReady = false; // 异常归档独立完成条件，不修改原生clean。
        bool exceptionDrained = false; // 最后回读的真实pending为空；健康活动队列非空仍继续普通轮询。
    };

    // 页面与收尾任务短时共享同一个会话，原生调试事件始终归该会话所有。
    struct SessionOwner : std::enable_shared_from_this<SessionOwner>
    {
        std::mutex access; // 关闭页面时仍可能有一个在途工作，必须先等其返回。
        native::OwnedDataWatchSession session; // 只由工作线程调用四个控制入口。
        NativeStopMemoryArchive memory; // 原worker独占项目写租约，Start前登记sample。
        std::wstring conditionSource; // worker保存实际条件，不读取以后编辑的UI草稿。
        bool retired = false; // 清退先到时，尚未执行的启动请求不得再创建进程。
        std::atomic_bool cleanupStarted = false; // 页面销毁和程序退出只启动同一轮清退。
        std::atomic_bool apiCancel = false; // 关闭请求立即取消在途API，原调试Close仍等同worker返回。
        // 只存不可变启动值；GUI不用等待持有access锁的采集worker，也不查询原生owner。
        std::atomic<std::shared_ptr<const Ksword::BehaviorAnalysis::NativeBoundApiProgress>> apiStartup;
        std::shared_ptr<const Ksword::BehaviorAnalysis::ProjectApiCheckpoint> apiCheckpoint; // 当前请求同writer发布的水位。
        std::shared_ptr<const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt> apiRules; // 当前请求同writer发布的规则值。
        std::shared_ptr<const Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt> apiTransfers; // 当前请求同writer发布的转移值。
        std::shared_ptr<ks::ui::AsyncCleanupRegistry::Lease> lease; // 正常退出等待原owner真正clean。
        std::shared_ptr<SessionOwner> cleanupHold; // 页面销毁后失败仍保留原对象，由原退出登记显式重试。

        // 新会话先登记退出责任，弱引用回调不形成lease到owner的引用环。
        static std::shared_ptr<SessionOwner> Create()
        {
            auto owner = std::make_shared<SessionOwner>(); // 原session只由本端异步控制访问。
            const std::weak_ptr<SessionOwner> weak = owner;
            owner->lease = ks::ui::AsyncCleanupRegistry::global().acquire([weak] {
                if (const auto held = weak.lock())
                {
                    held->Cleanup();
                }
            });
            return owner->lease ? owner : nullptr;
        }

        // 请求后台结算；未clean持续保留同一个session和项目，不能一次Close后丢弃责任。
        void Cleanup()
        {
            if (cleanupStarted.exchange(true))
            {
                return;
            }
            apiCancel.store(true); // 不等access锁，先让正在持锁采集的原worker开始API排空。
            cleanupHold = shared_from_this(); // 失败返回不会析构原writer；成功时在原worker清除此保活。
            try
            {
                QThreadPool::globalInstance()->start([owner = shared_from_this()] {
                    std::unique_lock lock(owner->access); // 等待原唯一在途读取/保存/控制回合。
                    owner->retired = true;
                    std::condition_variable retry; // 有界等待避免清退未决时忙循环。
                    bool retryException = true; // 每次显式Cleanup仅允许一次失败事务恢复，不在ClosePending循环重试。
                    for (;;)
                    {
                        try
                        {
                            (void)owner->memory.DrainExceptions(owner->session, std::exchange(retryException, false));
                            const auto result = owner->session.Close(); // 不创建第二owner或继续票据。
                            const bool archiveReady = owner->memory.DrainExceptions(owner->session, false,
                                result.clean && !result.attached); // Close产生的继续回执排空，实际clean才标记retired。
                            if (result.clean && !result.attached && archiveReady && owner->memory.ExceptionsComplete())
                            {
                                owner->memory.CloseProject(); // 正常退出租约晚于项目租约释放。
                                owner->lease.reset();
                                owner->cleanupHold.reset(); // 当前闭包仍持强引用，先释放原writer再解除保活。
                                return;
                            }
                            if (!archiveReady || result.status == native::NativeControlStatus::RecoveryRequired)
                            {
                                owner->cleanupStarted.store(false); // 失败结束本轮，不无限等；原退出登记可显式再调用Cleanup。
                                return;
                            }
                        }
                        catch (...)
                        {
                            owner->cleanupStarted.store(false); // 原对象及writer保持，显式重试而非异常后无限循环。
                            return;
                        }
                        retry.wait_for(lock, std::chrono::milliseconds(250));
                    }
                });
            }
            catch (...)
            {
                cleanupStarted.store(false); // worker未接纳时保留原对象和退出登记，允许显式再次清退。
            }
        }
    };

    class DataWriteWatchPage final : public QWidget
    {
    public:
        // 父页提供内容边界，参数正文、固定动作和字段结果复用共享组件。
        explicit DataWriteWatchPage(QWidget* parent, std::shared_ptr<DataWatchToolbarPort> toolbar,
            ks::ui::ParameterWorkspace* sharedWorkspace = nullptr);
        // 阻断回投并将可能仍活跃的调试会话交给后台关闭。
        ~DataWriteWatchPage() override;

    private:
        // 动作提交时冻结参数和停点令牌，完成回调只接收值回执。
        void submit(Action action, std::optional<native::NativeControlResult> selectedStop = {},
            std::optional<native::NativeStepMode> selectedMode = {}, std::optional<ProcessGroupRequest> memory = {},
            std::optional<std::pair<std::uint64_t, std::uint64_t>> range = {},
            std::optional<Ksword::BehaviorAnalysis::NativeBoundApiRequest> api = {},
            std::optional<NativeExecutionCandidatesRequest> candidates = {}, std::uint64_t imageEntry = 0);
        // 以真实清退状态控制重试与下一次启动，并更新唯一的字段投影。
        void apply(const WatchResult& receipt, Action action);
        void refresh(); // 按当前语言、草稿与回执更新文本和操作资格。
        QStringList targetDraft() const; // 只读原目标控件文本及模式，完整保护尚未完成的输入。
        bool prepareExecutionSite(const Ksword::Evidence::NativeExecutionSiteDraft& draft,
            const QString& projectPath); // 校验纯值后原位载入，不查询目标、不执行启动。
        void changeEvent(QEvent* event) override; // 语言变更时重译，保留输入和停点身份。

        QGroupBox* m_target = nullptr; // 本端目标及关注范围参数。
        QLabel* m_imageLabel = nullptr; // 标签与路径字段配对。
        QLabel* m_exportLabel = nullptr; // 标签与导出名字段配对。
        QLabel* m_widthLabel = nullptr; // 标签与宽度字段配对。
        QLabel* m_conditionLabel = nullptr; // 标签与条件草稿配对。
        QLineEdit* m_image = nullptr; // 候选自有 EXE 的草稿路径。
        QLineEdit* m_export = nullptr; // 目标声明的可写数据导出名。
        QComboBox* m_width = nullptr; // 硬件关注宽度，单位为字节。
        QComboBox* m_siteKind = nullptr; // 直接映像数据或指针导出的私有区间。
        QLabel* m_siteKindLabel = nullptr; // 绑定方式参数标签。
        PrivateAddressWatchFields* m_privateFields = nullptr; // 已有进程实例与单地址草稿。
        PrivateAddressWatchTarget m_runPrivate; // 本次已提交目标，独立于参数编辑。
        RuleConditionEditor* m_condition = nullptr; // 原条件草稿增加展开编辑，运行中仍可准备下次输入。
        QLabel* m_conditionError = nullptr; // 独立于当前会话与历史回执的草稿校验结果。
        QPushButton* m_browse = nullptr; // 选择本地程序。
        QPushButton* m_start = nullptr; // 显式启动本轮合作程序。
        QPushButton* m_continue = nullptr; // 仅继续回执代表的当前停点。
        QPushButton* m_pause = nullptr; // 在已有调试附加内主动下断，由原owner发布真实停止。
        QComboBox* m_stepMode = nullptr; // 明确选择机器指令步入、越过调用或跳出可信帧。
        QLabel* m_stepLabel = nullptr; // 参数区的模式标签，保持动作栏紧凑。
        QPushButton* m_step = nullptr; // 对点击时的确切事件线程执行所选步进。
        QPushButton* m_cancelStep = nullptr; // 请求中止当前步进，等待原生停点回执。
        QPushButton* m_followExecution = nullptr; // 同址私有写转执行，仅变更DR0类型，不自动继续。
        QLineEdit* m_imageEntry = nullptr; // 精确映像入口草稿，不由原写页起点自动填充。
        QLabel* m_imageEntryLabel = nullptr; // 可见入口标签，关联输入的键盘焦点。
        QPushButton* m_followImageExecution = nullptr; // 原Held转换动作，不消费继续票据。
        CaptureExecutionBinding* m_captureBinding = nullptr; // 原采集owner绑定分区，不创建独立调试会话。
        QPushButton* m_close = nullptr; // 请求同一所有者复原并脱离。
        QLabel* m_status = nullptr; // 可读的实际会话状态。
        ks::ui::StructuredFieldView* m_fields = nullptr; // 提供复制、导出的规范字段源。
        ProcessGroupMemoryPane* m_memoryPane = nullptr; // 范围草稿显式读取，复用共享参数分区。
        PrivateExecutionRangePane* m_rangePane = nullptr; // 当前NX停点下显式追加范围的独立草稿。
        PrivateExecutionCandidatesPane* m_candidatesPane = nullptr; // 原API实际范围只读目录，选择仅载入原草稿。
        std::shared_ptr<const NativeExecutionCandidatesResult> m_candidatesShown; // 原worker发布的候选来源，不由参数改写。
        NativeSessionApiPane* m_apiPane = nullptr; // 原采样内的明确API来源实例及有限采集草稿。
        QPushButton* m_captureApi = nullptr; // 固定动作栏发起一次已确认API采集，不新增worker。
        QPushButton* m_stopApi = nullptr;
        bool m_apiCapturing = false; // GUI只读取本次受理/结束状态，不访问worker的receipt。
        std::shared_ptr<const Ksword::BehaviorAnalysis::NativeBoundApiResult> m_apiShown; // 原worker完整纯值结果。
        std::shared_ptr<const Ksword::BehaviorAnalysis::NativeBoundApiProgress> m_apiStartupShown; // 当前在途请求的阶段。
        std::shared_ptr<const Ksword::BehaviorAnalysis::ProjectApiCheckpoint> m_apiCheckpointShown; // 当前显示的已提交水位。
        std::shared_ptr<const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt> m_apiRulesShown; // 当前显示的规则回执。
        std::shared_ptr<const Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt> m_apiTransfersShown; // 当前显示的转移快照。
        ProcessGroupSessionSnapshot m_memoryShown; // 旧结果不由新地址草稿或后续停点改写。
        NativeExecutionArchiveView m_executionShown; // 执行观测归档结果，独立于raw-memory。
        QPushButton* m_saveExecution = nullptr; // 只对真实可提取执行事件显式保存。
        ks::ui::AsyncOperation* m_work = nullptr; // 一次最多一个控制命令或查询在途。
        QTimer* m_poll = nullptr; // 在活会话内回读状态，空闲时停止。
        bool m_exceptionRetryRequested = false; // 用户Close冻结的一次恢复资格，内部关闭轮询不能重新产生。
        std::shared_ptr<SessionOwner> m_owner; // 未确认清退前不会替换实际所有者。
        native::NativeControlResult m_result; // GUI 已收到的最后一个值回执。
        native::OwnerIdentity m_sessionIdentity; // 与m_result同回合发布的已有身份，不访问worker中的owner。
        native::DataWatchConditionReport m_conditionReport; // 与 m_result 来自同一工作回合。
        native::DataWatchConditionPreparation m_conditionFailure; // 新草稿的校验失败及字节位置。
        std::optional<native::NativeControlResult> m_lastStop; // 继续或清退后保留最近一次命中的冻结身份。
        std::optional<native::NativeControlResult> m_lastImageWriteStop; // 映像写事务独立于后来的执行命中保留。
        std::optional<Action> m_queuedAction; // 查询进行中，最多接收一个显式动作。
        std::optional<native::NativeControlResult> m_queuedStop; // 保存排队时用户看到的停止组及修订。
        std::optional<native::NativeStepMode> m_queuedMode; // 查询在途时冻结点击选择的步进模式。
        QString m_runImage; // 已执行请求对应的路径，独立于下一次草稿。
        QString m_runExport; // 已执行请求对应的导出名。
        QString m_runCondition; // 已执行请求对应的条件原文。
        QString m_definitionDraft; // 从定义页带入的ID，手工改模块或位置后清除。
        QString m_runDefinition; // 本次实际启动的定义ID，独立于后续草稿。
        std::uint32_t m_runWidth = 0; // 已执行请求对应的字节宽度，修改草稿时保持原值。
        bool m_runIndirect = false; // 已执行绑定方式，不由下一轮草稿改写。
        bool m_runExecution = false; // 第三种模式明确选择私有执行，不借零宽度推断模式。
        bool m_runImageWrite = false; // 本轮映像写请求身份，不由零宽度或页数猜测执行类型。
        bool m_runImageAttachment = false; // 已有实例普通模块断点，不启动合作程序。
        bool m_runSuspendedImage = false; // 普通EXE挂起创建，首次Resume前由原owner武装入口。
        std::optional<native::SuspendedImageLaunchReceipt> m_launchShown; // 原worker返回的实际启动回执。
        std::optional<std::uint32_t> m_runImageRva; // 非空表示本次模块RVA，空时使用精确PE导出。
        bool m_registered = false; // 共享后台登记是否成功。
        bool m_mutating = false; // 仅显式控制命令在途时禁用动作，状态查询仍允许记录点击。
        bool m_closing = false; // 已请求清退，防止在清退中继续旧停点。
        bool m_failed = false; // 异步任务本身失败时保留上次已知原生状态。
        std::shared_ptr<DataWatchToolbarPort> m_toolbar; // 工具条仅观察本页已有状态并转交显式动作。
        QStringList m_emptyTargetDraft; // 构造结束时的原始目标输入，用于拒绝覆盖完整或部分草稿。
        bool m_loadingExecutionDraft = false; // 原控件逐字段载入期间只在末尾发布一次一致状态。
    };

    // 构建单个图标动作，辅助技术名称和悬停文案由 refresh 按语言写入。
    QPushButton* IconAction(QWidget* parent, const char* name, const char* icon)
    {
        auto* button = new QPushButton(parent); // 普通状态和键盘焦点使用应用标准主题。
        button->setObjectName(QString::fromLatin1(name));
        KswordTheme::ApplyStandardIconButtonMetrics(button);
        ks::ui::SetThemeButtonIcon(button, QIcon(QString::fromLatin1(icon)));
        return button;
    }

    DataWriteWatchPage::DataWriteWatchPage(QWidget* parent, std::shared_ptr<DataWatchToolbarPort> toolbar,
        ks::ui::ParameterWorkspace* sharedWorkspace)
        : QWidget(parent), m_toolbar(std::move(toolbar))
    {
        auto* root = new QVBoxLayout(this); // 外层行为分析页负责整体留白。
        root->setContentsMargins(0, 0, 0, 0);
        root->setSpacing(6);
        auto* workspace = sharedWorkspace ? sharedWorkspace : new ks::ui::ParameterWorkspace(this, 420);
        auto* results = sharedWorkspace ? root : workspace->results(); // 同一规范文档归属当前状态区。
        if (!sharedWorkspace)
        {
            root->addWidget(workspace); // 独立入口仍使用原骨架，统一入口不套第二个滚动工作区。
        }
        m_target = new QGroupBox(workspace);
        auto* form = new QFormLayout(m_target); // 窄栏标签可下折，输入框不挤出视口。
        form->setRowWrapPolicy(QFormLayout::WrapLongRows);
        form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
        form->setLabelAlignment(Qt::AlignVCenter | Qt::AlignLeft);

        // 输入只提交草稿。文件选择器和直接输入均经同一后端准入。
        m_image = new QLineEdit(m_target);
        m_image->setObjectName(QStringLiteral("behavior_analysis_watch_image"));
        m_export = new QLineEdit(m_target);
        m_export->setObjectName(QStringLiteral("behavior_analysis_watch_export"));
        m_export->setMaxLength(255);
        m_width = new QComboBox(m_target);
        m_width->setObjectName(QStringLiteral("behavior_analysis_watch_width"));
        for (const unsigned bytes : {1u, 2u, 4u, 8u}) // AMD64 原生支持的四个宽度。
        {
            m_width->addItem(QString::number(bytes), bytes);
        }
        m_width->setCurrentIndex(2);
        m_condition = new RuleConditionEditor(m_target);
        m_condition->setObjectName(QStringLiteral("behavior_analysis_watch_condition"));
        m_conditionError = new QLabel(m_target);
        m_conditionError->setWordWrap(true);
        m_conditionError->setTextFormat(Qt::PlainText);
        ks::ui::ApplyStatusRole(m_conditionError, StatusRole::Error);
        m_imageLabel = new QLabel(m_target);
        m_exportLabel = new QLabel(m_target);
        m_widthLabel = new QLabel(m_target);
        m_conditionLabel = new QLabel(m_target);
        m_imageLabel->setBuddy(m_image);
        m_exportLabel->setBuddy(m_export);
        m_widthLabel->setBuddy(m_width);
        m_conditionLabel->setBuddy(m_condition);
        form->addRow(m_imageLabel, m_image);
        form->addRow(m_exportLabel, m_export);
        form->addRow(m_widthLabel, m_width);
        m_siteKind = new QComboBox(m_target);
        m_siteKind->setObjectName(QStringLiteral("behavior_analysis_watch_site_kind"));
        m_siteKind->addItem(QString(), 0);
        m_siteKind->addItem(QString(), 1);
        m_siteKind->addItem(QString(), 2); // 执行模式沿用原参数区和唯一会话。
        m_siteKind->addItem(QString(), 3); // 已有进程私有地址写关注。
        m_siteKind->addItem(QString(), 4); // 已有进程私有地址执行关注。
        m_siteKind->addItem(QString(), 5); // 已有进程的整页NX执行关注，沿用同一个owner。
        m_siteKind->addItem(QString(), 6); // 已有进程普通模块的精确PE导出执行关注。
        m_siteKind->addItem(QString(), 7); // 已有进程普通模块的非零RVA执行关注。
        m_siteKind->addItem(QString(), 8); // 普通EXE无需合作标记，RVA留空默认PE入口。
        m_siteKind->addItem(QString(), 9); // 映像页写前监控沿原实例、地址及页数入口。
        m_siteKind->setCurrentIndex(m_siteKind->findData(8));
        m_siteKindLabel = new QLabel(m_target);
        m_siteKindLabel->setBuddy(m_siteKind);
        form->insertRow(0, m_siteKindLabel, m_siteKind); // 先选对象来源，再填写对应实例或导出。
        m_privateFields = new PrivateAddressWatchFields(m_target);
        m_privateFields->changed = [this]
        {
            if (!m_loadingExecutionDraft)
            {
                refresh();
            }
        };
        form->insertRow(1, m_privateFields);
        form->addRow(m_conditionLabel, m_condition);
        form->addRow(m_conditionError);
        // 步进模式属于显式控制参数；改变选项本身不会放行线程。
        m_stepMode = new QComboBox(m_target);
        m_stepMode->setObjectName(QStringLiteral("behavior_analysis_watch_step_mode"));
        for (const auto mode : {native::NativeStepMode::Into, native::NativeStepMode::OverCall, native::NativeStepMode::Out})
        {
            m_stepMode->addItem(QString(), static_cast<int>(mode));
        }
        m_stepLabel = new QLabel(m_target);
        m_stepLabel->setBuddy(m_stepMode);
        form->addRow(m_stepLabel, m_stepMode);
        // 映像入口只保存用户草稿；编辑不改变当前绑定，也不放行目标。
        m_imageEntry = new QLineEdit(m_target);
        m_imageEntry->setObjectName(QStringLiteral("behavior_analysis_watch_image_entry"));
        m_imageEntry->setMaxLength(18);
        m_imageEntryLabel = new QLabel(m_target);
        m_imageEntryLabel->setBuddy(m_imageEntry);
        form->addRow(m_imageEntryLabel, m_imageEntry);
        ks::ui::StyleParameterSection(m_target);
        workspace->parameters()->addWidget(m_target);
        m_rangePane = new PrivateExecutionRangePane(workspace);
        workspace->parameters()->addWidget(m_rangePane);
        m_rangePane->addRange = [this](std::uint64_t base, std::uint64_t bytes) {
            if (m_owner && !m_work->isBusy() && !m_mutating && !m_closing)
            {
                // 点击时冻结原停止快照及新范围，不排队后再读取输入框。
                submit(Action::AddRange, m_result, {}, {}, std::pair{base, bytes});
            }
        };
        m_memoryPane = new ProcessGroupMemoryPane(workspace, true);
        workspace->parameters()->addWidget(m_memoryPane);
        m_apiPane = new NativeSessionApiPane(workspace);
        workspace->parameters()->addWidget(m_apiPane);
        m_candidatesPane = new PrivateExecutionCandidatesPane(workspace);
        workspace->parameters()->addWidget(m_candidatesPane);
        m_candidatesPane->requestRead = [this](const NativeExecutionCandidatesRequest& request) {
            if (!m_owner || m_work->isBusy() || m_mutating || m_closing || m_failed)
            {
                m_candidatesPane->ReadNotQueued(request.serial);
                return;
            }
            // 请求已由目录冻结，只交给原worker，不重新读取参数或打开另一个项目。
            submit(Action::ReadCandidates, m_result, {}, {}, {}, {}, request);
        };
        m_candidatesPane->draftReady = [this](const auto& draft, const QString& origin) {
            const auto owner = m_owner; // 确认替换期间必须仍是同一个原生owner及其项目采样。
            const auto directory = m_memoryShown.projectDirectory;
            const QPointer<DataWriteWatchPage> alive(this); // 模态确认期间页面可销毁。
            const auto current = [alive, owner, directory, draft] {
                return alive && owner && owner == alive->m_owner && !alive->m_work->isBusy() &&
                    !alive->m_mutating && !alive->m_closing && !alive->m_failed &&
                    directory == alive->m_memoryShown.projectDirectory && draft.sampleId == alive->m_memoryShown.sampleId &&
                    draft.targetPid == alive->m_result.pid && draft.targetCreationFileTime == alive->m_result.processCreationTime &&
                    alive->m_result.breakpoint && alive->m_result.breakpoint->rangeBytes &&
                    native::DataWatchHeldStop(alive->m_result) && alive->m_candidatesShown &&
                    alive->m_candidatesShown->page && draft.projectId == alive->m_candidatesShown->page->scope.projectId;
            };
            if (current())
            {
                // 仅替换明确草稿；追加仍由用户点击原AddRange按钮，冻结当时的真实停止令牌。
                m_rangePane->SetDraft(draft.address, draft.bytes, origin, current);
            }
        };
        m_memoryPane->execute = [this](bool save) {
            if (!m_owner || m_work->isBusy() || m_mutating || m_closing)
            {
                return; // 不排队重读控件，用户可在当前回合结束后显式重试。
            }
            ProcessGroupRequest request; // 保存点击时的原capture或读取时的完整stop和范围。
            if (save)
            {
                request.memoryToSave = m_memoryShown.memory;
            }
            else if (!m_memoryPane->PrepareNative(m_result, request))
            {
                return;
            }
            submit(save ? Action::SaveMemory : Action::ReadMemory, m_result, {}, std::move(request));
        };

        // 动作固定在参数区底部。回执独占结果区的伸缩空间。
        auto* footer = workspace->actions()->parentWidget(); // 共享动作行的实际宿主。
        auto* controls = new QWidget(footer); // 固定动作支持窄窗换行，不让普通按钮挤出参数栏。
        auto* actionFlow = new ks::ui::FlowLayout(controls, 0, 8, 8);
        workspace->actions()->addWidget(controls);
        m_browse = IconAction(footer, "behavior_analysis_watch_browse", ":/Icon/process_open_folder.svg");
        m_start = IconAction(footer, "behavior_analysis_watch_start", ":/Icon/process_start.svg");
        m_continue = IconAction(footer, "behavior_analysis_watch_continue", ":/Icon/process_resume.svg");
        m_pause = IconAction(footer, "behavior_analysis_watch_pause", ":/Icon/process_suspend.svg");
        m_step = IconAction(footer, "behavior_analysis_watch_step", ":/Icon/behavior_analysis_step.svg");
        m_cancelStep = IconAction(footer, "behavior_analysis_watch_cancel_step", ":/Icon/behavior_analysis_cancel_step.svg");
        m_followExecution = IconAction(footer, "behavior_analysis_watch_follow_execution", ":/Icon/desktop_switch.svg");
        m_followImageExecution = IconAction(footer, "behavior_analysis_watch_follow_image_execution", ":/Icon/behavior_analysis_step.svg");
        m_close = IconAction(footer, "behavior_analysis_watch_close", ":/Icon/process_stop.svg");
        ks::ui::ApplyFlatButtonTheme(m_start, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        for (auto* button : {m_browse, m_start, m_followExecution, m_followImageExecution, m_pause, m_continue, m_step, m_cancelStep, m_close})
        {
            actionFlow->addWidget(button);
        }
        // 保存动作先有已有正文；悬停释义、归档资格及原owner链路均沿用下方接线。
        m_saveExecution = new QPushButton(sourceText(QStringLiteral("保存原生停点证据")), footer);
        ks::i18n::LanguageManager::instance().bindToolTip(m_saveExecution, {}, QStringLiteral("保存真实执行观测或映像页写前/写后事务到原项目 raw-native；普通数据写停点不保存。"));
        m_saveExecution->setObjectName(QStringLiteral("behavior_analysis_watch_save_execution"));
        actionFlow->addWidget(m_saveExecution);
        m_captureApi = IconAction(footer, "behavior_analysis_watch_capture_api", ":/Icon/process_start.svg");
        actionFlow->addWidget(m_captureApi);
        m_stopApi = new QPushButton(sourceText(QStringLiteral("停止同采样 API")), footer);
        ks::i18n::LanguageManager::instance().bindToolTip(m_stopApi, {}, QStringLiteral("停止 API 采集并排空原管道，保留原调试会话。"));
        m_stopApi->setObjectName(QStringLiteral("behavior_analysis_watch_api_stop"));
        actionFlow->addWidget(m_stopApi);
        connect(m_stopApi, &QPushButton::clicked, this, [this] {
            if (m_apiCapturing && m_owner) m_owner->apiCancel.store(true);
        });
        connect(m_captureApi, &QPushButton::clicked, this, [this] {
            if (!m_captureApi->isEnabled())
            {
                return;
            }
            const auto owner = m_owner; // 模态确认前冻结本轮会话，不采纳之后替换的owner。
            const auto sample = m_memoryShown.sampleId; // API只能写本轮已登记采样。
            const auto pid = m_result.pid;
            const auto creation = m_result.processCreationTime;
            Ksword::BehaviorAnalysis::NativeBoundApiRequest request; // 由小参数分区冻结API来源。
            const QPointer<DataWriteWatchPage> alive(this); // 确认期间页面销毁后不再访问控件。
            if (!m_apiPane->Prepare({pid, creation, m_result.attached}, request) || !m_apiPane->Confirm(request))
            {
                return;
            }
            if (!alive || owner != m_owner || sample != m_memoryShown.sampleId || pid != m_result.pid ||
                creation != m_result.processCreationTime || !m_captureApi->isEnabled() || m_work->isBusy())
            {
                return; // 确认仅适用于原会话和原sample，不能跨越重启或清退。
            }
            submit(Action::CaptureApi, m_result, {}, {}, {}, request);
        });
        m_captureBinding = new CaptureExecutionBinding(workspace, actionFlow, m_toolbar, [this] { refresh(); });
        workspace->parameters()->addWidget(m_captureBinding);
        m_memoryPane->MoveExecutionActions(actionFlow);
        ks::ui::NormalizeToolbarLayout(actionFlow);
        ks::ui::NormalizeToolbarRow(workspace->actions());
        m_status = new QLabel(workspace);
        m_status->setObjectName(QStringLiteral("behavior_analysis_watch_status"));
        m_status->setWordWrap(true);
        m_status->setTextFormat(Qt::PlainText);
        results->addWidget(m_status);
        m_fields = new ks::ui::StructuredFieldView(workspace);
        m_fields->setObjectName(QStringLiteral("behavior_analysis_watch_receipt"));
        m_fields->setValueModelProjection();
        m_fields->setHiddenProjectionDeferred();
        results->addWidget(m_fields, 1);
        if (!sharedWorkspace)
        {
            workspace->finish(); // 嵌入时等定义与目标分区全部就绪后由统一宿主完成主题准备。
        }

        // 工作线程串行控制，不直接从 GUI 读原生进程或线程状态。
        m_work = new ks::ui::AsyncOperation(this);
        m_work->setStateChangedCallback([this] {
            if (!m_work->isBusy() && m_queuedAction)
            {
                const auto action = *std::exchange(m_queuedAction, std::nullopt); // 查询已让出执行槽。
                submit(action, std::exchange(m_queuedStop, std::nullopt), std::exchange(m_queuedMode, std::nullopt));
            }
            else if (!m_work->isBusy())
            {
                refresh(); // 回合完全结束后重新开放显式内存动作，不沿用回投时的busy状态。
            }
        });
        m_poll = new QTimer(this);
        m_poll->setInterval(200);
        ks::ui::BackgroundTaskRegistry::External external; // 管理器只回读 UI 已公布会话资格。
        external.running = [this] { return m_owner != nullptr; };
        m_registered = ks::ui::BackgroundTaskRegistry::instance().addExternal(
            QStringLiteral("monitor.behavior_analysis.data_write_watch"), sourceText(QStringLiteral("写入停点")),
            sourceText(QStringLiteral("监控")), this, std::move(external),
            sourceText(QStringLiteral("在写入停点页继续或关闭本次会话。")));
        connect(m_poll, &QTimer::timeout, this, [this] {
            // 复用原200ms展示周期，只读取值邮箱；API在途时不派发第二次原生查询。
            if (m_owner && m_work->isBusy())
            {
                const auto startup = m_owner->apiStartup.load(); // 当前owner独有的不可变进度。
                if (startup != m_apiStartupShown)
                {
                    m_apiStartupShown = startup;
                    refresh();
                }
                return;
            }
            submit(m_closing ? Action::Close : Action::Query); // 首次ClosePending继续沿原owner清退，最终clean才释放页面责任。
        });
        connect(m_start, &QPushButton::clicked, this, [this] { submit(Action::Start); });
        connect(m_continue, &QPushButton::clicked, this, [this] {
            if (m_captureBinding->OwnsTarget())
            {
                m_captureBinding->Execute(DataWatchToolbarAction::Continue); // 原采集成员只消费同owner票据。
                return;
            }
            submit(Action::Continue);
        });
        connect(m_pause, &QPushButton::clicked, this, [this] { submit(Action::Pause, m_result); });
        connect(m_step, &QPushButton::clicked, this, [this] {
            if (m_captureBinding->OwnsTarget())
            {
                const auto mode = static_cast<native::NativeStepMode>(m_stepMode->currentData().toInt()); // 保留原模式草稿。
                const auto action = mode == native::NativeStepMode::Into ? DataWatchToolbarAction::Into
                    : mode == native::NativeStepMode::OverCall ? DataWatchToolbarAction::OverCall : DataWatchToolbarAction::Out;
                m_captureBinding->Execute(action);
                return;
            }
            submit(Action::Step);
        });
        connect(m_cancelStep, &QPushButton::clicked, this, [this] {
            if (m_captureBinding->OwnsTarget())
            {
                m_captureBinding->Execute(DataWatchToolbarAction::CancelStep); // 取消原运行步进，不使用最近Held代替。
                return;
            }
            submit(Action::CancelStep);
        });
        connect(m_close, &QPushButton::clicked, this, [this] { submit(Action::Close); });
        connect(m_followExecution, &QPushButton::clicked, this, [this] {
            if (m_followExecution->isEnabled() && !m_work->isBusy())
            {
                submit(Action::FollowExecution, m_result); // 点击时冻结原写入事件，不借用之后的查询状态。
            }
        });
        // 点击时同时冻结地址和完整停点，原worker核验身份后提交一次转换。
        connect(m_followImageExecution, &QPushButton::clicked, this, [this] {
            bool valid = false; // 十六进制地址格式结果；区域类型及执行权限交后端核验。
            const auto address = m_imageEntry->text().trimmed().toULongLong(&valid, 16); // 本次请求的绝对入口。
            if (valid && address && m_followImageExecution->isEnabled() && !m_work->isBusy())
            {
                submit(Action::FollowImageExecution, m_result, {}, {}, {}, {}, {}, address);
            }
        });
        connect(m_imageEntry, &QLineEdit::textChanged, this, [this] { refresh(); }); // 只更新草稿资格。
        connect(m_saveExecution, &QPushButton::clicked, this, [this] {
            if (m_saveExecution->isEnabled() && !m_work->isBusy())
            {
                submit(Action::SaveExecution, m_result); // 点击时复制原停止事件，不借用后续状态。
            }
        });
        const auto siteEdited = [this] {
            m_definitionDraft.clear(); // 手工更改位置后，不把新的请求继续标为旧定义。
            refresh();
        };
        connect(m_image, &QLineEdit::textChanged, this, siteEdited);
        connect(m_export, &QLineEdit::textChanged, this, siteEdited);
        connect(m_siteKind, &QComboBox::currentIndexChanged, this, siteEdited);
        connect(m_stepMode, &QComboBox::currentIndexChanged, this, [this] { refresh(); }); // 模式变化只更新本地步进资格。
        connect(m_condition, &RuleConditionEditor::textChanged, this, [this] {
            if (m_conditionFailure.diagnostic)
            {
                m_conditionFailure = {}; // 编辑草稿只消除旧校验提示，不修改运行条件或结果身份。
                refresh();
            }
        });
        connect(m_browse, &QPushButton::clicked, this, [this] {
            const auto kind = m_siteKind->currentData().toInt(); // 普通启动只选EXE，已有模块可选DLL。
            const bool imageAttachment = kind == 6 || kind == 7;
            const auto path = QFileDialog::getOpenFileName(this, sourceText(kind == 8 ? QStringLiteral("选择普通 EXE") : imageAttachment
                ? QStringLiteral("选择模块") : QStringLiteral("选择合作程序")),
                m_image->text(), sourceText(imageAttachment
                    ? QStringLiteral("Windows 模块 (*.exe *.dll)") : QStringLiteral("Windows 程序 (*.exe)")));
            if (!path.isEmpty())
            {
                m_image->setText(path);
            }
        });
        if (m_toolbar)
        {
            m_toolbar->captureChanged = [page = QPointer<DataWriteWatchPage>(this)] {
                if (page)
                {
                    page->refresh(); // 原采集进度只回读内存值，不触发本页Query。
                }
            };
            m_toolbar->focusTarget = [page = QPointer<DataWriteWatchPage>(this),
                parameters = QPointer<ks::ui::ParameterWorkspace>(workspace)] {
                if (page && parameters)
                {
                    // 聚焦只定位下一轮目标草稿；保留当前停止身份及定义表选区。
                    parameters->revealParameter(page->m_target);
                    page->m_siteKind->setFocus(Qt::OtherFocusReason);
                }
            };
            m_toolbar->prepareImageRva = [page = QPointer<DataWriteWatchPage>(this)](
                const QString& path, std::uint32_t rva, const QString& definitionId, const QString& projectPath)
            {
                if (!page || page->m_owner || page->m_work->isBusy() || !rva || !QFileInfo(path).isAbsolute() ||
                    (!definitionId.isEmpty() && projectPath.isEmpty()))
                {
                    return false; // 活会话与在途动作不接受另一次目标绑定。
                }
                if (!page->m_image->text().isEmpty() || !page->m_export->text().isEmpty())
                {
                    // 显式载入会替换位置草稿，保留实例与条件；旧结果仍显示原请求身份。
                    const auto answer = QMessageBox::question(page, sourceText(QStringLiteral("载入断点定义")),
                        sourceText(QStringLiteral("替换当前模块与位置草稿？目标实例、条件和已有结果将保留。")),
                        QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
                    if (answer != QMessageBox::Yes || !page || page->m_owner || page->m_work->isBusy())
                    {
                        return false;
                    }
                }
                const QSignalBlocker modeBlock(page->m_siteKind); // 一次提交完整草稿，不触发半成品刷新。
                const QSignalBlocker pathBlock(page->m_image);
                const QSignalBlocker locationBlock(page->m_export);
                if (!definitionId.isEmpty() && !page->m_memoryPane->SetExistingProjectDraft(projectPath))
                {
                    return false; // 已保存定义必须连同原项目载入，不能错误创建无定义的全新项目。
                }
                page->m_siteKind->setCurrentIndex(page->m_siteKind->findData(7));
                page->m_image->setText(path);
                page->m_export->setText(QStringLiteral("0x%1").arg(rva, 0, 16));
                page->m_definitionDraft = definitionId;
                page->refresh();
                return true; // 仅参数已载入，未调用原生ArmBreakpoint。
            };
            m_toolbar->prepareExecutionSite = [page = QPointer<DataWriteWatchPage>(this)](
                const Ksword::Evidence::NativeExecutionSiteDraft& draft, const QString& projectPath)
            {
                return page && page->prepareExecutionSite(draft, projectPath); // 仅同步UI草稿，不提交异步事务。
            };
            m_toolbar->execute = [page = QPointer<DataWriteWatchPage>(this)](DataWatchToolbarAction action)
            {
                if (!page)
                {
                    return;
                }
                if (page->m_captureBinding->OwnsTarget())
                {
                    page->m_captureBinding->Execute(action); // 原采集与独立会话入口在此分流，拒绝后不落入其它owner。
                    return;
                }
                // 各动作再次核对原按钮资格；工具条旧快照不会授予控制权。
                if (action == DataWatchToolbarAction::Pause && page->m_pause->isEnabled())
                {
                    page->submit(Action::Pause, page->m_result);
                }
                else if (action == DataWatchToolbarAction::Continue && page->m_continue->isEnabled())
                {
                    page->submit(Action::Continue, page->m_result);
                }
                else if (action == DataWatchToolbarAction::CancelStep && page->m_cancelStep->isEnabled())
                {
                    page->submit(Action::CancelStep, page->m_result);
                }
                else if (action == DataWatchToolbarAction::Close && page->m_close->isEnabled())
                {
                    page->submit(Action::Close);
                }
                else if (action == DataWatchToolbarAction::DumpMemory && page->m_toolbar && page->m_toolbar->state.canDump)
                {
                    ProcessGroupRequest request; // 相机使用原参数页的范围草稿，点击时冻结完整Held事件。
                    if (page->m_memoryPane->PrepareNative(page->m_result, request))
                    {
                        page->submit(Action::DumpMemory, page->m_result, {}, std::move(request));
                    }
                }
                else if (page->m_toolbar && page->m_toolbar->state.canStep &&
                    (action != DataWatchToolbarAction::Out || page->m_toolbar->state.canStepOut) &&
                    (action == DataWatchToolbarAction::Into ||
                    action == DataWatchToolbarAction::OverCall || action == DataWatchToolbarAction::Out))
                {
                    const auto mode = action == DataWatchToolbarAction::Into ? native::NativeStepMode::Into
                        : action == DataWatchToolbarAction::OverCall ? native::NativeStepMode::OverCall : native::NativeStepMode::Out;
                    page->submit(Action::Step, page->m_result, mode);
                }
            };
        }
        m_emptyTargetDraft = targetDraft(); // 所有默认值设置完毕后记录空草稿，不读取文件或现场进程。
        refresh();
    }

    DataWriteWatchPage::~DataWriteWatchPage()
    {
        if (m_toolbar)
        {
            m_toolbar->execute = {}; // 页面退出即撤销工具条入口，未决原生责任仍由原owner清退。
            m_toolbar->prepareImageRva = {};
            m_toolbar->prepareExecutionSite = {};
            m_toolbar->focusTarget = {};
            m_toolbar->captureChanged = {};
            m_toolbar->state = {};
            if (m_toolbar->changed)
            {
                m_toolbar->changed();
            }
        }
        m_poll->stop();
        m_work->close();
        if (m_owner)
        {
            m_owner->Cleanup(); // 后台闭包继续持有原owner，直到真实clean才释放。
            m_owner.reset();
        }
    }

    // 输入为空；返回原目标表单当前原文，不把解析失败或只填一半的输入当成空草稿。
    QStringList DataWriteWatchPage::targetDraft() const
    {
        QStringList values; // 按原控件对象的稳定顺序比较，包含条件及隐藏模式下保留的输入。
        for (const auto* field : m_target->findChildren<QLineEdit*>())
        {
            values.push_back(field->text());
        }
        values.push_back(QString::number(m_siteKind->currentData().toInt()));
        values.push_back(QString::number(m_width->currentData().toUInt()));
        return values;
    }

    // 仅向原私有执行模式载入来源参数；所有拒绝均发生在变更控件之前。
    bool DataWriteWatchPage::prepareExecutionSite(const Ksword::Evidence::NativeExecutionSiteDraft& draft,
        const QString& projectPath)
    {
        constexpr std::uint64_t pageBytes = 4096; // 原NX页模式要求完整4KiB页，不扩大来源范围。
        if (m_owner || m_work->isBusy() || m_queuedAction || m_mutating ||
            draft.pid <= 4 || !draft.creationFileTime || !draft.address ||
            draft.projectId.empty() || draft.sampleId.empty() || !draft.nativeOrdinal || draft.nativeSha256.empty() ||
            projectPath.isEmpty() || !QFileInfo(projectPath).isAbsolute() ||
            (draft.rangeBytes && (draft.address % pageBytes || draft.rangeBytes % pageBytes ||
                draft.address > (std::numeric_limits<std::uint64_t>::max)() - draft.rangeBytes)))
        {
            return false; // 历史身份不是活授权；真实进程及页保护仍由用户点击Start后的原owner核验。
        }
        const auto directory = QString::fromStdWString(m_memoryPane->ProjectDirectory()); // 当前归档草稿也不能静默替换。
        if (targetDraft() != m_emptyTargetDraft || (!directory.isEmpty() &&
            (!m_memoryPane->OpenExistingProject() || QDir::cleanPath(directory) != QDir::cleanPath(projectPath))))
        {
            return false; // 包括尚未解析成功的半成品输入；不弹确认框要求放弃已有草稿。
        }
        if (!m_memoryPane->SetExistingProjectDraft(projectPath))
        {
            return false; // 项目参数仍被活动会话锁定时，目标表单保持原样。
        }
        const QSignalBlocker modeBlock(m_siteKind); // 原控件不在逐字段更新时发布半套目标身份。
        m_loadingExecutionDraft = true;
        m_siteKind->setCurrentIndex(m_siteKind->findData(draft.rangeBytes ? 5 : 4));
        m_privateFields->LoadDraft({draft.pid, draft.creationFileTime, draft.address, draft.rangeBytes});
        m_loadingExecutionDraft = false;
        m_definitionDraft.clear(); // 历史私有地址不是已保存的模块/RVA定义。
        refresh(); // 不调用submit，不清除旧结果，也不把历史sample传给下一轮原生session。
        return true;
    }

    void DataWriteWatchPage::submit(Action action, std::optional<native::NativeControlResult> selectedStop,
        std::optional<native::NativeStepMode> selectedMode, std::optional<ProcessGroupRequest> memory,
        std::optional<std::pair<std::uint64_t, std::uint64_t>> range,
        std::optional<Ksword::BehaviorAnalysis::NativeBoundApiRequest> api,
        std::optional<NativeExecutionCandidatesRequest> candidates, std::uint64_t imageEntry)
    {
        if ((action == Action::Start ? !m_start->isEnabled() : !m_owner) ||
            (action == Action::Pause && !m_pause->isEnabled()) ||
            (action == Action::Continue && !selectedStop && !m_continue->isEnabled()) ||
            (action == Action::Step && !selectedStop && !m_step->isEnabled()) ||
            (action == Action::CancelStep && !selectedStop && !m_cancelStep->isEnabled()))
        {
            return;
        }
        const auto& controlStop = selectedStop ? *selectedStop : m_result; // 同一回执再次检查写前推进限制。
        const bool needsHeldStop = action == Action::Continue || action == Action::Step ||
            action == Action::FollowExecution || action == Action::FollowImageExecution || action == Action::AddRange || action == Action::ReadMemory ||
            action == Action::DumpMemory || action == Action::SaveExecution; // 旧内存结果另行保存，不需要当前目标保持停止。
        if (needsHeldStop && (!IsHeldWrite(m_result, m_conditionReport, !m_runCondition.isEmpty()) ||
            !IsHeldWrite(controlStop, m_conditionReport, !m_runCondition.isEmpty()) ||
            !native::OwnedExecutionGroup::Matches(controlStop, m_result) ||
            (action == Action::Step && controlStop.stopReason == native::NativeStopReason::ManualPause)))
        {
            return; // 浮动条必须匹配原owner完整当前票据，同Held重绑后不能继续提交旧绑定。
        }
        const auto* writeObservation = controlStop.breakpoint && controlStop.breakpoint->imageWritePages &&
            controlStop.breakpoint->imageWrite ? &*controlStop.breakpoint->imageWrite : nullptr; // 只引用用户所见的原owner观察值。
        const bool imageWriteBefore = writeObservation && !writeObservation->completed;
        if (action == Action::FollowImageExecution && (!imageEntry || imageWriteBefore ||
            !m_followImageExecution->isEnabled()))
        {
            return; // 写前先完成受控推进；转换保持停止，不隐式Continue。
        }
        const auto controlMode = selectedMode.value_or(static_cast<native::NativeStepMode>(m_stepMode->currentData().toInt())); // 点击时冻结步进模式。
        if (imageWriteBefore && ((action == Action::Continue || action == Action::Step) &&
                (!writeObservation->advanceSupported || (action == Action::Step && controlMode == native::NativeStepMode::Out))))
        {
            return; // 即使浮动条拿到旧资格，也不向原owner提交非法写前控制。
        }
        if (action == Action::Close && !m_closing)
        {
            m_exceptionRetryRequested = true; // 首次用户Close或失败后的显式Close，仅解锁一次原异常事务。
        }
        // 查询正进行时保留显式动作，以点击时的回执继续，由原生所有者拒绝过期令牌。
        if (m_work->isBusy())
        {
            if (action == Action::Close)
            {
                // 关闭优先于尚未派发动作；只取消API，不抢走在途原生事件或归档租约。
                m_owner->apiCancel.store(true);
                m_queuedAction = Action::Close;
                m_queuedStop.reset();
                m_queuedMode.reset();
                m_closing = true;
                refresh();
                return;
            }
            if (action == Action::ReadMemory || action == Action::SaveMemory || action == Action::DumpMemory || action == Action::SaveExecution ||
                action == Action::FollowExecution || action == Action::FollowImageExecution || action == Action::AddRange || action == Action::CaptureApi ||
                action == Action::ReadCandidates)
            {
                if (candidates)
                {
                    m_candidatesPane->ReadNotQueued(candidates->serial);
                }
                return; // 内存动作不挤入旧控制队列，避免丢失冻结范围或capture身份。
            }
            if (!m_queuedAction && action != Action::Query && action != Action::Start)
            {
                m_queuedAction = action;
                if (action != Action::Close)
                {
                    m_queuedStop = controlStop; // 队列沿用本次资格判断的原停点，不替换用户所见身份。
                    m_queuedMode = controlMode; // 浮动条显式模式与页面模式都在点击时冻结。
                }
                refresh();
            }
            return;
        }
        rules::PreparedPredicate condition; // 只有启动命令需要携带新编译的不可变条件。
        if (action == Action::Start)
        {
            const auto siteKind = m_siteKind->currentData().toInt(); // 点击时一次冻结模式与实例输入。
            const bool imageAttachment = siteKind == 6 || siteKind == 7; // 模块模式仅要求实例，不要求私有地址。
            PrivateAddressWatchTarget requestedTarget; // 在创建worker之前冻结真实请求的实例、地址与范围。
            if ((siteKind >= 3 && siteKind <= 7) || siteKind == 9)
            {
                if (!m_privateFields->Prepare(requestedTarget, siteKind == 5 || siteKind == 9, !imageAttachment))
                {
                    refresh();
                    return; // 输入已变化时保留旧结果，不用上帧的按钮资格创建空目标owner。
                }
                if (m_toolbar && m_toolbar->captureOwnsTarget &&
                    m_toolbar->captureOwnsTarget(requestedTarget.pid, requestedTarget.creation))
                {
                    refresh();
                    return; // 原采集在上次刷新后取得占用，仍不创建第二owner或借历史授权。
                }
            }
            // 映像写条件明确禁用；旧编辑器草稿保留，当前请求冻结为空条件。
            const auto draft = siteKind == 9 ? QString() : m_condition->text();
            auto prepared = native::PrepareDataWatchCondition(draft.toStdWString());
            if (prepared.diagnostic)
            {
                m_conditionFailure = std::move(prepared);
                m_condition->setFocus();
                refresh();
                return; // 未创建所有者，旧停点与启动回执保持可查。
            }
            condition = std::move(prepared.predicate);
            m_conditionFailure = {};
            m_owner = SessionOwner::Create();
            if (!m_owner)
            {
                m_failed = true; // 应用已退出准入时不创建原生调试副作用。
                refresh();
                return;
            }
            m_runImage = m_image->text().trimmed();
            m_runDefinition = m_definitionDraft; // 只有真正提交的请求才取得定义来源。
            m_runExport = m_export->text().trimmed();
            m_runImageAttachment = imageAttachment; // 已有实例与普通挂起启动分别冻结。
            m_runSuspendedImage = siteKind == 8;
            m_runImageWrite = siteKind == 9; // 冻结显式映像写类型，后台不读取selector。
            m_runImageRva = siteKind == 7 || (m_runSuspendedImage && !m_runExport.isEmpty())
                ? ParseImageExecutionRva(m_runExport) : std::nullopt;
            m_runPrivate = requestedTarget; // 使用创建worker之前冻结并核对占用的同一个实例。
            if ((siteKind >= 3 && siteKind <= 7) || m_runImageWrite)
            {
                if (!m_runImageAttachment)
                {
                    m_runImage.clear(); // 普通模块模式同时保留实例选择与模块内位置。
                    m_runExport.clear();
                }
            }
            m_runExecution = siteKind == 2 || (siteKind >= 4 && siteKind <= 8);
            m_runWidth = m_runExecution || m_runImageWrite ? 0 : m_width->currentData().toUInt();
            m_runIndirect = !m_runImageWrite && siteKind != 0;
            m_runCondition = draft;
            m_result = {}; // 新启动的身份还未知，不能把上次 PID 投影成当前候选。
            m_sessionIdentity = {}; // 新worker回投前，不向新会话借用上一次的session/epoch。
            m_conditionReport = {};
            m_lastStop.reset();
            m_lastImageWriteStop.reset(); // 新会话不继承上一采样的写事务来源。
            m_memoryShown = {}; // 新会话开始前旧内存仍可查；显式Start才切换身份。
            m_executionShown = {};
            m_apiShown.reset(); // 新一轮会话的API回执不沿用上轮采样。
            m_apiCheckpointShown.reset(); // 新会话不显示上轮writer的提交水位。
            m_apiRulesShown.reset(); // 新会话不显示上轮writer的规则回执。
            m_apiTransfersShown.reset(); // 新会话不显示上轮writer的转移窗口。
            m_candidatesShown.reset(); // 旧目录仍由Pane保留原归属，不能授予新会话草稿资格。
            m_launchShown.reset(); // 新请求不能继承上次的首次Resume回执。
        }
        if (action == Action::Close)
        {
            m_closing = true;
        }
        const auto owner = m_owner; // 值任务保留本轮唯一原生所有者。
        const auto path = m_runImage.toStdWString(); // 启动前冻结，之后不访问控件。
        const auto symbol = m_runExport.toStdString(); // 后端校验大小写精确的 PE 导出。
        const auto width = m_runWidth; // 使用本次运行已冻结的宽度。
        const auto indirect = m_runIndirect; // 私有指针选择也冻结到本轮请求。
        const auto execution = m_runExecution; // 不读取后续selector草稿来改变启动类型。
        const auto privateTarget = m_runPrivate; // 仅启动使用冻结实例与地址。
        const bool imageAttachment = m_runImageAttachment; // 冻结已有模块附加类型，不读取后台中的selector。
        const bool suspendedImage = m_runSuspendedImage; // 通用启动不经过指针导出路径。
        const bool imageWritePages = m_runImageWrite; // 经现有Attach尾参数传给原NativeDebugOwner。
        const auto imageRva = m_runImageRva; // 模块RVA已在点击时解析为32位非零值。
        const auto definitionId = m_runDefinition.toStdString(); // 定义必须属于本轮实际创建sample的冻结配置。
        const auto conditionSource = m_runCondition.toStdWString(); // 同谓词冻结原文，供定义冲突核对。
        const auto displayedStop = selectedStop ? std::move(*selectedStop) : m_result; // 使用实际点击的令牌。
        const auto mode = controlMode;
        const auto projectDirectory = m_memoryPane->ProjectDirectory(); // 只在Start前采用，后台不读控件。
        const bool openExistingProject = m_memoryPane->OpenExistingProject(); // 显式打开已有项目仍创建本次新采样。
        m_failed = false;
        m_mutating = action != Action::Query;
        if (action == Action::CaptureApi)
        {
            m_apiCapturing = true;
            owner->apiCancel.store(false);
            owner->apiStartup.store(nullptr); // 本次请求不沿用前一次启动阶段，原最终回执仍保留。
            owner->apiCheckpoint.reset(); // 新请求从空的已提交水位开始，避免混入上一轮采样。
            owner->apiRules.reset(); // 新请求从空的规则回执开始，直到同一writer重新发布。
            owner->apiTransfers.reset(); // 新请求从空的转移快照开始，保留后续实际发布值。
            m_apiCheckpointShown.reset(); // 请求在途时不继续显示上一轮checkpoint。
            m_apiRulesShown.reset(); // 请求在途时不继续显示上一轮rules。
            m_apiTransfersShown.reset(); // 请求在途时不继续显示上一轮transfers。
            m_apiStartupShown.reset();
        }
        const auto candidatesSerial = candidates ? candidates->serial : 0; // 任务失败时解除目录该请求等待态。
        const bool explicitExceptionRetry = action == Action::Close && std::exchange(m_exceptionRetryRequested, false); // 关闭内部轮询默认false。
        const auto accepted = m_work->submitTransaction<Action, WatchResult>(action,
            [owner, path, symbol, width, indirect, execution, privateTarget, imageAttachment, suspendedImage, imageWritePages, imageRva, definitionId,
                displayedStop, mode, imageEntry, projectDirectory, openExistingProject, explicitExceptionRetry,
                memory = std::move(memory), range, api, candidates, conditionSource, initialCondition = std::move(condition)](Action command) {
                auto condition = initialCondition; // 定义核对可回填本次任务条件，不修改调度器持有的const闭包。
                std::lock_guard lock(owner->access); // 串行化命令和页面销毁时的关闭。
                if (owner->retired)
                {
                    return WatchResult{};
                }
                native::NativeControlResult result; // 控制命令与随后条件回执保持在同一个加锁区间。
                try
                {
                    switch (command)
                    {
                    case Action::Start:
                        // 只改worker局部草稿；失败不附加，成功将冻结定义条件传给原会话。
                        owner->conditionSource = conditionSource;
                        if (owner->memory.PrepareProject(projectDirectory, openExistingProject) &&
                            owner->memory.ValidateImageDefinition(definitionId, path, imageRva.value_or(0), owner->conditionSource, condition))
                        {
                            result = suspendedImage
                                ? owner->session.StartSuspendedImage(path, imageRva, condition, owner->memory.SampleId())
                                : imageAttachment
                                ? owner->session.AttachImageExecution(privateTarget.pid, privateTarget.creation, path,
                                    imageRva, imageRva ? std::string{} : symbol, condition, owner->memory.SampleId(),
                                    owner->memory.ImageSha256(), true) // 单目标沿原owner等待模块加载，未绑定时不宣称执行覆盖。
                                : privateTarget.pid
                                ? owner->session.AttachPrivateAddress(privateTarget.pid, privateTarget.creation,
                                     privateTarget.address, width, condition, owner->memory.SampleId(), privateTarget.rangeBytes,
                                     false, 0, 0, imageWritePages)
                                : execution
                                ? owner->session.StartPrivateExecution(path, symbol, condition, owner->memory.SampleId())
                                : owner->session.Start(path, symbol, width, condition, indirect, owner->memory.SampleId());
                        }
                        else
                        {
                            result.status = native::NativeControlStatus::Rejected;
                            result.stage = "process-group-memory-project-failed";
                            result.win32Error = owner->memory.View().projectResult.nativeError;
                        }
                        break;
                    case Action::Continue: result = owner->session.Continue(displayedStop); break;
                    case Action::Pause: result = owner->session.Pause(displayedStop); break;
                    case Action::FollowExecution:
                        result = owner->session.FollowPrivateExecution(displayedStop); // 不经Continue或新Start。
                        break;
                    case Action::FollowImageExecution:
                        result = owner->session.FollowImageExecution(displayedStop, imageEntry);
                        break; // 原会话返回转换事实，继续仍是单独动作。
                    case Action::AddRange:
                        result = range ? owner->session.AddPrivateExecutionRange(displayedStop, range->first, range->second)
                            : displayedStop; // 原owner检查完整事件，新范围不改变原停止位置。
                        break;
                    case Action::CaptureApi:
                        result = owner->session.QueryWithoutCondition(); // API准入不触发原条件的自动Continue或合作Gate。
                        if (api)
                        {
                            owner->memory.CaptureApi(*api, {result.pid, result.processCreationTime, result.attached}, owner->apiCancel,
                                [owner](const Ksword::BehaviorAnalysis::NativeBoundApiProgress& progress) {
                                    // 只发布纯值，不持有页面或回调GUI；关闭取消仍由原worker排空。
                                    owner->apiStartup.store(std::make_shared<const Ksword::BehaviorAnalysis::NativeBoundApiProgress>(progress));
                                },
                                [owner](const Ksword::BehaviorAnalysis::SampleInfo&,
                                    const Ksword::BehaviorAnalysis::ProjectApiCheckpoint& checkpoint,
                                    const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt& rules) {
                                    // 回调在同一串行worker内执行，直接替换值，不再次取得已持有的access锁。
                                    owner->apiCheckpoint = std::make_shared<const Ksword::BehaviorAnalysis::ProjectApiCheckpoint>(checkpoint);
                                    owner->apiRules = std::make_shared<const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt>(rules);
                                },
                                [owner](const Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt& transfers) {
                                    // 只接收已提交前缀，保留累计数和最近有界窗口，不在UI侧重算。
                                    owner->apiTransfers = std::make_shared<const Ksword::BehaviorAnalysis::CooperativeApiTransferReceipt>(transfers);
                                });
                        }
                        result = owner->session.QueryWithoutCondition(); // 有限采集期间可能出现真实命中，回投实际状态而不自动放行。
                        break;
                    case Action::Step: result = owner->session.Step(displayedStop, mode); break;
                    case Action::ReadCandidates:
                        result = owner->session.QueryWithoutCondition(); // 只读目录不触发命中条件自动Continue。
                        if (candidates)
                        {
                            auto request = *candidates; // 核对原owner当前实例，不将请求中的旧PID当成当前实例。
                            if (request.context.target.pid != result.pid ||
                                request.context.target.creationFileTime != result.processCreationTime)
                            {
                                request.context.sampleId.clear(); // 原archive发布归属失败，保留Pane旧结果。
                            }
                            owner->memory.ReadExecutionCandidates(request);
                        }
                        result = owner->session.QueryWithoutCondition(); // 读取期间真实停止变化也从原owner回投。
                        break;
                    case Action::CancelStep: result = owner->session.CancelStep(displayedStop); break;
                    case Action::Close:
                        (void)owner->memory.DrainExceptions(owner->session, explicitExceptionRetry); // 仅原用户Close携带一次恢复资格。
                        result = owner->session.Close();
                        break;
                    case Action::Query: result = owner->session.Query(); break;
                    case Action::ReadMemory:
                    case Action::DumpMemory:
                        if (memory && memory->memory)
                        {
                            owner->memory.Capture(owner->session, displayedStop, memory->memory->plan);
                            if (command == Action::DumpMemory)
                            {
                                // 保存刚读取的原capture，失败页与部分成功由现有归档层独立呈现。
                                owner->memory.Save(owner->memory.View().memory);
                            }
                        }
                        result = displayedStop; // 读取不经Query/ApplyCondition，不自动继续。
                        break;
                    case Action::SaveMemory:
                        if (memory)
                        {
                            owner->memory.Save(memory->memoryToSave);
                        }
                        result = displayedStop;
                        break;
                    case Action::SaveExecution:
                        owner->memory.SaveExecution(owner->session, displayedStop);
                        result = displayedStop; // 保存不经条件Query，不执行Continue。
                        break;
                    }
                }
                catch (...)
                {
                    // 原worker内保留最新条件账；UI异常回调不能跨线程回读会话或重发自动继续。
                    if (!result.pid)
                    {
                        // 仅补回请求实例，旧停点/寄存器不冒充异常之后的新观察；关闭仍交给原owner。
                        result.pid = displayedStop.pid;
                        result.processCreationTime = displayedStop.processCreationTime;
                        result.processInstanceId = displayedStop.processInstanceId;
                    }
                    result.clean = false;
                    result.status = native::NativeControlStatus::RecoveryRequired;
                    result.stage = "data-watch-background-operation-failed";
                    result.win32Error = ERROR_UNHANDLED_EXCEPTION;
                    const auto& decision = owner->session.ConditionReport().last; // 含自动释放前已登记的未确认责任。
                    if (decision && decision->failureStage)
                    {
                        result.stage = decision->failureStage;
                        result.win32Error = decision->releaseError;
                    }
                }
                const bool exceptionReady = owner->memory.DrainExceptions(owner->session, false,
                    result.clean && !result.attached); // 每轮原worker独立排空，实际clean才结束coverage生命周期。
                if (exceptionReady && owner->memory.ExceptionsComplete() && result.clean && !result.attached && (command == Action::Close ||
                    result.status == native::NativeControlStatus::Rejected ||
                    result.status == native::NativeControlStatus::Closed ||
                    result.status == native::NativeControlStatus::Detached ||
                    result.status == native::NativeControlStatus::Ended))
                {
                    owner->memory.CloseProject(); // 同串行worker释放，不在GUI回投时析构writer。
                }
                return WatchResult{std::move(result), owner->session.ConditionReport(), owner->memory.View(),
                    owner->memory.ExecutionView(), owner->memory.ApiView(), owner->apiCheckpoint, owner->apiRules,
                    owner->apiTransfers, owner->memory.CandidateView(), owner->conditionSource, owner->session.LaunchReceipt(),
                    owner->session.Identity(), exceptionReady, owner->memory.ExceptionsComplete()}; // 原生与异常归档分别发布。
            }, [this, action](const auto& result, std::uint64_t) {
                m_mutating = false;
                m_apiCapturing = false;
                m_owner->apiStartup.store(nullptr); // 完整回执接替在途快照，下一次timer不重新显示旧阶段。
                m_apiStartupShown.reset();
                apply(result, action);
                return true;
            }, [this, candidatesSerial](std::exception_ptr) {
                m_mutating = false;
                m_apiCapturing = false;
                m_owner->apiStartup.store(nullptr); // 异常保留原最终结果，不把旧阶段继续标作在途。
                m_apiStartupShown.reset();
                m_failed = true;
                m_poll->stop();
                if (candidatesSerial)
                {
                    m_candidatesPane->ReadNotQueued(candidatesSerial);
                }
                refresh();
            });
        if (!accepted)
        {
            m_apiCapturing = false;
            if (explicitExceptionRetry)
            {
                m_exceptionRetryRequested = true; // 尚未派发到worker，保留用户这次未消费的恢复资格。
                m_closing = false;
            }
            m_mutating = false;
            m_failed = true;
            if (candidatesSerial)
            {
                m_candidatesPane->ReadNotQueued(candidatesSerial);
            }
        }
        if (action != Action::Query)
        {
            refresh();
        }
    }

    void DataWriteWatchPage::apply(const WatchResult& receipt, Action action)
    {
        const auto& result = receipt.control; // 所有字段均从该命令返回的同一快照取得。
        m_result = result;
        m_sessionIdentity = receipt.identity; // 原状态及绑定同次发布，不取当前页面选中项目。
        m_conditionReport = receipt.condition;
        m_runCondition = QString::fromStdWString(receipt.conditionSource); // 本次条件身份与原生回执同轮发布。
        m_memoryShown = receipt.memory; // 后续Query只复制原内存结果，不重新采集或改写来源。
        m_executionShown = receipt.execution;
        m_failed = !receipt.exceptionReady; // 归档失败保留原owner与writer，关闭按钮仍可显式重试。
        m_apiShown = receipt.api; // API附加、清退和归档状态均由共享服务独立提供。
        m_apiCheckpointShown = receipt.apiCheckpoint; // checkpoint与API结果保持同一worker回合的来源。
        m_apiRulesShown = receipt.apiRules; // rules只显示同一已提交前缀的规则回执。
        m_apiTransfersShown = receipt.apiTransfers; // transfers只显示同一writer已发布的有界窗口。
        m_candidatesShown = receipt.candidates; // 来源快照与本轮native控制值在同一worker回合发布。
        m_launchShown = receipt.launch; // TLS/loader覆盖和Agent Ready均不从界面状态推断。
        if (action == Action::ReadCandidates)
        {
            m_candidatesPane->Consume(receipt.candidates);
        }
        if (result.breakpoint && !result.breakpoint->imageWritePages && !result.breakpoint->writeWatchBytes &&
            (result.breakpoint->executePointerExport || result.breakpoint->explicitPrivateAddress))
        {
            m_runExecution = true; // 同一请求当前已切执行；原写入命中及参数草稿仍保留。
        }
        // 同一写事务的写前／写后可能沿用停止组；观察阶段变化也应刷新最近冻结快照。
        const auto* previousWrite = m_lastImageWriteStop && m_lastImageWriteStop->breakpoint && m_lastImageWriteStop->breakpoint->imageWrite
            ? &*m_lastImageWriteStop->breakpoint->imageWrite : nullptr; // 最近写事务与最近执行命中分别保留。
        const auto* currentWrite = result.breakpoint && result.breakpoint->imageWritePages && result.breakpoint->imageWrite
            ? &*result.breakpoint->imageWrite : nullptr; // 同轮owner发布的观察值。
        const bool newImageWriteStage = currentWrite && (!previousWrite ||
            currentWrite->sequence != previousWrite->sequence || currentWrite->completed != previousWrite->completed);
        const bool heldStop = IsHeldWrite(result, receipt.condition, !m_runCondition.isEmpty()); // 原owner完整票据决定是否接纳快照。
        if (heldStop && currentWrite && result.group &&
            (!m_lastImageWriteStop || m_lastImageWriteStop->group->groupId != result.group->groupId || newImageWriteStage))
        {
            // 写前/写后没有执行origin；沿已核验的真实停止责任保存，不能要求它伪装成执行命中。
            m_lastImageWriteStop = result;
        }
        // 操作票据始终使用上方整份m_result；最近命中只保存真实命中，不随同Held重绑或用户步进改写。
        if (heldStop && !currentWrite && result.breakpointHit && result.group && result.group->origin &&
            result.stopReason != native::NativeStopReason::ManualPause && !native::IsDataWatchStepStop(result) &&
            (!m_lastStop || m_lastStop->responsibility->event != result.responsibility->event ||
                m_lastStop->responsibility->stopId != result.responsibility->stopId))
        {
            m_lastStop = result;
        }
        if (receipt.exceptionReady && receipt.exceptionDrained && result.clean && !result.attached && (action == Action::Close ||
                result.status == native::NativeControlStatus::Rejected || result.status == native::NativeControlStatus::Closed ||
                result.status == native::NativeControlStatus::Detached || result.status == native::NativeControlStatus::Ended))
        {
            m_owner.reset(); // 已确认无未结原生责任，允许下一次独立启动。
            m_closing = false;
        }
        else if (action == Action::Close && (result.status == native::NativeControlStatus::RecoveryRequired || !receipt.exceptionReady))
        {
            m_closing = false; // 清退失败保留同一owner及诊断，允许再次显式关闭，不把按钮永久锁在关闭中。
        }
        if (m_owner && receipt.exceptionReady && result.status != native::NativeControlStatus::RecoveryRequired)
        {
            if (!m_poll->isActive())
            {
                m_poll->start();
            }
        }
        else
        {
            m_poll->stop();
        }
        refresh();
    }

    void DataWriteWatchPage::refresh()
    {
        const bool active = m_owner != nullptr; // 原所有者仍在时保留参数与关闭入口。
        const bool held = IsHeldWrite(m_result, m_conditionReport, !m_runCondition.isEmpty()); // 与当前事件核对手动继续资格。
        const bool recovery = m_result.status == native::NativeControlStatus::RecoveryRequired;
        const bool armed = m_result.breakpoint && m_result.breakpoint->state == native::NativeBreakpointState::Armed;
        const bool waitingForModule = m_result.breakpoint && m_result.breakpoint->waitingForModule &&
            m_result.breakpoint->state == native::NativeBreakpointState::Installing; // 仅采用原owner的待加载绑定状态。
        const bool currentImageWrite = m_result.breakpoint ? m_result.breakpoint->imageWritePages : m_runImageWrite; // 当前模式取实际绑定，原请求另留来源。
        const bool currentImageExecution = m_result.breakpoint
            ? !currentImageWrite && !m_result.breakpoint->writeWatchBytes && !m_result.breakpoint->rangeBytes &&
                !m_result.breakpoint->explicitPrivateAddress && !m_result.breakpoint->executePointerExport &&
                (m_result.breakpoint->moduleBase != 0 || m_result.breakpoint->waitingForModule)
            : m_runImageAttachment || m_runSuspendedImage; // 映像写转换后的模块入口也属于原生映像执行。
        const auto siteKind = m_siteKind->currentData().toInt(); // 草稿不改变当前结果身份。
        const bool imageWriteDraft = siteKind == 9; // 新模式共用强实例和页范围，不混入模块导出草稿。
        const bool privateDraft = (siteKind >= 3 && siteKind <= 5) || imageWriteDraft;
        const bool imageAttachmentDraft = siteKind == 6 || siteKind == 7;
        const bool launchDraft = siteKind == 8; // 普通启动只需文件及可选RVA，不要求PID/导出。
        const bool executionDraft = siteKind == 2 || (siteKind >= 4 && siteKind <= 8);
        const bool pageExecutionDraft = siteKind == 5; // 整页与单地址的草稿只影响下一次启动。
        m_target->setTitle(sourceText(imageWriteDraft ? QStringLiteral("映像页写前监控") : launchDraft ? QStringLiteral("启动 EXE 并停在入口") : imageAttachmentDraft ? QStringLiteral("已有进程模块断点")
            : privateDraft ? QStringLiteral("已有进程私有地址") : QStringLiteral("合作程序")));
        m_imageLabel->setText(sourceText(imageAttachmentDraft ? QStringLiteral("模块路径") : QStringLiteral("程序路径")));
        m_exportLabel->setText(sourceText(launchDraft ? QStringLiteral("入口 RVA（可选）") : siteKind == 7 ? QStringLiteral("模块 RVA")
            : imageAttachmentDraft ? QStringLiteral("精确 PE 导出名") : QStringLiteral("数据导出名")));
        m_widthLabel->setText(sourceText(imageWriteDraft ? QStringLiteral("写关注宽度由页数决定") : QStringLiteral("关注宽度（字节）")));
        m_siteKindLabel->setText(sourceText(QStringLiteral("数据绑定方式")));
        m_siteKind->setItemText(0, sourceText(QStringLiteral("映像数据导出")));
        m_siteKind->setItemText(1, sourceText(QStringLiteral("指针导出的私有区间")));
        m_siteKind->setItemText(2, sourceText(QStringLiteral("指针导出的私有执行入口")));
        m_siteKind->setItemText(3, sourceText(QStringLiteral("已有私有地址写关注")));
        m_siteKind->setItemText(4, sourceText(QStringLiteral("已有私有地址执行关注")));
        m_siteKind->setItemText(5, sourceText(QStringLiteral("已有私有页执行关注")));
        m_siteKind->setItemText(6, sourceText(QStringLiteral("已有模块导出执行关注")));
        m_siteKind->setItemText(7, sourceText(QStringLiteral("已有模块RVA执行关注")));
        m_siteKind->setItemText(8, sourceText(QStringLiteral("启动 EXE 并停在入口")));
        m_siteKind->setItemText(9, sourceText(QStringLiteral("映像页写前监控")));
        m_export->setPlaceholderText(launchDraft ? sourceText(QStringLiteral("留空使用 PE AddressOfEntryPoint")) : QString());
        m_privateFields->setVisible(privateDraft || imageAttachmentDraft);
        m_privateFields->SetPageExecutionMode(pageExecutionDraft || imageWriteDraft, imageAttachmentDraft, imageWriteDraft);
        m_privateFields->SetActive(active);
        auto* targetForm = static_cast<QFormLayout*>(m_target->layout()); // 原表单只按模式显示适用选择器。
        targetForm->setRowVisible(m_image, !privateDraft);
        targetForm->setRowVisible(m_export, !privateDraft);
        m_siteKind->setToolTip(imageWriteDraft
            ? sourceText(QStringLiteral("仅支持4KiB对齐的 MEM_IMAGE 初始 RW/RWX，暂不协调 COW 或外部改保护。不占用DR0。已支持的单内存目标标量指令包括1/2/4/8字节MOV、整数读改写、交换及1字节SETcc，可继续或步入/步过受控推进；未知指令保持写前停止。真实TF完成并重新设防后形成新Held，再继续才运行；写前不可步出，不保证跨核无窗口期。"))
            : launchDraft
            ? sourceText(QStringLiteral("普通 AMD64 EXE 无需合作导出。创建挂起后先由原所有者设置入口断点，再释放初始挂起；不覆盖此前 TLS/loader，API Agent 就绪单独报告。"))
            : imageAttachmentDraft
            ? sourceText(QStringLiteral("按目标PID、创建时间和模块绝对路径绑定执行位置；模块未加载时等待真实加载事件，核验后设点。等待期间尚无该模块的执行覆盖，可暂停或脱离。"))
            : sourceText(QStringLiteral("私有区间模式需合作目标初始化指针后发出 Ready，并等待 Gate 许可；绑定期间不自动跟随指针变化。")) +
            QLatin1Char('\n') + sourceText(pageExecutionDraft
                ? QStringLiteral("整页执行关注覆盖所选私有页内的实际取指地址；使用NX异常和原生TF重新设防，不占用DR0。")
                : QStringLiteral("私有执行使用8字节映像数据指针选择 MEM_PRIVATE EXECUTE/RX/RWX 入口，不监视数据写入；指针或区域变化将清退原绑定。")));
        m_width->setToolTip(sourceText(imageWriteDraft
            ? QStringLiteral("映像写范围由页数决定，不使用DR0写入宽度；页数和4KiB起点共同冻结。")
            : pageExecutionDraft
            ? QStringLiteral("执行关注范围由页数决定，每页4096字节；写入关注宽度不适用。")
            : privateDraft
            ? QStringLiteral("地址支持十进制或0x十六进制。执行关注要求私有 EXECUTE/RX/RWX，写关注要求自然对齐的私有 RW/RWX；不会修改页保护。")
            : QStringLiteral("私有执行使用8字节映像数据指针选择 MEM_PRIVATE EXECUTE/RX/RWX 入口，不监视数据写入；指针或区域变化将清退原绑定。")));
        m_conditionLabel->setText(sourceText(QStringLiteral("停点条件（可选）")));
        m_stepLabel->setText(sourceText(QStringLiteral("原生步进模式")));
        m_stepMode->setItemText(0, sourceText(QStringLiteral("步入一条机器指令")));
        m_stepMode->setItemText(1, sourceText(QStringLiteral("越过当前调用")));
        m_stepMode->setItemText(2, sourceText(QStringLiteral("跳出可信调用帧")));
        m_condition->setPlaceholderText(executionDraft ? QStringLiteral("stop.tid != 0u64")
            : QStringLiteral("stop.data.changedByteMask == 1u64")); // 执行模式不以写入字段充当进入条件。
        m_condition->setToolTip((executionDraft
            ? sourceText(QStringLiteral("条件仅作用于执行入口尝试；普通步进停点不重复求值。执行事件不提供 stop.data 字段；假或未知自动继续。"))
            : sourceText(QStringLiteral("留空时在每次字节变化时停下。条件在启动时生效；假或未知时自动继续。"))) +
            QLatin1Char('\n') + sourceText(QStringLiteral("可用字段：stop.address、stop.data.changedByteMask、stop.data.watchedBytes、stop.data.enrolledAfterStop、stop.exceptionCode、stop.firstChance、stop.pid、stop.tid、stop.thread.creationFileTime。stop.thread 下支持 rip、rax、rbx、rcx、rdx、rbp、rsi、rdi、rsp、r8 至 r15、eflags。寄存器取自命中线程的冻结快照，采集失败为未知。")));
        m_condition->setToolTip(m_condition->toolTip() + QLatin1Char('\n') + sourceText(QStringLiteral("数值条件示例：(stop.thread.rax & 0xffu64) == 0u64、stop.thread.rip >= stop.address。位运算比较请加括号；无符号运算溢出环绕，除零为未知。")));
        m_condition->setToolTip(m_condition->toolTip() + QLatin1Char('\n') + sourceText(QStringLiteral("线程登记字段：stop.thread.enrolledAfterStop、stop.thread.enrolledThreads。只取原所有者同次事件的强线程登记账；前者是登记时已有停点数，0 为已知值，后者是事件时已登记线程数。缺少来源为未知，不从线程创建 API 推断。示例：stop.thread.enrolledAfterStop > 0u64。")));
        m_condition->setToolTip(m_condition->toolTip() + QLatin1Char('\n') + sourceText(QStringLiteral("v3 支持条件 ? 真分支 : 假分支；两分支须同为 bool 或 u64，只求值选中分支，未知条件返回未知。")));
        m_condition->setToolTip(m_condition->toolTip() + QLatin1Char('\n') + sourceText(QStringLiteral("v3 的 &、^、| 也支持两个 bool 谓词，按从左到右求值两侧，不短路；bool 与 u64 混合会拒绝。")));
        m_condition->setToolTip(m_condition->toolTip() + QLatin1Char('\n') + sourceText(QStringLiteral("v3 支持两个 bool 字段或谓词的 ==、!= 比较；任一未知即返回未知，bool 不支持大小比较。")));
        m_condition->setToolTip(m_condition->toolTip() + QLatin1Char('\n') + sourceText(QStringLiteral("stack.Count / stack.Depth 使用同停点实际调用栈；Regex.IsMatch、Regex.AnyMatch 与 Frames.Any 的有限帧 lambda 可用于条件。缺名称或栈不完整且未命中时为 Unknown；展开查看语法与模式限制。")));
        m_condition->setEnabled(!imageWriteDraft); // 禁用整个条件编辑器，含展开入口；不清除旧草稿。
        if (imageWriteDraft)
        {
            m_condition->setToolTip(sourceText(QStringLiteral("映像写模式暂不支持停点条件，本次请求不应用条件；原条件草稿保留，切回旧模式后恢复编辑。")));
        }
        if (m_conditionFailure.diagnostic)
        {
            auto error = sourceText(QStringLiteral("停点条件无效：%1")).arg(QString::fromLatin1(m_conditionFailure.diagnostic));
            if (const auto& at = m_conditionFailure.location)
            {
                error += QLatin1Char('\n') + sourceText(QStringLiteral("UTF-8 字节偏移：%1")).arg(qulonglong(at->offset));
            }
            m_conditionError->setText(error);
        }
        m_conditionError->setVisible(!imageWriteDraft && m_conditionFailure.diagnostic != nullptr);
        m_image->setReadOnly(active);
        m_export->setReadOnly(active);
        m_width->setEnabled(!active && !executionDraft && !imageWriteDraft);
        m_siteKind->setEnabled(!active);
        m_browse->setEnabled(!active && !privateDraft);
        PrivateAddressWatchTarget candidate; // 草稿仅检查格式，真实身份与区域由后台核对。
        PrivateAddressWatchTarget captureTarget; // 采集控制身份不依赖地址、页数、模块及导出草稿是否有效。
        const bool captureInstanceReady = (privateDraft || imageAttachmentDraft) &&
            m_privateFields->Prepare(captureTarget, false, false);
        const bool imageInstanceReady = imageAttachmentDraft && captureInstanceReady; // 继续不依赖位置草稿是否填写。
        const bool targetReady = launchDraft
            ? QFileInfo(m_image->text().trimmed()).isAbsolute() &&
                (m_export->text().trimmed().isEmpty() || ParseImageExecutionRva(m_export->text()).has_value())
            : privateDraft ? m_privateFields->Prepare(candidate, pageExecutionDraft || imageWriteDraft)
            : QFileInfo(m_image->text().trimmed()).isAbsolute() && !m_export->text().trimmed().isEmpty() &&
                (!imageAttachmentDraft || (imageInstanceReady &&
                    (siteKind != 7 || ParseImageExecutionRva(m_export->text()).has_value())));
        m_captureBinding->Update(imageAttachmentDraft, active, captureTarget.pid, captureTarget.creation,
            m_image->text().trimmed(), siteKind == 7 ? ParseImageExecutionRva(m_export->text()) : std::nullopt,
            siteKind == 6 ? m_export->text().trimmed() : QString(), !m_condition->text().trimmed().isEmpty());
        m_start->setEnabled(m_registered && !active && targetReady && !m_captureBinding->OwnsTarget()); // 同实例沿原采集绑定入口执行。
        const bool busy = m_queuedAction.has_value() || m_mutating; // 控制命令进行中阻止重复点击。
        const bool nxSession = active && m_result.breakpoint && m_result.breakpoint->rangeBytes &&
            !m_result.breakpoint->imageWritePages; // 映像写不开放私有NX追加范围入口。
        m_rangePane->setVisible(nxSession || (!active && pageExecutionDraft));
        m_rangePane->SetAvailable(nxSession && held && m_result.group &&
            m_result.group->state == native::GroupState::HeldComplete && !busy && !m_work->isBusy() &&
            !m_closing && !m_failed,
            nxSession && held ? QString() : sourceText(QStringLiteral("需要本会话持有完整的私有页执行停点。")));
        NativeExecutionCandidatesContext candidatesContext; // 本轮项目和强实例来自原worker快照，不读取草稿目录。
        candidatesContext.projectDirectory = m_memoryShown.projectDirectory;
        candidatesContext.sampleId = m_memoryShown.sampleId;
        candidatesContext.target = {m_result.pid, m_result.processCreationTime, m_result.attached};
        candidatesContext.nxBinding = nxSession;
        candidatesContext.fullHeld = held && m_result.group && m_result.group->state == native::GroupState::HeldComplete;
        m_candidatesPane->SetContext(candidatesContext, busy || m_work->isBusy() || m_closing || m_failed);
        m_candidatesPane->setVisible(nxSession || (!active && pageExecutionDraft));
        auto memoryView = m_memoryShown; // 动作资格与原读取结果身份分开。
        memoryView.busy = busy || m_work->isBusy();
        memoryView.closing = m_closing;
        m_memoryPane->Update(memoryView, active && held && m_result.group &&
            m_result.group->state == native::GroupState::HeldComplete, active);
        m_saveExecution->setEnabled(active && !busy && !m_work->isBusy() && !m_closing &&
            !m_memoryShown.projectDirectory.empty() && !m_executionShown.blocked &&
            (native::NativeExecutionFromOwnedStop(m_result).has_value() ||
                native::NativeImageWriteFromOwnedStop(m_result).has_value()));
        m_captureApi->setEnabled(active && m_result.attached && !busy && !m_work->isBusy() && !m_closing &&
            !m_failed && !m_memoryShown.projectDirectory.empty());
        m_captureApi->setAccessibleName(sourceText(QStringLiteral("采集同采样 API")));
        m_stopApi->setEnabled(m_apiCapturing && !m_closing);
        m_captureApi->setToolTip(m_captureApi->isEnabled()
            ? sourceText(QStringLiteral("确认另一来源实例，按所选时长采集并写入原项目与采样。"))
            : sourceText(QStringLiteral("需要已附加的原生会话及本轮项目采样；控制操作期间不可采集。")));
        const auto* imageWrite = m_result.breakpoint && m_result.breakpoint->imageWritePages && m_result.breakpoint->imageWrite
            ? &*m_result.breakpoint->imageWrite : nullptr; // 只引用同一原生结果中的冻结写事务。
        const bool imageWriteBefore = active && held && imageWrite && !imageWrite->completed; // 仅当前原Held写前事件限制控制。
        const bool canAdvance = !imageWriteBefore || imageWrite->advanceSupported; // 未知指令保持写前停。
        m_continue->setEnabled(active && held && canAdvance && !busy && !m_closing && !m_failed);
        m_pause->setEnabled(active && !busy && !m_closing && !m_failed && native::CanPauseDataWatchSession(m_result));
        m_followExecution->setEnabled(active && held && !busy && !m_work->isBusy() && !m_closing && !m_failed &&
            native::CanFollowDataWatchPrivateExecution(m_result));
        bool imageEntryValid = false; // 输入只参与资格；不把当前草稿投影成已经绑定的地址。
        const auto imageEntryAddress = m_imageEntry->text().trimmed().toULongLong(&imageEntryValid, 16); // 当前入口草稿。
        const bool canSelectImageEntry = active && held && m_result.group &&
            m_result.group->state == native::GroupState::HeldComplete && !imageWriteBefore &&
            ((currentImageWrite && imageWrite && imageWrite->completed) ||
                native::CanFollowDataWatchPrivateExecution(m_result)); // 两类原写入停点都复用同一转换入口。
        m_imageEntryLabel->setText(sourceText(QStringLiteral("精确映像执行入口")));
        m_imageEntry->setPlaceholderText(QStringLiteral("0x..."));
        m_imageEntry->setToolTip(sourceText(QStringLiteral("填写十六进制绝对入口地址；不使用原写入范围起点代替执行入口。")));
        m_imageEntryLabel->setVisible(canSelectImageEntry || m_runImageWrite);
        m_imageEntry->setVisible(canSelectImageEntry || m_runImageWrite);
        m_followImageExecution->setEnabled(canSelectImageEntry && imageEntryValid && imageEntryAddress &&
            !busy && !m_work->isBusy() && !m_closing && !m_failed);
        m_followImageExecution->setAccessibleName(sourceText(QStringLiteral("切换映像执行入口")));
        m_followImageExecution->setToolTip(sourceText(QStringLiteral("在当前完整停点内切换到填写的映像执行入口；转换后仍保持停止，继续由单独动作提交。")));
        const bool canStep = m_continue->isEnabled() && m_result.stopReason != native::NativeStopReason::ManualPause;
        m_step->setEnabled(canStep && (!imageWriteBefore ||
            static_cast<native::NativeStepMode>(m_stepMode->currentData().toInt()) != native::NativeStepMode::Out));
        if (auto* modes = qobject_cast<QStandardItemModel*>(m_stepMode->model()))
        {
            modes->item(2)->setEnabled(!imageWriteBefore); // 不改选中草稿；写前步出明确不可选。
        }
        const bool stepping = active && m_result.step && m_result.step->state == native::NativeStepState::Running;
        m_cancelStep->setEnabled(stepping && !busy && !m_closing && !m_failed);
        m_close->setEnabled(active && !m_closing); // 在途API仍可明确关闭，由原worker串行清退。
        const auto captureState = m_captureBinding->ToolbarState(); // 原采集通知已刷新绑定快照，按钮复用同份资格。
        if (m_captureBinding->OwnsTarget() && !active)
        {
            m_continue->setEnabled(captureState.canContinue);
            m_step->setEnabled(captureState.canStep &&
                (static_cast<native::NativeStepMode>(m_stepMode->currentData().toInt()) != native::NativeStepMode::Out ||
                    captureState.canStepOut));
            m_cancelStep->setEnabled(captureState.canCancel);
            if (auto* modes = qobject_cast<QStandardItemModel*>(m_stepMode->model()))
            {
                modes->item(2)->setEnabled(captureState.canStepOut); // 保留选中模式，不静默将Out换成Into。
            }
        }
        if (m_toolbar)
        {
            DataWatchToolbarState state; // 同一次UI回投生成资格，不额外调用owner.Query。
            state.pid = m_result.pid;
            state.creationTime = m_result.processCreationTime;
            state.processInstanceId = QString::fromStdString(m_result.processInstanceId);
            state.active = active;
            state.sessionId = QString::fromStdString(m_sessionIdentity.sessionId);
            state.epoch = QString::fromStdString(m_sessionIdentity.epoch);
            state.backendInstanceId = QString::fromStdString(m_sessionIdentity.backendInstanceId);
            state.sampleId = QString::fromStdString(m_sessionIdentity.sampleId);
            if (!m_sessionIdentity.sampleId.empty() && m_memoryShown.sampleId == m_sessionIdentity.sampleId)
            {
                state.projectDirectory = QString::fromStdWString(m_memoryShown.projectDirectory);
            }
            if (m_result.group && m_result.group->sampleId == m_sessionIdentity.sampleId &&
                m_result.group->sessionId == m_sessionIdentity.sessionId && m_result.group->epoch == m_sessionIdentity.epoch)
            {
                const auto& group = *m_result.group; // 只投影原停止组已发布的稳定身份，未形成组时保持未知。
                state.groupId = QString::fromStdString(group.groupId);
                state.stateRevision = group.stateRevision;
            }
            // 仅向共享工具条发布已由本轮条件结论认可的停点身份。
            if (held)
            {
                const auto* stop = native::DataWatchHeldStop(m_result); // 绑定原事件，供外部工具条冻结完整线程身份。
                if (stop && m_result.pending &&
                    m_result.pending->event == stop->event)
                {
                    const auto thread = std::find_if(m_result.frozenThreads.begin(), m_result.frozenThreads.end(),
                        [&](const auto& member)
                        {
                            return member.identity == stop->actualEventThread && member.tid == m_result.pending->tid &&
                                member.creationTime && member.identity.processInstanceId == m_result.processInstanceId;
                        }); // 责任事件、系统TID和冻结强线程身份必须指向同一个对象。
                    if (thread != m_result.frozenThreads.end())
                    {
                        state.heldTid = thread->tid;
                        state.heldThreadCreationTime = thread->creationTime;
                        state.heldThreadInstanceId = QString::fromStdString(thread->identity.threadId);
                    }
                }
            }
            if (m_result.pid)
            {
                state.target = QStringLiteral("PID %1 · FILETIME %2").arg(m_result.pid).arg(m_result.processCreationTime);
            }
            state.canContinue = m_continue->isEnabled();
            state.canPause = m_pause->isEnabled();
            state.canStep = canStep;
            state.canStepOut = canStep && !imageWriteBefore;
            state.canCancel = m_cancelStep->isEnabled();
            state.canDump = active && held && m_result.group && m_result.group->state == native::GroupState::HeldComplete &&
                !busy && !m_work->isBusy() && !m_closing && !m_memoryShown.projectDirectory.empty() && !m_memoryShown.memoryArchiveBlocked;
            state.canClose = m_close->isEnabled();
            if (m_captureBinding->OwnsTarget() && !active)
            {
                state = captureState; // 总览和图节点只得到本轮采样及原完整线程身份。
            }
            if (state != m_toolbar->state)
            {
                m_toolbar->state = std::move(state);
                if (m_toolbar->changed)
                {
                    m_toolbar->changed();
                }
            }
        }

        // Tooltip 和无障碍名称对应实际动作。禁用时解释当前资格。
        const auto actionHint = [](auto* button, const QString& name, const QString& disabled = {}) {
            button->setAccessibleName(name);
            button->setToolTip(button->isEnabled() || disabled.isEmpty() ? name : disabled);
        };
        actionHint(m_browse, sourceText(launchDraft ? QStringLiteral("选择普通 EXE") : imageAttachmentDraft ? QStringLiteral("选择模块") : QStringLiteral("选择合作程序")));
        actionHint(m_start, sourceText(imageWriteDraft ? QStringLiteral("映像页写前监控") : launchDraft ? QStringLiteral("启动 EXE 并停在入口") : imageAttachmentDraft ? QStringLiteral("附加并设置模块执行断点")
            : executionDraft ? QStringLiteral("启动私有执行监控") : QStringLiteral("启动写入监控")),
            sourceText(launchDraft ? QStringLiteral("请选择普通 AMD64 EXE；入口 RVA 可留空，填写时须为非零32位指令边界；本端须无活会话。")
                : imageWriteDraft ? QStringLiteral("需填写目标 PID、创建 FILETIME、4KiB对齐的映像页起点与正整数页数，且本端无活会话。")
                : imageAttachmentDraft ? QStringLiteral("需填写目标 PID、创建 FILETIME、模块绝对路径及精确导出名或非零RVA，且本端无活会话。")
                : pageExecutionDraft ? QStringLiteral("需填写目标 PID、创建 FILETIME 与4KiB对齐的私有页起点，且本端无活会话。")
                : privateDraft ? QStringLiteral("需填写目标 PID、创建 FILETIME 与私有地址，且本端无活会话。")
                : QStringLiteral("需选择合作程序并填写数据导出名，且本端无活会话。")));
        actionHint(m_continue, sourceText(QStringLiteral("继续当前停点")),
            sourceText(QStringLiteral("等待可继续的写入、执行或步进停点。")));
        actionHint(m_pause, sourceText(QStringLiteral("主动暂停原执行会话")),
            sourceText(QStringLiteral("需要正在运行且已武装的原生会话；已有停点、步进或恢复期间不能再次暂停。")));
        m_followExecution->setAccessibleName(sourceText(QStringLiteral("同址私有写转执行")));
        m_followExecution->setToolTip(sourceText(QStringLiteral("仅将当前完整写入停点的原私有 RWX 起点切换为单地址执行关注，不继续线程。沿用本轮冻结条件，仅后续真实执行命中求值；转换失败完整回滚，恢复未确认时使用关闭。")));
        actionHint(m_step, sourceText(QStringLiteral("执行所选原生步进")),
            sourceText(QStringLiteral("需持有当前停止事件及其线程身份。")));
        actionHint(m_cancelStep, sourceText(QStringLiteral("取消当前原生步进")),
            sourceText(QStringLiteral("当前没有正在运行的原生步进。")));
        m_stepMode->setToolTip(sourceText(QStringLiteral("步进当前停止事件的线程；跳出仅支持已核验的调用帧，失败时保留停点。")));
        if (active ? currentImageWrite : imageWriteDraft)
        {
            const auto hint = sourceText(QStringLiteral("已支持的单内存目标标量指令包括1/2/4/8字节MOV、整数读改写、交换及1字节SETcc，可继续或步入/步过受控推进；未知指令保持写前停止。真实TF完成并重新设防后形成新Held，再次继续才运行；写前不可步出。")); // 原控制按钮共用范围说明。
            m_continue->setToolTip(hint);
            m_step->setToolTip(hint);
            m_stepMode->setToolTip(hint);
            m_width->setToolTip(sourceText(QStringLiteral("映像写范围由页数决定，不使用硬件写入宽度。")));
        }
        actionHint(m_close, sourceText(currentImageExecution ? QStringLiteral("脱离模块执行监控")
            : m_runExecution ? QStringLiteral("脱离私有执行监控") : QStringLiteral("脱离写入监控")),
            sourceText(QStringLiteral("当前没有可关闭的写入监控会话。")));

        // 状态文本只观察当前控制回执。诊断码从原生返回，不以按钮状态推断。
        const auto state = m_result.status; // 忙时仍保留上次已知停点详情。
        auto status = active && held && !m_failed && !recovery && !m_closing &&
            m_result.stopReason == native::NativeStopReason::ManualPause
            ? sourceText(QStringLiteral("已主动暂停原执行会话"))
            : active && !m_failed && !recovery && !m_closing && m_result.armedPause &&
                m_result.armedPause->state == native::NativeArmedPauseState::Pending
                ? sourceText(QStringLiteral("正在等待原执行会话暂停事件"))
            : currentImageExecution
            ? (m_failed || recovery ? sourceText(QStringLiteral("模块执行监控需要恢复"))
                : state == native::NativeControlStatus::Rejected ? sourceText(QStringLiteral("模块执行监控操作被拒绝"))
                : state == native::NativeControlStatus::Ended ? sourceText(QStringLiteral("模块执行目标已退出"))
                : m_closing ? sourceText(QStringLiteral("正在脱离模块执行监控"))
                : stepping ? sourceText(QStringLiteral("正在执行原生步进"))
                : active && held && imageWrite ? sourceText(imageWrite->completed
                    ? QStringLiteral("映像写已完成，保持新停点") : QStringLiteral("已停在映像写入之前"))
                : active && held && native::IsDataWatchStepStop(m_result) ? sourceText(QStringLiteral("已停在原生步进事件"))
                : active && held ? sourceText(QStringLiteral("已停在模块执行入口尝试"))
                : active && waitingForModule ? sourceText(QStringLiteral("等待模块加载"))
                : active && armed ? sourceText(QStringLiteral("正在等待模块执行入口"))
                : active ? sourceText(QStringLiteral("正在绑定模块执行入口"))
                : sourceText(QStringLiteral("模块执行监控已脱离")))
            : m_runExecution
            ? (m_failed || recovery ? sourceText(QStringLiteral("私有执行监控需要恢复"))
                : state == native::NativeControlStatus::Rejected ? sourceText(QStringLiteral("私有执行监控操作被拒绝"))
                : state == native::NativeControlStatus::Ended ? sourceText(QStringLiteral("私有执行目标已退出"))
                : m_closing ? sourceText(QStringLiteral("正在脱离私有执行监控"))
                : stepping ? sourceText(QStringLiteral("正在执行原生步进"))
                : active && held && native::IsDataWatchStepStop(m_result) ? sourceText(QStringLiteral("已停在原生步进事件"))
                : active && held && m_result.breakpointHit && m_result.breakpointHit->dataChange
                    ? sourceText(QStringLiteral("已切换执行关注，原写入事件仍保持停止"))
                : active && held ? sourceText(QStringLiteral("已停在私有执行入口尝试"))
                : active && armed ? sourceText(QStringLiteral("正在等待私有执行入口"))
                : active ? sourceText(QStringLiteral("正在绑定私有执行入口"))
                : sourceText(QStringLiteral("私有执行监控已脱离")))
            : m_failed || recovery ? sourceText(QStringLiteral("写入监控需要恢复"))
            : state == native::NativeControlStatus::Rejected && !active ? sourceText(QStringLiteral("无法启动写入监控"))
            : state == native::NativeControlStatus::Rejected ? sourceText(QStringLiteral("写入监控操作被拒绝"))
            : state == native::NativeControlStatus::Ended ? sourceText(QStringLiteral("写入监控目标已退出"))
            : m_closing ? sourceText(QStringLiteral("正在脱离写入监控"))
            : stepping ? sourceText(QStringLiteral("正在执行原生步进"))
            : active && held && imageWrite ? sourceText(imageWrite->completed
                ? QStringLiteral("映像写已完成，保持新停点") : QStringLiteral("已停在映像写入之前"))
            : active && held && native::IsDataWatchStepStop(m_result) ? sourceText(QStringLiteral("已停在原生步进事件"))
            : active && held ? sourceText(QStringLiteral("已命中写入停点"))
            : active && armed ? sourceText(QStringLiteral("正在等待写入停点"))
            : active ? sourceText(QStringLiteral("正在绑定写入停点"))
            : state == native::NativeControlStatus::Idle ? sourceText(QStringLiteral("写入监控未开始"))
            : sourceText(QStringLiteral("写入监控已脱离"));
        if (m_apiStartupShown)
        {
            // 保留原native状态，在同一固定状态栏追加API来源阶段，关闭时仍显示脱离进度。
            status += QStringLiteral(" · ") + sourceText(QStringLiteral("最后确认的启动阶段：%1"))
                .arg(QString::fromLatin1(ks::winapi_monitor::CaptureStartupStageName(m_apiStartupShown->startup.stage)));
        }
        if (m_status->text() != status)
        {
            m_status->setText(status);
        }
        ks::ui::ApplyStatusRole(m_status, m_failed || recovery || state == native::NativeControlStatus::Rejected
            ? StatusRole::Error : held ? StatusRole::Warning : active ? StatusRole::Info : StatusRole::Idle);

        // 字段由冻结目标与本次原生停点生成，继续和关闭后仍可检查实际写入者。
        ks::ui::FieldDocument document;
        if (!m_executionShown.exceptionArchive.isNull())
        {
            document.field(QStringLiteral("原生异常历史"),
                QString::fromStdString(Ksword::Evidence::WriteJson(m_executionShown.exceptionArchive, 2))); // 原字段视图保留完整状态JSON。
        }
        m_captureBinding->AppendFields(document);
        if (!m_runImage.isEmpty() || m_runPrivate.pid)
        {
            document.section(m_runImageWrite ? QStringLiteral("映像写监控回执")
                : m_runImageAttachment || m_runSuspendedImage ? QStringLiteral("模块执行监控回执")
                : m_runExecution ? QStringLiteral("私有执行监控回执") : QStringLiteral("写入监控回执"))
                .field(QStringLiteral("关注宽度（字节）"), m_runExecution
                    ? sourceText(QStringLiteral("不适用（执行入口）")) : m_runImageWrite
                    ? sourceText(QStringLiteral("映像写范围由页数决定，不使用硬件写入宽度。")) : QString::number(m_runWidth))
                .field(QStringLiteral("数据绑定方式"), sourceText(m_runSuspendedImage ? QStringLiteral("启动 EXE 并停在入口") : m_runPrivate.pid
                    ? (m_runImageWrite ? QStringLiteral("映像页写前监控") : m_runImageAttachment ? (m_runImageRva ? QStringLiteral("已有模块RVA执行关注") : QStringLiteral("已有模块导出执行关注"))
                        : m_runPrivate.rangeBytes ? QStringLiteral("已有私有页执行关注")
                        : m_runExecution ? QStringLiteral("已有私有地址执行关注") : QStringLiteral("已有私有地址写关注"))
                    : m_runExecution ? QStringLiteral("指针导出的私有执行入口")
                    : m_runIndirect ? QStringLiteral("指针导出的私有区间") : QStringLiteral("映像数据导出")))
                .field(QStringLiteral("本次停点条件"), m_runCondition.isEmpty() ? sourceText(QStringLiteral("未设置")) : m_runCondition)
                .field(QStringLiteral("PID"), m_result.pid ? QString::number(m_result.pid) : QStringLiteral("—"))
                .field(QStringLiteral("进程创建 FILETIME"), m_result.processCreationTime ? QString::number(m_result.processCreationTime) : QStringLiteral("—"))
                .field(QStringLiteral("诊断阶段"), QString::fromLatin1(m_result.stage))
                .field(QStringLiteral("Win32 错误"), QString::number(m_result.win32Error));
            if (m_runPrivate.pid)
            {
                document.field(QStringLiteral("请求目标 PID"), QString::number(m_runPrivate.pid))
                    .field(QStringLiteral("请求创建 FILETIME"), QString::number(m_runPrivate.creation));
                if (!m_runImageAttachment)
                {
                    document.field(m_runImageWrite ? QStringLiteral("映像页起点") : QStringLiteral("私有地址"), QStringLiteral("0x%1").arg(m_runPrivate.address, 0, 16));
                }
            }
            if (!m_runImage.isEmpty())
            {
                document.field(m_runImageAttachment ? QStringLiteral("模块路径") : QStringLiteral("程序路径"), m_runImage)
                    .field(m_runSuspendedImage ? QStringLiteral("入口 RVA（可选）") : m_runImageRva ? QStringLiteral("模块 RVA") : QStringLiteral("数据导出名"),
                        m_runSuspendedImage && m_runExport.isEmpty() ? sourceText(QStringLiteral("PE AddressOfEntryPoint")) : m_runExport);
            }
        }
        if (waitingForModule)
        {
            // 待加载是当前绑定事实，不能以零地址冒充已装断点或覆盖范围。
            document.field(QStringLiteral("模块绑定状态"), sourceText(QStringLiteral("等待模块加载；设点成功前没有执行覆盖。")));
        }
        if (const auto& binding = m_result.breakpoint; binding && binding->address)
        {
            document.field(binding->imageWritePages ? QStringLiteral("映像页起点") : QStringLiteral("关注地址"),
                    QStringLiteral("0x%1").arg(binding->address, 0, 16))
                .field(QStringLiteral("已登记线程数"), QString::number(binding->enrolledThreads));
            if (currentImageExecution)
            {
                document.field(QStringLiteral("模块基址"), QStringLiteral("0x%1").arg(binding->moduleBase, 0, 16))
                    .field(QStringLiteral("模块 RVA"), QStringLiteral("0x%1").arg(binding->rva, 0, 16));
                if (binding->imageSha256)
                {
                    document.field(QStringLiteral("已核验装载文件 SHA-256"), QString::fromStdString(*binding->imageSha256));
                }
            }
            if (binding->rangeBytes)
            {
                // 范围是绑定起点，命中地址来自下方原生事件，两者不要求相等。
                document.field(binding->imageWritePages ? QStringLiteral("写关注范围（字节）") : QStringLiteral("执行关注范围（字节）"), QString::number(binding->rangeBytes))
                    .field(binding->imageWritePages ? QStringLiteral("写关注机制") : QStringLiteral("执行关注机制"), sourceText(binding->imageWritePages
                        ? QStringLiteral("页保护写异常／原生TF重新设防（不占用DR0）") : QStringLiteral("NX页异常／原生TF重新设防")));
            }
            if (binding->pointerExportAddress || binding->explicitPrivateAddress || binding->imageWritePages)
            {
                if (binding->pointerExportAddress)
                {
                    document.field(QStringLiteral("指针导出地址"), QStringLiteral("0x%1").arg(binding->pointerExportAddress, 0, 16));
                }
                document.field(binding->imageWritePages ? QStringLiteral("映像分配基址") : QStringLiteral("私有分配基址"), QStringLiteral("0x%1").arg(binding->allocationBase, 0, 16))
                    .field(QStringLiteral("绑定区域基址"), QStringLiteral("0x%1").arg(binding->regionBase, 0, 16))
                    .field(QStringLiteral("绑定区域字节数"), QString::number(binding->regionBytes))
                    .field(QStringLiteral("绑定区域保护"), QStringLiteral("0x%1").arg(binding->regionProtection, 0, 16))
                    .field(QStringLiteral("分配代次"), sourceText(QStringLiteral("未知")));
            }
        }
        if (const auto& launch = m_launchShown)
        {
            // 启动与API分别展示真实里程碑；入口武装不意味着此前TLS/loader已受监控。
            document.section(QStringLiteral("挂起启动回执"))
                .field(QStringLiteral("创建时挂起"), launch->createdSuspended ? QStringLiteral("是") : QStringLiteral("否"), true)
                .field(QStringLiteral("首次恢复前所有者已附加"), launch->ownerAttachedBeforeResume ? QStringLiteral("是") : QStringLiteral("否"), true)
                .field(QStringLiteral("首次恢复前入口已武装"), launch->breakpointArmedBeforeResume ? QStringLiteral("是") : QStringLiteral("否"), true)
                .field(QStringLiteral("初始挂起已释放"), launch->initialSuspendReleased ? QStringLiteral("是") : QStringLiteral("否"), true)
                .field(QStringLiteral("最早 TLS/loader 覆盖"), sourceText(QStringLiteral("未覆盖")))
                .field(QStringLiteral("API Agent 就绪"), sourceText(QStringLiteral("未知")))
                .field(QStringLiteral("诊断阶段"), QString::fromLatin1(launch->stage))
                .field(QStringLiteral("Win32 错误"), QString::number(launch->win32Error));
        }
        if (const auto& registers = m_result.registers)
        {
            // 同一次原生事件的寄存器保留原线程身份，编辑草稿不会刷新现场。
            document.section(QStringLiteral("命中线程寄存器"))
                .field(QStringLiteral("线程实例 ID"), QString::fromStdString(registers->thread.threadId));
            for (const auto& field : native::NativeStopRegisterFields)
            {
                // 原规范文档同时供搜索、复制和导出；不另建只读输入框。
                document.field(QString::fromLatin1(field.name).toUpper(),
                    QStringLiteral("0x%1").arg((*registers).*(field.value), 16, 16, QLatin1Char('0')));
            }
        }
        if (m_result.responsibility || m_result.registers || m_result.stack)
        {
            AppendNativeStopStackFields(document, m_result.stack); // 与上方当前寄存器取同一快照，不借最近命中补值。
        }
        if (!m_runCondition.isEmpty())
        {
            const auto& report = m_conditionReport; // 与冻结条件原文对应的三个真实计数。
            document.section(QStringLiteral("停点条件回执"))
                .field(QStringLiteral("真／假／未知次数"), QStringLiteral("%1 / %2 / %3")
                    .arg(report.trueCount).arg(report.falseCount).arg(report.unknownCount));
            if (const auto& decision = report.last)
            {
                const auto truth = decision->evaluation.truth; // 从求值器返回，不由继续状态推断。
                document.field(QStringLiteral("最近条件结论"), truth == rules::Truth::True ? sourceText(QStringLiteral("条件为真，命中停点"))
                    : truth == rules::Truth::False ? sourceText(QStringLiteral("条件为假")) : sourceText(QStringLiteral("条件未知")))
                    .field(QStringLiteral("条件事件序号"), QString::number(decision->event.serial))
                    .field(QStringLiteral("条件停止组"), QString::fromStdString(decision->groupId))
                    .field(QStringLiteral("条件求值时修订"), QString::number(decision->stateRevision));
                if (decision->evaluation.fault != rules::EvaluationFault::None)
                {
                    document.field(QStringLiteral("条件求值故障"), decision->evaluation.fault == rules::EvaluationFault::Budget
                        ? sourceText(QStringLiteral("超出求值预算"))
                        : decision->evaluation.fault == rules::EvaluationFault::DivisionByZero
                            ? sourceText(QStringLiteral("除数为零，条件未知")) : sourceText(QStringLiteral("求值输入无效")));
                    // 完整故障ID区分正则预算、输入和数值失败；名称仍来自共享求值器。
                    const auto fault = rules::EvaluationFaultId(decision->evaluation.fault); // 借用静态UTF-8诊断名。
                    document.field(QStringLiteral("诊断阶段"),
                        QString::fromLatin1(fault.data(), static_cast<qsizetype>(fault.size())));
                }
                if (decision->failureStage || decision->release == native::ReleaseResult::Continued)
                {
                    document.field(QStringLiteral("自动继续回执"), decision->failureStage
                        ? sourceText(QStringLiteral("继续未确认")) : sourceText(QStringLiteral("已自动继续")));
                    if (decision->failureStage)
                    {
                        // 清退会更新主诊断，条件区仍保留这笔自动继续的原始失败信息。
                        document.field(QStringLiteral("诊断阶段"), QString::fromLatin1(decision->failureStage))
                            .field(QStringLiteral("Win32 错误"), QString::number(decision->releaseError));
                    }
                }
            }
        }
        if (const auto& pause = m_result.armedPause)
        {
            // 主动中断回执独立于断点命中；被真实命中抢先时仍保留原暂停请求结果。
            document.section(QStringLiteral("主动暂停回执"))
                .field(QStringLiteral("请求 ID"), QString::fromStdString(pause->request.requestId))
                .field(QStringLiteral("主动暂停状态"), sourceText(
                    pause->state == native::NativeArmedPauseState::Pending ? QStringLiteral("等待暂停事件") :
                    pause->state == native::NativeArmedPauseState::Held ? QStringLiteral("已主动暂停") :
                    pause->state == native::NativeArmedPauseState::Preempted ? QStringLiteral("真实事件先于主动暂停") :
                    pause->state == native::NativeArmedPauseState::Cancelled ? QStringLiteral("暂停请求已取消") :
                    pause->state == native::NativeArmedPauseState::Ended ? QStringLiteral("目标已退出") :
                    pause->state == native::NativeArmedPauseState::RecoveryRequired ? QStringLiteral("需要恢复") :
                    QStringLiteral("暂停请求被拒绝")))
                .field(QStringLiteral("诊断阶段"), QString::fromLatin1(pause->stage))
                .field(QStringLiteral("Win32 错误"), QString::number(pause->win32Error));
            if (pause->event)
            {
                document.field(QStringLiteral("原生事件序号"), QString::number(pause->event->serial));
            }
        }
        if (const auto& follow = m_result.executionFollow; !m_runImageWrite && follow)
        {
            document.section(QStringLiteral("同址写转执行回执"))
                .field(QStringLiteral("请求 ID"), QString::fromStdString(follow->request.stop.requestId))
                .field(QStringLiteral("转换已确认"), follow->converted ? QStringLiteral("是") : QStringLiteral("否"), true)
                .field(QStringLiteral("失败回滚已确认"), follow->rollbackComplete ? QStringLiteral("是") : QStringLiteral("否"), true)
                .field(QStringLiteral("诊断阶段"), QString::fromLatin1(follow->stage))
                .field(QStringLiteral("Win32 错误"), QString::number(follow->win32Error))
                .field(QStringLiteral("关注地址"), QStringLiteral("0x%1").arg(follow->request.address, 0, 16));
            document.note(QStringLiteral("转换本身不是执行证据，原写入事件不会变成执行入口尝试。"));
        }
        if (const auto& follow = m_result.imageExecutionFollow)
        {
            // 读取本次原事务，不用后续编辑或原写入事件冒充执行命中。
            const auto& stop = follow->request.stop; // 原转换请求的授权来源，不从当前停止组补入。
            document.section(QStringLiteral("映像执行入口转换回执"))
                .field(QStringLiteral("请求 ID"), QString::fromStdString(stop.requestId))
                .field(QStringLiteral("转换已确认"), follow->converted ? QStringLiteral("是") : QStringLiteral("否"), true)
                .field(QStringLiteral("失败回滚已确认"), follow->rollbackComplete ? QStringLiteral("是") : QStringLiteral("否"), true)
                .field(QStringLiteral("诊断阶段"), QString::fromLatin1(follow->stage))
                .field(QStringLiteral("Win32 错误"), QString::number(follow->win32Error))
                .field(QStringLiteral("原绑定地址"), QStringLiteral("0x%1").arg(follow->previousAddress, 0, 16))
                .field(QStringLiteral("停止组 ID"), QString::fromStdString(stop.groupId))
                .field(QStringLiteral("停点 ID"), QString::fromStdString(stop.stopId))
                .field(QStringLiteral("状态修订"), QString::number(stop.expectedStateRevision))
                .field(QStringLiteral("后端实例 ID"), QString::fromStdString(stop.event.backendInstanceId))
                .field(QStringLiteral("原生事件序号"), QString::number(stop.event.serial));
            // 显式普通映像重绑使用模块和RVA/导出；不把空address显示成实际执行入口。
            if (!follow->request.modulePath.empty())
            {
                document.field(QStringLiteral("模块路径"), QString::fromStdWString(follow->request.modulePath));
                if (follow->request.rva)
                {
                    document.field(QStringLiteral("模块 RVA"), QStringLiteral("0x%1").arg(*follow->request.rva, 0, 16));
                }
                else
                {
                    document.field(QStringLiteral("精确 PE 导出名"), QString::fromStdString(follow->request.exactExport));
                }
            }
            else
            {
                document.field(QStringLiteral("关注地址"), QStringLiteral("0x%1").arg(follow->request.address, 0, 16));
            }
            document.note(QStringLiteral("转换本身不是执行证据，原写入事件不会变成执行入口尝试。"));
        }
        if (m_lastImageWriteStop)
        {
            // 写事务独立保留；转换后或命中另一个执行入口时，不用新绑定覆盖原字节及事件来源。
            AppendNativeImageWriteFields(document, *m_lastImageWriteStop);
            AppendThreadEnrollment(document, &*m_lastImageWriteStop);
            if (m_lastImageWriteStop->stack != m_result.stack)
            {
                AppendNativeStopStackFields(document, m_lastImageWriteStop->stack);
            }
        }
        if (m_lastStop)
        {
            // 普通数据命中与执行入口尝试保留自己的快照，不替代最近映像写事务。
            const auto* hit = m_lastStop->breakpointHit ? &*m_lastStop->breakpointHit : nullptr; // 普通DR0命中可为空。
            const auto& threads = m_lastStop->frozenThreads; // 使用命中时保存的线程组。
            auto thread = threads.end(); // 未能强身份匹配时不猜线程归属。
            if (m_lastStop->group && m_lastStop->group->origin)
            {
                const auto& threadId = m_lastStop->group->origin->threadId; // 普通事件使用原停止组的强线程ID。
                thread = std::find_if(threads.begin(), threads.end(),
                    [&](const auto& member) { return member.identity.threadId == threadId; });
            }
            if (hit && hit->dataChange)
            {
                document.section(QStringLiteral("最近写入停点"))
                    .field(QStringLiteral("变化字节掩码"), QString::number(hit->dataChange->changedByteMask));
            }
            else if (hit)
            {
                document.section(QStringLiteral("最近执行入口尝试"))
                    .field(QStringLiteral("指令地址"), QStringLiteral("0x%1").arg(hit->address, 0, 16));
            }
            if (thread != threads.end())
            {
                document.field(QStringLiteral("命中线程 TID"), QString::number(thread->tid))
                    .field(QStringLiteral("线程创建 FILETIME"), QString::number(thread->creationTime));
            }
            AppendThreadEnrollment(document, &*m_lastStop); // 最近命中只读自己的冻结来源，不能拿当前step补值。
            if (m_lastStop->stack != m_result.stack)
            {
                AppendNativeStopStackFields(document, m_lastStop->stack); // 继续或步进后保留原命中栈，隶属最近停点分区。
            }
        }
        if (const auto& step = m_result.step)
        {
            // 回执始终属于实际提交的请求；地址为机器指令坐标，不冒充源码行。
            document.section(QStringLiteral("原生步进回执"));
            AppendNativeStepFields(document, *step); // 三种控制入口共用实际回执字段，避免独立维护过期投影。
            const bool sameEvent = step->observedEvent && step->stopGroupId && m_result.pending &&
                m_result.group && *step->observedEvent == m_result.pending->event &&
                *step->stopGroupId == m_result.group->groupId; // 旧步进回执不能领取后来事件的登记来源。
            AppendThreadEnrollment(document, sameEvent ? &m_result : nullptr);
        }
        if (!m_runDefinition.isEmpty())
        {
            document.field(QStringLiteral("断点定义 ID"), m_runDefinition); // 保存本轮来源，不受列表选区影响。
        }
        if (m_result.breakpoint && !m_result.breakpoint->imageWritePages && !m_result.breakpoint->executionRanges.empty())
        {
            document.section(QStringLiteral("已纳入执行范围"));
            for (const auto& range : m_result.breakpoint->executionRanges)
            {
                document.field(QStringLiteral("范围起点 / 字节数 / 分配基址"),
                    QStringLiteral("0x%1 / %2 / 0x%3").arg(range.base, 0, 16).arg(range.bytes)
                        .arg(range.allocationBase, 0, 16));
            }
        }
        if (const auto& added = m_result.executionRange; !m_runImageWrite && added)
        {
            document.section(QStringLiteral("执行范围纳入回执"))
                .field(QStringLiteral("请求 ID"), QString::fromStdString(added->request.stop.requestId))
                .field(QStringLiteral("新范围起点"), QStringLiteral("0x%1").arg(added->request.address, 0, 16))
                .field(QStringLiteral("范围字节数"), QString::number(added->request.bytes))
                .field(QStringLiteral("范围已纳入"), added->added ? QStringLiteral("是") : QStringLiteral("否"), true)
                .field(QStringLiteral("新增范围回滚完整"), added->rollbackComplete ? QStringLiteral("是") : QStringLiteral("否"), true)
                .field(QStringLiteral("诊断阶段"), QString::fromLatin1(added->stage))
                .field(QStringLiteral("Win32 错误"), QString::number(added->win32Error));
        }
        ProcessGroupMemoryPane::Append(document, m_memoryShown);
        if (m_apiShown)
        {
            NativeSessionApiPane::AppendFields(document, *m_apiShown); // 搜索、复制和导出使用同一份规范文档。
        }
        if (m_apiStartupShown)
        {
            NativeSessionApiPane::AppendProgress(document, *m_apiStartupShown); // 原状态区运行时可回查本次身份。
        }
        if (m_apiCheckpointShown && m_apiRulesShown)
        {
            NativeSessionApiPane::AppendCheckpoint(document, *m_apiCheckpointShown, *m_apiRulesShown);
        }
        if (m_apiTransfersShown)
        {
            const auto& transfers = *m_apiTransfersShown; // 使用worker发布的累计数和最近转移坐标。
            AppendApiTransferProgress(document, transfers.candidateCount, transfers.evictedWrites,
                transfers.recent.empty() ? nullptr : &transfers.recent.back(),
                transfers.networkTraffic.type() == Ksword::Evidence::JsonType::Null ? QString() :
                    QString::fromStdString(Ksword::Evidence::WriteJson(transfers.networkTraffic)),
                transfers.agentEtw.type() == Ksword::Evidence::JsonType::Null ? QString() :
                    QString::fromStdString(Ksword::Evidence::WriteJson(transfers.agentEtw)));
            AppendApiApcProgress(document, transfers.apcCandidateCount,
                transfers.recentApc.empty() ? nullptr : &transfers.recentApc.back());
            AppendApiContextProgress(document, transfers.contextCandidateCount,
                transfers.recentContext.empty() ? nullptr : &transfers.recentContext.back());
        }
        if (const auto observed = native::NativeExecutionFromOwnedStop(m_result))
        {
            document.section(QStringLiteral("当前执行观测"))
                .field(QStringLiteral("执行观测类型"), observed->kind == native::NativeExecutionKind::InstructionCompleted
                    ? QStringLiteral("单指令已完成") : QStringLiteral("执行入口尝试"), true)
                .field(QStringLiteral("指令地址"), QStringLiteral("0x%1").arg(observed->instructionAddress, 0, 16))
                .field(QStringLiteral("原生事件序号"), QString::number(observed->event.serial));
        }
        if (m_executionShown.receipt || !m_executionShown.result)
        {
            document.section(QStringLiteral("原生停点证据归档回执"))
                .field(QStringLiteral("项目结果"), QString::fromLatin1(m_executionShown.result.detail))
                .field(QStringLiteral("Win32 错误"), QString::number(m_executionShown.result.nativeError))
                .field(QStringLiteral("同事件原坐标"), m_executionShown.duplicate ? QStringLiteral("是") : QStringLiteral("否"), true)
                .field(QStringLiteral("停点证据追加停止"), m_executionShown.blocked ? QStringLiteral("是") : QStringLiteral("否"), true);
            if (m_executionShown.duplicate && m_executionShown.blockedFailure)
            {
                const auto& failure = *m_executionShown.blockedFailure; // 原成功坐标与后续坏尾原因同时可查。
                document.field(QStringLiteral("首次停点证据阻断"), QString::fromLatin1(failure.result.detail))
                    .field(QStringLiteral("Win32 错误"), QString::number(failure.result.nativeError));
                if (failure.receipt)
                {
                    document.field(QStringLiteral("阻断段号"), QString::number(failure.receipt->ordinal));
                    for (const auto* boundary : {&failure.receipt->raw.written, &failure.receipt->raw.flushed})
                    {
                        document.field(boundary == &failure.receipt->raw.written
                                ? QStringLiteral("停点证据阻断写入坐标") : QStringLiteral("停点证据阻断刷盘坐标"),
                            *boundary ? QStringLiteral("%1 / %2 / %3").arg((*boundary)->byteOffset)
                                .arg((*boundary)->blockOrdinal).arg((*boundary)->lastSequence) : QStringLiteral("未取得"));
                    }
                }
            }
            if (const auto& observed = m_executionShown.observation)
            {
                document.field(QStringLiteral("后端实例 ID"), QString::fromStdString(observed->event.backendInstanceId))
                    .field(QStringLiteral("原生事件序号"), QString::number(observed->event.serial))
                    .field(QStringLiteral("PID"), QString::number(observed->pid))
                    .field(QStringLiteral("创建 FILETIME"), QString::number(observed->processCreationFileTime))
                    .field(QStringLiteral("线程 TID"), QString::number(observed->thread.tid))
                    .field(QStringLiteral("线程创建 FILETIME"), QString::number(observed->thread.creationTime));
            }
            if (const auto& observed = m_executionShown.imageWriteObservation)
            {
                const auto& write = observed->write; // 使用点击保存时冻结的写事务，不读取后续停点。
                document.section(QStringLiteral("已归档映像写事务"))
                    .field(QStringLiteral("后端实例 ID"), QString::fromStdString(observed->event.backendInstanceId))
                    .field(QStringLiteral("原生事件序号"), QString::number(observed->event.serial))
                    .field(QStringLiteral("PID"), QString::number(observed->pid))
                    .field(QStringLiteral("线程 TID"), QString::number(observed->thread.tid))
                    .field(QStringLiteral("线程创建 FILETIME"), QString::number(observed->thread.creationTime))
                    .field(QStringLiteral("写事务序号"), QString::number(write.sequence))
                    .field(QStringLiteral("映像写阶段"), sourceText(write.completed
                        ? QStringLiteral("写后字节已读取") : QStringLiteral("写入之前")), true)
                    .field(QStringLiteral("指令地址"), QStringLiteral("0x%1").arg(write.instructionAddress, 0, 16))
                    .field(QStringLiteral("写故障地址"), QStringLiteral("0x%1").arg(write.faultAddress, 0, 16));
                if (write.advanceSupported)
                {
                    document.field(QStringLiteral("实际写入地址"), QStringLiteral("0x%1").arg(write.writeAddress, 0, 16))
                        .field(QStringLiteral("写前字节"), FormatImageWriteBytes(write.before))
                        .field(QStringLiteral("写后字节"), write.completed
                            ? FormatImageWriteBytes(write.after) : sourceText(QStringLiteral("尚未取得")));
                }
            }
            if (const auto& saved = m_executionShown.receipt)
            {
                document.field(QStringLiteral("raw-native 段号"), QString::number(saved->ordinal))
                    .field(QStringLiteral("同步回读核验"), saved->verified ? QStringLiteral("是") : QStringLiteral("否"), true)
                    .field(QStringLiteral("SHA-256"), QString::fromStdString(saved->sha256));
                for (const auto* boundary : {&saved->raw.written, &saved->raw.flushed})
                {
                    document.field(boundary == &saved->raw.written ? QStringLiteral("原生证据写入坐标") : QStringLiteral("原生证据刷盘坐标"),
                        *boundary ? QStringLiteral("%1 / %2 / %3").arg((*boundary)->byteOffset)
                            .arg((*boundary)->blockOrdinal).arg((*boundary)->lastSequence) : QStringLiteral("未取得"));
                }
            }
        }
        m_fields->setDocument(document);
    }

    void DataWriteWatchPage::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event->type() == QEvent::LanguageChange && m_work)
        {
            refresh();
        }
    }
}

QWidget* CreateDataWriteWatchPage(QWidget* parent, std::shared_ptr<DataWatchToolbarPort> toolbar)
{
    return new DataWriteWatchPage(parent, std::move(toolbar));
}

// 输入统一页骨架，原参数/动作进入共享栏；返回同一个实时控制器的状态正文。
QWidget* CreateDataWriteWatchPage(QWidget* parent, std::shared_ptr<DataWatchToolbarPort> toolbar,
    ks::ui::ParameterWorkspace* sharedWorkspace)
{
    return new DataWriteWatchPage(parent, std::move(toolbar), sharedWorkspace);
}
}
