#pragma once

#include "PassiveApiCaptureOwner.h"
#include "BehaviorAnalysisStartPanel.h"
#include "CaptureEndState.h" // 结束阶段与没完成的收尾项，运行屏与会话详情共用。

#include <QPointer>
#include <QWidget>
#include <functional>

class QDialog;
class QLabel;
class QGroupBox;
class QTimer;
class QSpinBox;
class QCheckBox;
class QComboBox;

namespace ks::ui
{
    class AsyncOperation;
    class StructuredFieldView;
    class RetainedCleanupJob;
    struct FieldDocument;
}

namespace ks::behavior_analysis
{
    struct ApiCaptureToolbarState
    {
        bool canPause = false; // 仅当前监控轮次可请求全局暂停。
        bool canContinue = false; // 仅原控制器存在暂停意图时可恢复。
        bool canStop = false; // 停止监控的实际资格，含收尾重试。
        bool canDisconnect = false; // 来自当前owner真实成员的网络阻断资格。
        bool canRestoreNetwork = false; // 本轮自有策略或在途断开意图可恢复。
        QString networkStatus; // 显示请求、真实策略与失败状态，不冒充停止抓包。
    };

    struct ApiCaptureMemberState
    {
        QString manifest; // 本轮请求冻结的项目路径，与正在查看的历史目录分别核对。
        QString projectId; // 原采集请求真实项目，不使用当前编辑草稿。
        Ksword::BehaviorAnalysis::ApiTransferControl::MemberState member; // 原worker的typed状态和强实例身份。
    };

    // 监控会话控制器：协调开始面板提交的草稿和本端后台所有者；本身不显示界面，
    // 只把采集选项分区借给开始面板，并按需打开“会话详情”窗口。
    class PassiveApiCapturePane final : public QWidget
    {
    public:
        // 不读取文件；建立采集选项控件、后台登记和定时刷新。
        explicit PassiveApiCapturePane(QWidget* parent);
        // 提前阻断跨线程回投并请求读端完成收尾。
        ~PassiveApiCapturePane() override;
        // 切换待提交项目或更新相邻动作门禁，不改变正在采样的已冻结归属。
        void setContext(const QString& manifest, const QString& projectId, const QString& revisionId,
            bool etwBusy, bool readingArchive);
        // 禁止在本端创建两个并行采集所有者（包括打开和收尾阶段）。
        bool busy() const noexcept { return m_busy; }
        bool targetPreparationPending() const noexcept { return m_resolvingTarget; } // 单次准备期间禁重复添加。
        // 开始面板与添加窗口共用拒绝原因；运行中追加只允许当前原项目和活动owner。
        QString targetSubmissionDisabledReason() const;
        // 借用已发布的档案水位，实际读包仍由总览后台读侧核验。
        const PassiveApiCaptureReceipt& archiveReceipt() const noexcept { return m_receipt; }
        // 本轮启动/运行状态；首次归档前也不能借上一采样冒充当前实时来源。
        const PassiveApiCaptureReceipt& currentReceipt() const noexcept { return m_currentReceipt; }
        // 输入强实例，读取当前或保留原owner实际责任；不受忙碌/停止动作资格限制。
        bool captureOwnsTarget(std::uint32_t pid, std::uint64_t creation) const;
        // 返回匹配owner已发布的真实回执；旧结果owner仍须逐项匹配，不借archiveReceipt猜测。
        std::optional<PassiveApiCaptureReceipt> captureOwnerReceipt(std::uint32_t pid, std::uint64_t creation) const;
        // 一行可读摘要：“正在监控 · 已记录 N 条”等，供开始面板状态行和监控页使用。
        QString summary() const;
        // 工具条读取本页已有动作资格，不查询进程或建立第二个owner。
        ApiCaptureToolbarState toolbarState() const;
        // 显式转交当前采样的全局暂停意图；返回是否已被原owner接收。
        bool requestTransferPause(bool paused);
        // 图与工具条只读当前原owner成员，返回独立值；不把来源PID当作已控制成员。
        std::optional<ApiCaptureMemberState> transferMember(quint32 pid, quint64 creationTime) const;
        // 返回当前会话的全部活动成员（附本轮项目归属）；停止中或没有会话时为空，不查询目标进程。
        QVector<ApiCaptureMemberState> transferMembers() const;
        // 转交同一成员动作并刷新原状态，返回请求受理而非完成状态。
        bool requestTransferMember(const ApiCaptureMemberState& expected,
            Ksword::BehaviorAnalysis::ApiTransferControl::MemberAction action);
        // 图和工具条读取同一强线程typed事实，不查询现场或从历史文档补造能力。
        std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ThreadState> transferThread(
            const Ksword::BehaviorAnalysis::ApiTransferControl::ThreadTarget& target) const;
        // 显式所选线程转交原owner；冻结项目与目录，返回请求受理而非已暂停/恢复。
        bool requestTransferThread(const ApiCaptureMemberState& expected,
            const Ksword::BehaviorAnalysis::ApiTransferControl::ThreadTarget& target,
            Ksword::BehaviorAnalysis::ApiTransferControl::ThreadAction action);
        // 正式断点编辑器读取同一采样的原生执行成员，不创建另一采集或调试owner。
        std::optional<CaptureExecutionSnapshot> captureExecution(quint32 pid, quint64 creationTime) const;
        // 最后一次结果owner保留停止后的终态；与活动成员读取及动作资格分离。
        std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionState> captureExecutionState(
            const CaptureExecutionSnapshot& expected) const;
        // 转交原完整显示快照和显式动作；返回实际受理请求，不表示已绑定或已继续。
        std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionRequest> requestCaptureExecution(
            const CaptureExecutionSnapshot& expected,
            Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionAction action,
            const QString& modulePath, std::optional<std::uint32_t> rva, const QString& exactExport);
        // 转交当前采样停止与收尾（收尾待重试时即重试收尾），调用方不能指定历史记录作为目标。
        // 传出：已发出请求时返回空串；不能执行时返回已翻译的原因，调用方写进状态行。
        QString stopCapture();
        // —— 结束监控的显示状态（实现见 PassiveApiCapturePane.End.cpp）——
        // 当前结束阶段；只读已发布回执与本端停止标志，不查询后台。
        CaptureEndPhase endPhase() const;
        // 正在结束或正在重试收尾时的当前步骤（已翻译，如“等待目标归还、保存剩余记录”）；其余阶段返回空串。
        QString endStepText() const;
        // 收尾待重试（或正在重试）时没完成的收尾项；其余阶段返回空列表。收尾说明原文按文本与语言缓存解析结果。
        QVector<CaptureCleanupItem> pendingCleanupItems() const;
        // —— 启动进度（实现见 PassiveApiCapturePane.cpp / PassiveApiCapturePane.Start.cpp）——
        // StartupProgress：实时监控已受理、尚未就绪时的启动进度；开始面板与运行屏的进度行共用同一份值。
        struct StartupProgress
        {
            int step = 0; // 已完成的步骤数；0 表示还没有完成任何步骤。
            int total = 0; // 步骤总数；0 表示不在启动阶段，进度行应收起。
            QString stage; // 当前阶段的已翻译短标签，如“已准备监控配置”。
            bool operator==(const StartupProgress&) const = default;
        };
        // 读取当前启动进度；只读已发布回执与本端标志，不查询后台。
        StartupProgress startupProgress() const;
        // 启动阶段的取消：请求原会话停止并撤销已做的准备；没有在进行的监控或已在停止时不做任何事。
        // 开始面板与运行屏进度行的取消按钮共用这一入口。
        void cancelStartup();
        // 兼容旧入口：开始面板已固定提供“启动程序”等方式，这里不再切换任何来源。
        void focusExecutableSource();
        // 开始面板与添加窗口共用的显式入口；运行中提交给原采样，不创建第二owner。
        void submitStartDraft(const AnalysisStartDraft& draft);
        // 创建“采集选项”分区交给开始面板；parent 为开始面板时同时接上启动进度与收尾入口。
        QWidget* takeLiveOptions(QWidget* parent);
        // 转交当前owner网络意图，冻结真实成员；返回是否受理，不执行UI线程系统调用。
        bool requestNetworkIsolation(bool disconnected);
        // 打开“会话详情”窗口（本次或最近一次监控的完整状态、来源与规则命中）；已打开时置前。
        // 入参 anchor：父窗口，空时使用本控件所在窗口。实现见 PassiveApiCaptureSessionDetails.cpp。
        void showSessionDetails(QWidget* anchor = nullptr);
        // 是否有可显示的会话详情（开始过至少一次监控）。
        bool hasSessionDetails() const noexcept { return m_owner != nullptr; }

        std::function<void()> statusChanged; // 让总览同步工具提示和底栏。
        // 启动进度（startupProgress 的值）变化时调用，运行屏据此刷新进度行；回调里不得修改本控制器状态。
        std::function<void()> startupProgressChanged;
        std::function<void(const SampleRequest&)> registered; // 刷新现有项目目录，不切换用户当前页。
        // 宿主提供查看上下文的禁用原因；无输入，空文本表示可提交，不执行现场查询或改变草稿。
        std::function<QString()> targetContextDisabledReason;
        std::function<void(const SampleRequest&)> openArchive; // 调用现有归档入口，不另建结果页。

    protected:
        // 语言改变后重译控件与值回执，不改输入草稿。
        void changeEvent(QEvent* event) override;

    private:
        // 用开始面板冻结的草稿组成请求；参数不完整时不提交任务。
        void start();
        // 向当前所有者发出一次停止请求，等待同一所有者真实收尾。
        void stop();
        // 从共享值读取后台进度；只在有变化时重绘文档。
        void readProgress();
        // 接收工作线程终态或异常回执，释放下一次显式启动资格。
        void finish(const PassiveApiCaptureReceipt& receipt, bool abnormal = false);
        // 固定文案、字段标签和悬停释义由当前语言决定。
        void retranslate();
        // 本次按钮资格及禁用原因与点击守卫共用；同时刷新开始面板的进度与收尾入口。
        void updateControls();
        QString startDisabledReason() const;
        bool canOpenArchive() const;
        // 参数冻结完成后启动唯一原owner。
        void beginRequest(PassiveApiCaptureRequest request);
        // 新起点线程解析/字节解析完成后的值回投；实例和现场操作仍交原worker核验。
        void consumeStartDraft(const AnalysisStartDraft& draft,
            std::optional<Ksword::BehaviorAnalysis::ApiTargetRequest> target, const QString& error);
        // 返回最近目标及先前失败/未清目标的阶段和进程身份，不把排队当作就绪。
        QString targetSummary() const;
        // 仅投影本轮入口与API收尾事实；传出摘要和字段详情共用的恢复状态，不执行恢复。
        QString cleanupSummary() const;
        // 会话详情的主文档（状态、来源、规则命中）；实现见 PassiveApiCapturePane.cpp。
        ks::ui::FieldDocument receiptDocument() const;
        // 会话详情的“自动跟踪”树文档；实现见 PassiveApiCaptureSessionDetails.cpp。
        ks::ui::FieldDocument handoffDocument() const;
        // 若会话详情窗口已打开，用最新回执刷新它；未打开时不做任何工作。
        void renderReceipt();
        // 把启动阶段、禁用原因对应的收尾入口推给开始面板（若已接上）；启动进度变化时调用 startupProgressChanged。
        // 实现见 PassiveApiCapturePane.Start.cpp。
        void publishStartPanelState();
        // 会话详情追加“没完成的收尾”分区（类别 → 说明）；不在收尾待重试时不追加。实现见 PassiveApiCapturePane.End.cpp。
        void appendPendingCleanup(ks::ui::FieldDocument& document) const;

        ks::ui::AsyncOperation* m_operation = nullptr; // 单次启动对应单个后台任务。
        ks::ui::AsyncOperation* m_targetOperation = nullptr; // 单个在途起点解析任务，不拥有采样或原生控制器。
        bool m_resolvingTarget = false; // 解析期间避免重复提交，失败保留全部草稿。
        quint64 m_nextTargetRequest = 0; // 同页面单调请求号，防止重放一次注入。
        std::optional<AnalysisStartDraft> m_startDraft; // 本次点击冻结的起点。
        std::optional<Ksword::BehaviorAnalysis::ApiTargetRequest> m_startTarget; // 初始线程或shellcode的真实范围请求。
        QTimer* m_preview = nullptr; // 只刷新值回执，不执行 I/O。
        QLabel* m_durationLabel = nullptr; // 监控时长的可见标签。
        QSpinBox* m_duration = nullptr; // 秒数草稿，零表示持续，有限区间从就绪起算。
        QCheckBox* m_autoTransfer = nullptr; // 启动冻结：自动跟踪被注入的目标。
        QLabel* m_networkTrafficLabel = nullptr; // 网络采集方式的可见标签。
        QComboBox* m_networkTraffic = nullptr; // 网络采集方式，默认关闭。
        QCheckBox* m_captureAgentEtw = nullptr; // 同时采集 ETW 事件，运行期间冻结。
        QCheckBox* m_captureScreenshots = nullptr; // 保存目标窗口截图，默认关闭，运行期间冻结。
        QGroupBox* m_optionsGroup = nullptr; // “采集选项”分区，交给开始面板显示。
        QPointer<BehaviorAnalysisStartPanel> m_startPanel; // 接收启动进度与收尾入口的开始面板。
        QPointer<QDialog> m_detailsWindow; // 已打开的会话详情窗口。
        ks::ui::StructuredFieldView* m_detailsFields = nullptr; // 会话详情窗口的主字段视图（随窗口销毁）。
        ks::ui::StructuredFieldView* m_detailsHandoff = nullptr; // 会话详情窗口的自动跟踪树（随窗口销毁）。
        PassiveApiCaptureRequest m_context; // 下一次开始时冻结的项目身份。
        std::shared_ptr<PassiveApiCaptureOwner> m_owner; // 当前或最近一次本端请求。
        std::shared_ptr<ks::ui::RetainedCleanupJob> m_cleanupJob; // 关页后沿既有全局入口显式重试原worker。
        std::shared_ptr<PassiveApiCaptureOwner> m_resultOwner; // 已提交回执实际所属的请求。
        PassiveApiCaptureReceipt m_receipt; // 上次发布到 UI 的值。
        PassiveApiCaptureReceipt m_currentReceipt; // 当前请求的启动与失败回执，不冒用旧归档身份。
        quint64 m_liveCoverageRevision = 0; // 当前请求的就绪修订，不替换上次已归档结果。
        QString m_announced; // 已通知现有目录的本次采样 ID。
        QString m_startError; // 未登记采样时的独立失败说明（已翻译）。
        bool m_registered = false; // 两个真实后台登记都已取得。
        bool m_busy = false; // 有已受理的开始或收尾。
        bool m_stopping = false; // 本端已经请求收尾。
        bool m_failed = false; // 后台异常或启动失败；不覆盖已提交证据。
        bool m_etwBusy = false; // ETW 的真实占用及待恢复责任。
        bool m_readingArchive = false; // 档案查看入口正处理另一请求。
        bool m_canPause = false; // 暂停全部成员的当前资格（由 updateControls 计算）。
        bool m_canContinue = false; // 继续全部成员的当前资格。
        bool m_canStop = false; // 停止监控或重试收尾的当前资格。
        mutable QString m_cleanupItemsJson; // 上次解析的收尾说明原文，原文不变时复用解析结果。
        mutable QString m_cleanupItemsLanguage; // 上次解析时的界面语言，切换语言后重新翻译。
        mutable QVector<CaptureCleanupItem> m_cleanupItemsCache; // 上次从收尾说明解析出的收尾项。
        StartupProgress m_publishedStartupProgress; // 上次通知出去的启动进度；值不变时不重复调用 startupProgressChanged。
    };
}
