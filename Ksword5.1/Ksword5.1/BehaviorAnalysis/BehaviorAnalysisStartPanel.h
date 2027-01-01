#pragma once

#include <QWidget>
#include <QString>
#include "../ksword/process/process.h"
#include <array>
#include <functional>
#include <vector>

class QCheckBox;
class QComboBox;
class QEvent;
class QGroupBox;
class QLineEdit;
class QLabel;
class QPushButton;
class QStackedWidget;
class QRadioButton;

namespace ks::ui
{
    class ParameterWorkspace;
    class AsyncOperation;
    class InlineProgressStrip;
    class ProcessSelector;
}
class CodeEditorWidget;

namespace ks::behavior_analysis
{
    // 监控方式；只追加新值，前五项的数值与旧草稿保持一致。
    enum class AnalysisStartKind
    {
        PortableExecutable, // 启动程序。
        AttachProcess,      // 附加到正在运行的进程（注入监控组件）。
        PowerShell,         // 用 PowerShell 执行一段指令。
        Shellcode,          // 在目标进程中执行用户输入的字节。
        ExistingThread,     // 附加到目标进程的某个已有线程。
        CooperativeProcess, // 连接已自行加载监控组件的进程，不注入。
        JsonlFollow,        // 跟随 APIMonitor 写出的 API 日志文件，不连接进程。
        EtwProvider         // 仅 ETW：只记录一个 ETW 提供程序的事件，不注入目标（走总览的 startEtwOnlyCapture）。
    };

    inline constexpr std::size_t kAnalysisStartKindCount = 8; // 监控方式总数，与上方枚举一致。

    struct AnalysisStartDraft
    {
        AnalysisStartKind kind = AnalysisStartKind::PortableExecutable; // 互斥起点类型。
        QString executable; // PE 文件路径。
        QString arguments; // PE 命令行参数原文。
        QString command; // PowerShell 指令原文。
        QString shellcode; // 待后端解析的十六进制字节。
        quint32 pid = 0; // 所选目标进程 PID。
        quint32 tid = 0; // 所选或手输的线程 TID；后端再核对它属于所选进程。
        quint64 processCreation = 0; // 与 PID 配对的创建 FILETIME。
        QString processName; // 所选进程的文件名，只用于确认框和标题。
        QString processPath; // 所选进程的映像路径，只用于确认框。
        QString jsonlPath; // 跟随模式选中的 API 日志文件。
        quint64 sessionId = 0; // 跟随模式的来源会话 ID。
        bool administrator = false; // 请求管理员权限。
        bool explorerParent = false; // 请求真实 Explorer 父进程。
        bool holdAtStart = false; // 启动挂起且不自动继续。
        bool withArguments = false; // 是否提交 PE 参数。
        bool monitorWholeProcess = false; // shellcode 默认只追踪新线程。
        QString etwProvider; // 仅 ETW 方式：所选提供程序 GUID（带大括号）；未选或无法识别时为空。
        QString etwProviderName; // 仅 ETW 方式：提供程序名称，只用于状态文字。
    };

    // StartRecoveryAction：开始按钮因上次监控没有收尾而不可用时，状态行旁给出的恢复入口。
    enum class StartRecoveryAction
    {
        None,               // 不需要恢复入口。
        RetryCleanup,       // 可以直接重试收尾（调用 retryCleanupRequested）。
        OpenBackgroundTasks // 需要到“后台任务”里处理收尾。
    };

    // 监控方式参数面板；只保存草稿并向宿主提交显式启动请求。
    // 导航：监控 › 行为分析 › 监控与事件 › 开始监控；参数页复用 ParameterWorkspace。
    class BehaviorAnalysisStartPanel final : public QWidget
    {
    public:
        // parent 为总览中的既有页面；构造参数分区、固定开始动作和进程选择器。
        explicit BehaviorAnalysisStartPanel(QWidget* parent = nullptr);
        ~BehaviorAnalysisStartPanel() override;

        // 返回当前模式草稿；未选定真实进程时 pid/creation 保持为零。
        AnalysisStartDraft draft() const;
        // 返回当前选中的监控方式；只读成员，不读取控件，可在频繁刷新的路径里调用。
        AnalysisStartKind activeKind() const noexcept { return m_activeKind; }
        // 切换开始按钮的“开始监控/添加目标”文字；运行中禁用不能追加的方式，不改变任何草稿。
        void setAddingTarget(bool adding);
        // 将采集选项分区加入共享滚动正文，控件所有权归本面板布局。
        void addCaptureOptions(QWidget* options);
        // 只切换开始按钮及旁边的原因文字，不禁用或清空任何参数草稿。
        void setSubmissionEnabled(bool enabled, QString reason = {});
        // 在结果区显示一行状态摘要；空文案隐藏标签，不留下空白占位。
        void setStatusText(QString text);
        // 是否已打开项目；未打开时在表单顶部写明先到“项目”页新建或打开，并给“转到项目页”按钮。
        void setProjectAvailable(bool available);
        // 设置收尾未完成时的恢复入口；None 隐藏。
        void setRecoveryAction(StartRecoveryAction action);
        // 显示启动进度“第 step/total 步：stage”；total 为 0 时隐藏进度行。cancelable 控制是否显示取消。
        void setStartupProgress(int step, int total, const QString& stage, bool cancelable);

        std::function<void(const AnalysisStartDraft&)> startRequested; // 用户显式启动的值快照回调（已确认风险）。
        std::function<void()> retryCleanupRequested; // 点“重试收尾”时调用。
        std::function<void()> cancelStartRequested; // 启动过程中点取消时调用。

    protected:
        // 更新语言文字但保留输入内容、模式和目标选择。
        void changeEvent(QEvent* event) override;

    private:
        // 把当前控件写回当前模式草稿，模式切换不丢弃未提交输入。
        void saveCurrentDraft();
        // 返回当前单选按钮对应的模式，不从页面索引推断业务枚举。
        AnalysisStartKind selectedKind() const;
        // 返回业务模式对应的实际堆叠页索引。
        static int pageIndex(AnalysisStartKind kind);
        // 恢复指定模式之前的输入，并仅显示该模式的参数面板。
        void restoreDraft(AnalysisStartKind kind);
        // 按当前选择器读取被选中进程的 PID、创建时间、名称与路径（实现见 .Target.cpp）。
        void captureSelectedProcess(AnalysisStartDraft& target) const;
        // 刷新所有由模式或可选参数控制的字段可见性。
        void updateModePresentation();
        // 绑定源文案并更新当前语言下的文本。
        void retranslate();
        // 读取所选进程的线程列表填入线程下拉框（实现见 .Target.cpp）。
        void refreshThreadCandidates();
        // 点击开始：校验草稿、弹出风险确认，通过后调用 startRequested（实现见 .Target.cpp）。
        void submit();
        // 返回草稿缺什么；完整时返回空串（实现见 .Target.cpp）。
        QString draftProblem(const AnalysisStartDraft& value) const;
        // 附加、Shellcode、已有线程开始前的确认；返回用户是否确认（实现见 .Target.cpp）。
        bool confirmRisk(const AnalysisStartDraft& value);
        // 根据禁用原因、本地校验问题和项目状态刷新开始按钮旁的状态行（实现见 .Target.cpp）。
        void updateFooter();
        // 打开主窗口“后台任务”窗口（实现见 .Target.cpp）。
        void openBackgroundTasks();
        // 创建“仅 ETW”方式的参数页：可搜索的提供程序下拉、刷新按钮和读取提示（实现见 .Etw.cpp）。
        QWidget* createEtwProviderPage(QWidget* parent);
        // 后台读取系统中注册的 ETW 提供程序并填入下拉框；保留当前选择（实现见 .Etw.cpp）。
        void refreshEtwProviders();
        // 把下拉框当前选择写进草稿：选中项取其 GUID，手输时接受 GUID 或完整名称（实现见 .Etw.cpp）。
        void captureEtwProvider(AnalysisStartDraft& target) const;

        ks::ui::ParameterWorkspace* m_workspace = nullptr; // 参数独立滚动与固定动作栏的共享布局。
        QGroupBox* m_modeSection = nullptr; // “监控方式”分区。
        QStackedWidget* m_modePages = nullptr; // 各模式独立控件树，切换时不销毁草稿。
        std::array<QRadioButton*, kAnalysisStartKindCount> m_modeButtons{}; // 互斥起点单选按钮。
        std::array<QLabel*, kAnalysisStartKindCount> m_modeHints{}; // 每种方式下方的一句释义（含风险）。
        ks::ui::AsyncOperation* m_threadOperation = nullptr; // 单个在途线程枚举。
        ks::ui::ProcessSelector* m_processSelector = nullptr; // 共享进程选择器：带出 PID、创建时间、名称、路径。
        QGroupBox* m_processSection = nullptr; // 需要目标进程的方式共用的目标选择区。
        QComboBox* m_threadSelector = nullptr; // 所选进程的线程列表，可直接输入 TID。
        QPushButton* m_threadRefresh = nullptr; // 重新读取线程列表。
        QLabel* m_threadHint = nullptr; // 线程列表读取状态或失败原因。
        QLineEdit* m_executable = nullptr; // PE 启动路径草稿。
        QLineEdit* m_arguments = nullptr; // PE 可选命令行草稿。
        QLineEdit* m_jsonlPath = nullptr; // 跟随模式的日志文件路径（只读，由选择按钮填写）。
        QPushButton* m_jsonlBrowse = nullptr; // 选择日志文件。
        QLineEdit* m_jsonlSession = nullptr; // 跟随模式的来源会话 ID。
        QCheckBox* m_peWithArguments = nullptr; // PE 是否提交命令行参数。
        QCheckBox* m_peAdministrator = nullptr; // PE 是否请求管理员权限。
        QCheckBox* m_peExplorerParent = nullptr; // PE 是否使用 Explorer 父进程。
        QCheckBox* m_peHoldAtStart = nullptr; // PE 是否在启动点保持挂起。
        QCheckBox* m_psAdministrator = nullptr; // PowerShell 是否请求管理员权限。
        QCheckBox* m_psExplorerParent = nullptr; // PowerShell 是否使用 Explorer 父进程。
        QCheckBox* m_psHoldAtStart = nullptr; // PowerShell 是否在启动点保持挂起。
        QCheckBox* m_shellcodeWholeProcess = nullptr; // Shellcode 是否监控整个进程。
        CodeEditorWidget* m_command = nullptr; // PowerShell 原文输入编辑器。
        CodeEditorWidget* m_shellcode = nullptr; // Shellcode 十六进制文本输入编辑器。
        QPushButton* m_browse = nullptr; // 选择 PE 映像路径。
        QWidget* m_captureOptions = nullptr; // 采集选项分区（借自采样控制器），跟随日志模式时禁用。
        QPushButton* m_start = nullptr; // 固定显式执行动作（带文字的主按钮）。
        QLabel* m_reason = nullptr; // 开始按钮旁的状态行：不可用原因或草稿缺项。
        QPushButton* m_openProject = nullptr; // 未打开项目时的“转到项目页”入口，位于表单顶部的项目提示行。
        QWidget* m_projectNotice = nullptr; // 表单顶部的项目提示区（参数工作区的固定页头），有项目时隐藏。
        QLabel* m_projectNoticeText = nullptr; // 项目提示文字：先到“项目”页新建或打开项目。
        QPushButton* m_recovery = nullptr; // 收尾未完成时的“重试收尾/打开后台任务”入口。
        QLabel* m_status = nullptr; // 采样控制器发布的单行状态摘要。
        ks::ui::InlineProgressStrip* m_startupProgress = nullptr; // 启动阶段进度：第 k/9 步与取消。
        std::array<AnalysisStartDraft, kAnalysisStartKindCount> m_drafts{}; // 每种模式各自保留的未提交参数。
        QString m_submissionReason; // 宿主给出的开始按钮禁用原因。
        QString m_localProblem; // 最近一次点击时本地校验发现的缺项，编辑后清除。
        bool m_submissionEnabled = true; // 宿主是否允许提交。
        bool m_projectAvailable = false; // 是否已打开项目。
        StartRecoveryAction m_recoveryAction = StartRecoveryAction::None; // 当前恢复入口。
        bool m_addingTarget = false; // 固定动作当前使用开始还是添加目标语义。
        AnalysisStartKind m_activeKind = AnalysisStartKind::PortableExecutable; // 当前控件实际加载的草稿模式。
        quint32 m_threadPid = 0; // 当前线程列表对应的进程 PID。
        quint64 m_threadCreation = 0; // 当前线程列表对应的进程创建时间。
        QComboBox* m_etwProvider = nullptr; // 仅 ETW：可搜索的提供程序下拉框（项数据为 GUID）。
        QPushButton* m_etwProviderRefresh = nullptr; // 仅 ETW：重新读取提供程序列表。
        QLabel* m_etwProviderHint = nullptr; // 仅 ETW：列表读取状态或失败原因。
        ks::ui::AsyncOperation* m_etwProviderOperation = nullptr; // 单个在途的提供程序枚举。
        bool m_etwProvidersRequested = false; // 是否已读取过一次提供程序列表（首次切到该方式时自动读取）。
    };
}
