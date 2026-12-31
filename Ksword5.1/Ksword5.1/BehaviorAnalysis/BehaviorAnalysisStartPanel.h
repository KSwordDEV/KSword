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
}
class CodeEditorWidget;

namespace ks::behavior_analysis
{
    enum class AnalysisStartKind
    {
        PortableExecutable,
        AttachProcess,
        PowerShell,
        Shellcode,
        ExistingThread
    };

    struct AnalysisStartDraft
    {
        AnalysisStartKind kind = AnalysisStartKind::PortableExecutable; // 互斥起点类型。
        QString executable; // PE 文件路径。
        QString arguments; // PE 命令行参数原文。
        QString command; // PowerShell 指令原文。
        QString shellcode; // 待后端解析的十六进制字节。
        quint32 pid = 0; // 所选目标进程 PID。
        quint32 tid = 0; // 待后端解析所属实例的线程 TID。
        quint64 processCreation = 0; // 与 PID 配对的创建 FILETIME。
        bool administrator = false; // 请求管理员权限。
        bool explorerParent = false; // 请求真实 Explorer 父进程。
        bool holdAtStart = false; // 启动挂起且不自动继续。
        bool withArguments = false; // 是否提交 PE 参数。
        bool monitorWholeProcess = false; // shellcode 默认只追踪新线程。
    };

    // 五种互斥启动来源的参数面板；只保存草稿并向宿主提交显式启动请求。
    class BehaviorAnalysisStartPanel final : public QWidget
    {
    public:
        // parent 为总览中的既有页面；构造参数分区、固定开始动作和异步进程候选。
        explicit BehaviorAnalysisStartPanel(QWidget* parent = nullptr);
        ~BehaviorAnalysisStartPanel() override;

        // 返回当前模式草稿；未选定真实进程时 pid/creation 保持为零。
        AnalysisStartDraft draft() const;
        // 切换固定动作的开始/添加目标文字，不改变任何模式草稿。
        void setAddingTarget(bool adding);
        // 将原采样页提供的参数分区加入共享滚动正文，控件所有权归本面板布局。
        void addCaptureOptions(QWidget* options);
        // 只切换固定提交按钮及原因提示，不禁用或清空任何参数草稿。
        void setSubmissionEnabled(bool enabled, QString reason = {});
        // 在共享结果区显示一行状态摘要；空文案隐藏标签，不留下空白占位。
        void setStatusText(QString text);
        std::function<void(const AnalysisStartDraft&)> startRequested; // 用户显式启动的值快照回调。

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
        // 后台刷新候选后按 PID/名称过滤，不在 GUI 线程枚举进程。
        void refreshProcessCandidates();
        // GUI 线程消费后台进程值快照，恢复当前模式已保存的强身份选择。
        void applyProcessCandidates(std::vector<ks::process::ProcessRecord> records);
        // 按当前候选保存被选中进程的 PID 与创建 FILETIME。
        void captureSelectedProcess(AnalysisStartDraft& target) const;
        // 刷新所有由模式或可选参数控制的字段可见性。
        void updateModePresentation();
        // 绑定源文案并更新当前语言下的文本。
        void retranslate();

        ks::ui::ParameterWorkspace* m_workspace = nullptr; // 参数独立滚动与固定动作栏的共享布局。
        QStackedWidget* m_modePages = nullptr; // 五种模式独立控件树，切换时不销毁草稿。
        std::array<QRadioButton*, 5> m_modeButtons{}; // 五种圆形互斥起点，保留用户指定单选语义。
        ks::ui::AsyncOperation* m_processOperation = nullptr; // 单个在途进程枚举和生命周期投递门禁。
        QComboBox* m_processSelector = nullptr; // 可输入 PID/名称过滤的异步进程候选。
        QLineEdit* m_executable = nullptr; // PE 启动路径草稿。
        QLineEdit* m_arguments = nullptr; // PE 可选命令行草稿。
        QLineEdit* m_threadId = nullptr; // 已有线程 TID 草稿。
        QGroupBox* m_processSection = nullptr; // 附加进程和 Shellcode 共用的目标选择区。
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
        QPushButton* m_start = nullptr; // 固定显式执行动作。
        QLabel* m_status = nullptr; // 既有采样owner发布的单行状态摘要。
        std::array<AnalysisStartDraft, 5> m_drafts{}; // 每种模式各自保留的未提交参数。
        std::array<QString, 5> m_processFilters{}; // 附加与shellcode分别保留候选搜索草稿。
        QString m_submissionReason; // 固定动作禁用原因，在切换开始/添加语义时保留。
        bool m_addingTarget = false; // 固定动作当前使用开始还是添加目标语义。
        AnalysisStartKind m_activeKind = AnalysisStartKind::PortableExecutable; // 当前控件实际加载的草稿模式。
    };
}
