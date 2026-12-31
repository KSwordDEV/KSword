#pragma once

#include "DataWriteWatchPage.h"
#include <QWidget>

class QLabel;
class QPushButton;
namespace ks::ui { struct FieldDocument; class FlowLayout; }

namespace ks::behavior_analysis
{
    // 正式断点编辑器的原采集绑定分区；只发布值请求，不建立原生会话或轮询。
    class CaptureExecutionBinding final : public QWidget
    {
    public:
        // 输入原页面端口和固定动作栏，按钮仍由同一ParameterWorkspace承载。
        CaptureExecutionBinding(QWidget* parent, ks::ui::FlowLayout* actions,
            std::shared_ptr<DataWatchToolbarPort> port, std::function<void()> changed);
        // 输入当前草稿及独立调试会话占用状态，仅回读原worker已发布的内存快照。
        void Update(bool imageMode, bool standaloneActive, std::uint32_t pid, std::uint64_t creation,
            const QString& modulePath, std::optional<std::uint32_t> rva, const QString& exactExport,
            bool hasCondition);
        // 将原请求及回执追加到宿主唯一字段文档；编辑下一份草稿不改写结果来源。
        void AppendFields(ks::ui::FieldDocument& document) const;
        // 返回当前草稿是否被原采集占用；历史选样不授动作资格，也不释放真实占用。
        bool OwnsTarget() const { return m_ownedTarget; }
        // 返回原采集当前完整票据的工具条投影；只读内存，不授予历史结果动作资格。
        DataWatchToolbarState ToolbarState() const;
        // 复用原页和总览的控制动作；无资格时保持原票据并返回false，不另开owner。
        bool Execute(DataWatchToolbarAction action);

    private:
        void Submit(bool resume); // 使用用户点击时已显示的完整票据，不替换成更新的事件。
        // 输入原worker动作，冻结当前完整entry；返回唯一发布者是否受理。
        bool SubmitExecution(Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionAction action);
        std::shared_ptr<DataWatchToolbarPort> m_port; // 原采集owner的只读/请求端口。
        std::function<void()> m_changed; // 通知原页面重绘，不创建第二展示计时器。
        QLabel* m_status = nullptr; // 当前可操作性及受理失败原因。
        QPushButton* m_bind = nullptr; // 模块/RVA或导出显式绑定动作。
        QPushButton* m_resume = nullptr; // 原采集停止事件的显式继续动作。
        QPushButton* m_return = nullptr; // 历史选择时返回实际占用者的原采样，不执行继续。
        std::uint32_t m_targetPid = 0; // 当前草稿强进程实例，导航点击时冻结。
        std::uint64_t m_targetCreation = 0; // 与PID配套的创建时间，不按裸PID定位。
        std::optional<CaptureExecutionSnapshot> m_candidate; // 当前草稿对应的真实活成员。
        std::optional<CaptureExecutionSnapshot> m_observed; // 最近一次原采集发布的现场值，停采后只读保留。
        std::optional<CaptureExecutionSnapshot> m_submitted; // 最近请求对应的来源与回执。
        std::optional<CaptureExecutionSnapshot> m_stepSubmitted; // 最近原步进独立保留，不被取消或继续请求覆盖。
        std::optional<CaptureExecutionSnapshot> m_cancelSubmitted; // 同轮取消的独立请求回执，新步进开始时替换。
        QString m_module; // 下一次绑定草稿，不覆盖已提交位置。
        std::optional<std::uint32_t> m_rva; // 与精确导出二选一。
        QString m_export; // 原样保留精确PE导出名。
        bool m_rejected = false; // 端口拒绝受理，独立于后端执行错误。
        bool m_ownedTarget = false; // 同强实例的真实采集占用，独立于当前选样的可操作快照。
        bool m_available = false; // 当前无独立owner争用、无原采集在途动作且端口可用。
        bool m_cancelAvailable = false; // 原运行步进允许显式取消，不被该步进自身的在途状态屏蔽。
    };
}
