#pragma once

#include "ExecutionGroupSession.h"
#include "../../../shared/evidence/ApiNativeExecutionProjection.h"
#include <QStringList>
#include <QWidget>

class QCheckBox;
class QEvent;
class QGroupBox;
class QLabel;
class QLineEdit;
class QPoint;
class QPushButton;
class QTimer;
namespace ks::ui { class TableActionTableView; class StructuredFieldView; }

namespace ks::behavior_analysis
{
    class ExecutionGroupMemberModel;
    class ExecutionGroupSiteEditor;
    class PrivateExecutionRangePane;
    class NativeSessionApiPane;
    class ProcessGroupMemoryPane;

    // 执行组页：给多个进程各设一个执行断点，统一开始、暂停、继续和单步；不借用进程集合或旧采样的控制权。
    class ExecutionGroupPage final : public QWidget
    {
    public:
        explicit ExecutionGroupPage(QWidget* parent); // 创建共享布局与导航内容，不自动附加。
        ~ExecutionGroupPage() override; // 非阻塞请求后台关闭，退出租约持续保活。
        bool AddEvidenceDraft(const Ksword::Evidence::NativeExecutionSiteDraft& draft); // 加入待开始列表且保留表单；失败不改变原集合。

    protected:
        void changeEvent(QEvent* event) override; // 语言更新保留列表、表单、选择和操作记录。

    private:
        void AddSite(bool replace); // 校验当前表单，加入或替换列表中选中的一项。
        void LoadSite(); // 把唯一选中项载回表单，不以列表选择覆盖未保存的表单。
        void RemoveSites(); // 仅从未开始的列表移除点击时选中的行。
        void Start(); // 弹确认框，确认后在后台创建并开始唯一集合。
        void AppendMember(); // 弹确认框，确认后把表单中的新进程追加到本轮集合。
        void AddRange(std::uint64_t address, std::uint64_t bytes); // 把范围追加给唯一选中且已停下的成员。
        void CaptureApi(); // 冻结唯一选中成员及另一来源，确认后由后台采集。
        void Memory(bool save); // 读取当前唯一成员的范围，或保存已读出的字节；不继续目标。
        void Submit(ExecutionGroupCommand command, bool all = false,
            execution_group_native::NativeStepMode mode = execution_group_native::NativeStepMode::Into); // 复制完整快照入队。
        void CloseGroup(); // 弹确认框后请求关闭集合。
        void Poll(); // 只复制后台已公布值；不在 UI 线程查询。
        void Render(); // 状态、按钮资格与灰显原因来自同一份已显示结果。
        void RenderHints(const std::vector<int>& selected); // 写入各按钮的悬停说明与不可用原因。
        void Detail(); // 统一字段文档，选择改变只更新显示。
        void ShowMemberMenu(const QPoint& position); // 成员表右键菜单。
        // 记入成员进程名与映像路径：优先用表单已知值，否则核对启动时间后读取一次；只在点击时调用。
        void RememberName(std::uint32_t pid, std::uint64_t creationFileTime, const QString& knownName = {},
            const QString& knownPath = {});
        QStringList DescribeRows(const std::vector<int>& rows) const; // 确认框目标清单。
        std::vector<int> Selected(bool all = false) const; // 返回完整所选行，不借首行代表批次。

        ExecutionGroupSiteEditor* m_editor = nullptr; // 断点位置表单。
        PrivateExecutionRangePane* m_rangePane = nullptr; // 已开始集合的追加范围表单，复用单目标页面组件。
        NativeSessionApiPane* m_apiPane = nullptr; // 同一采样的 API 采集来源与时长。
        ProcessGroupMemoryPane* m_memoryPane = nullptr; // 停下时读取内存的范围表单。
        QPushButton* m_captureApi = nullptr; // 采集 API，所属成员在点击时冻结。
        QPushButton* m_stopApi = nullptr; // 只停止本次 API 采集，不关闭集合。
        QLabel* m_rangeTarget = nullptr; // 追加范围的目标成员，与待开始列表分开。
        ExecutionGroupMemberModel* m_model = nullptr; // 开始时固定的成员目录。
        ks::ui::TableActionTableView* m_members = nullptr; // 多选成员表，操作条 None。
        ks::ui::StructuredFieldView* m_fields = nullptr; // 所选成员与操作结果的唯一字段源。
        QGroupBox* m_projectSection = nullptr; // “保存位置”分区，开始前可编辑。
        QLineEdit* m_projectDirectory = nullptr; // 可选项目文件夹；空值不创建项目。
        QCheckBox* m_openProject = nullptr; // 打开已有项目并新建采样。
        QCheckBox* m_holdPeersOnHit = nullptr; // 下一轮开始时的“命中后暂停其他成员”策略。
        QCheckBox* m_autoSaveExecution = nullptr; // 下一轮开始时的自动保存策略，运行中不可改。
        QLabel* m_status = nullptr; // 结论在前的状态行，问题逐行列出。
        QPushButton* m_add = nullptr; // 加入列表。
        QPushButton* m_replace = nullptr; // 用表单替换选中项。
        QPushButton* m_load = nullptr; // 把选中项载回表单。
        QPushButton* m_remove = nullptr; // 移除选中项。
        QPushButton* m_start = nullptr; // 开始监控。
        QPushButton* m_append = nullptr; // 把表单中的新进程追加到本轮集合。
        QPushButton* m_newDraft = nullptr; // 集合关闭并收尾后返回编辑。
        QPushButton* m_pauseAll = nullptr; // 暂停全部成员。
        QPushButton* m_pauseSelected = nullptr; // 暂停选中成员。
        QPushButton* m_continueAll = nullptr; // 继续全部已停下成员。
        QPushButton* m_continueSelected = nullptr; // 继续选中的已停下成员。
        QPushButton* m_into = nullptr; // 唯一选中成员步入。
        QPushButton* m_over = nullptr; // 唯一选中成员步过。
        QPushButton* m_out = nullptr; // 唯一选中成员跳出。
        QPushButton* m_cancel = nullptr; // 取消唯一选中成员正在进行的单步。
        QPushButton* m_save = nullptr; // 保存唯一选中成员当前的断点命中现场，不继续目标。
        QPushButton* m_query = nullptr; // 刷新成员状态。
        QPushButton* m_close = nullptr; // 关闭集合：恢复运行并解除调试。
        QTimer* m_poll = nullptr; // 只展示已公布值，不承担采样。
        std::unique_ptr<ExecutionGroupSession> m_session; // 收尾完成前不替换的本页会话。
        ExecutionGroupSessionSnapshot m_shown; // 用户当前看到的完整结果，动作据此冻结。
        QString m_inputError; // 输入或提交失败的提示，不覆盖后台结果。
        std::vector<Ksword::Evidence::NativeExecutionSiteDraft> m_evidenceDrafts; // 从采样带入的成员来源，不授控制权。
        bool m_registered = false; // 后台任务中心登记结果。
    };
}
