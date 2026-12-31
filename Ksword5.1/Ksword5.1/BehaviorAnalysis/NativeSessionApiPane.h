#pragma once

#include "../../../KswordCLI/BehaviorAnalysis/Project/NativeBoundApiCapture.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectApiCheckpoint.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/CooperativeApiCapture.h"
#include <QList>
#include <QWidget>

class QDoubleSpinBox;
class QLabel;
namespace ks::ui { struct FieldDocument; class ProcessSelector; }

namespace ks::behavior_analysis {

// 挂载：行为分析→写入停点/执行断点集合→原ParameterWorkspace参数区；不创建页、动作栏或worker。
class NativeSessionApiPane final : public QWidget {
public:
    // parent为原参数正文；仅创建自然高度分区，动作由原页面固定栏负责。
    explicit NativeSessionApiPane(QWidget* parent);
    // 输入原worker公布的native目标纯值，输出冻结来源草稿；失败保持out不变。
    // 本方法仅解析参数，不确认、不读项目、不查询进程；成功时confirmed仍为false。
    bool Prepare(const Ksword::BehaviorAnalysis::NativeBoundApiTarget& nativeTarget,
        Ksword::BehaviorAnalysis::NativeBoundApiRequest& out);
    // 输入Prepare冻结请求，用统一高危确认框写明进程名、路径和后果；确认后仅将本请求confirmed设true。
    // 返回false时不得派发；模态期间页面/会话变化由调用页在派发前再次核对。
    bool Confirm(Ksword::BehaviorAnalysis::NativeBoundApiRequest& request);
    // AddActions：把调用页的“开始/停止采集”按钮放进本分区底部（随分区一起折叠）；按钮所有权转给本分区。
    void AddActions(const QList<QWidget*>& actions);
    // 将原worker纯值追加到现有规范文档，搜索/复制/导出仍使用原同一文档。
    static void AppendFields(ks::ui::FieldDocument& document,
        const Ksword::BehaviorAnalysis::NativeBoundApiResult& result);
    // 输入在途启动快照，追加本次来源、采样和真实阶段；不把它当成最终采集回执。
    static void AppendProgress(ks::ui::FieldDocument& document,
        const Ksword::BehaviorAnalysis::NativeBoundApiProgress& progress);
    // 输入同一writer发布的已提交水位和规则快照，追加原值字段；不重新匹配或推断规则。
    static void AppendCheckpoint(ks::ui::FieldDocument& document,
        const Ksword::BehaviorAnalysis::ProjectApiCheckpoint& checkpoint,
        const Ksword::BehaviorAnalysis::CooperativeApiRuleReceipt& rules);

private:
    // refreshIdentity：进程输入变化后刷新身份行，显示“进程名 (PID) · 启动于 …”或无法锁定的原因。
    void refreshIdentity();

    ks::ui::ProcessSelector* m_process = nullptr; // API 来源进程选择器，PID 与启动时间自动带出。
    QLabel* m_identity = nullptr; // 来源进程身份或无法锁定的原因。
    QDoubleSpinBox* m_duration = nullptr; // 整数毫秒，可无损表示完整DWORD；0持续。
    QLabel* m_error = nullptr; // 参数错误，不覆盖旧结果规范文档。
    QWidget* m_actions = nullptr; // 分区底部的动作行，AddActions 之前隐藏。
};

} // namespace ks::behavior_analysis
