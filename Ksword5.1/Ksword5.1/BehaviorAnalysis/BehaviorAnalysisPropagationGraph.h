#pragma once

#include "OfflineSegmentReader.h"
#include "BehaviorAnalysisPropagationProjection.h"
#include "ObjectContextMenu.h"

#include <QPointer>
#include <QWidget>
#include <array>
#include <functional>
#include <memory>

class QEvent;
class QMenu;

namespace ks::behavior_analysis
{
    // 节点菜单的冻结输入；snapshot提供真实来源范围，live不是原owner是否活动的依据。
    struct PropagationObjectContext
    {
        PropagationNode node; // PID/TID、创建代次、已采名称和原实例键。
        std::shared_ptr<const SegmentSnapshot> snapshot; // 只读来源及生命周期，不是控制授权。
        QPoint screenPosition; // 鼠标位置或键盘菜单锚点的屏幕坐标。
        std::optional<SegmentRowAnchor> packet; // 节点来源原包；不冒充采样内对象ID。
        std::optional<Ksword::Evidence::NativeExecutionHistoryEntry> history; // 原生来源，历史详情可独立读取。
    };

    enum class PropagationObjectAction { Details, Suspend, Resume, DumpR0, DumpR3, StopTracking, ResumeTracking, Count };

    // 主协调从原会话所有者查询；四项绑定必须匹配才能启用实时操作。
    struct PropagationObjectCapabilities
    {
        QString ownerSession; // 当前活动原owner的稳定会话/代次；结束后必须返回空，归档前缀也可匹配。
        QString projectId; // 当前owner真实项目身份。
        QString sampleId; // 当前owner真实采样身份。
        QString nodeKey; // 用PropagationStrongInstanceKey生成的已核验实例键，不接受仅PID授权。
        std::array<ObjectActionCapability, static_cast<std::size_t>(PropagationObjectAction::Count)> actions{};
    };

    struct PropagationObjectMenuCallbacks
    {
        // 从当前活动原owner查询已发布状态，独立于context.snapshot->live；历史采样不得回填新owner身份。
        std::function<PropagationObjectCapabilities(const PropagationObjectContext&)> capabilities;
        std::function<void(const PropagationObjectContext&, PropagationObjectAction, const QString&)> execute; // 调用原owner入口并再次核验会话。
        std::function<void(const PropagationObjectContext&)> selected; // 鼠标/键盘选中同一真实节点，宿主据此更新工具条目标。
        std::function<void(bool)> menuInteraction; // true/false借用工作台原提交屏障，菜单期间只推迟展示更新。
        QPointer<ObjectContextMenu> evidenceMenu; // 可选：工作台原对象菜单，不新建控制器。
        std::function<std::optional<ObjectSelection>(const PropagationObjectContext&)> resolveObject; // 可选：原对象字典返回已核验强对象。
        // 可选：把“对象证据”各项填进图菜单里的子菜单（QMenu::addMenu 创建）。
        // 入参 menu 为已设置样式的空子菜单，ref 为已核验的同采样对象；未接线时退回 evidenceMenu 单独弹出。
        std::function<void(QMenu*, const ObjectMenuRef&)> populateEvidenceMenu;
    };

    // 行为分析→监控与事件→关系图（独立窗口）：专业图保留自己的滚动，外壳使用共享工作区和内容面。
    // 只消费同一不可变快照；回调仅选择历史来源，不提供实时控制资格。
    class BehaviorAnalysisPropagationGraph final : public QWidget
    {
    public:
        using PacketCallback = std::function<void(SegmentRowAnchor)>;
        using HistoryCallback = std::function<void(Ksword::Evidence::NativeExecutionHistoryEntry)>;
        using FileExportCallback = std::function<void(std::shared_ptr<const SegmentSnapshot>, quint64, bool)>; // 冻结采样/文件证据ID与XOR选择。
        using RetryCallback = std::function<void()>; // 重新读取当前采样的宿主入口。

        // parent为现有行为分析页；可嵌入任意伸缩区域，不创建新窗口或采集会话。
        explicit BehaviorAnalysisPropagationGraph(QWidget* parent = nullptr);
        ~BehaviorAnalysisPropagationGraph() override;

        // GUI线程提交快照。空指针显示未加载状态，相同指针不重复构图。
        void setSnapshot(std::shared_ptr<const SegmentSnapshot> snapshot);

        // 从事件表/瀑布定位同快照原包对应节点；只选择与翻页，不回调原包、不改变采集或显示筛选。
        bool selectPacket(SegmentRowAnchor packet, bool reveal = false);

        // GUI线程登记原包和独立历史选择入口；传空回调可解除接线。
        void setSelectionCallbacks(PacketCallback packet, HistoryCallback history);

        // 主协调登记原owner资格和原动作；未接线仍有冻结详情/复制/来源菜单，实时项禁用。
        void setObjectMenuCallbacks(PropagationObjectMenuCallbacks callbacks);
        // 同一工作台导出已归档字节；bool表示循环ksword XOR，图中不读取文件或写磁盘。
        void setFileExportCallback(FileExportCallback callback);
        // setRetryCallback：
        // - 作用：登记“重新读取”按钮调用的宿主入口（与总览的重新读取相同）；
        // - 调用：总览创建图后调用一次；传空回调时按钮不显示；
        // - 入参 callback：在 GUI 线程调用，重新读取当前采样；
        // - 返回：无。按钮只在执行记录或落地文件读取失败、被取消时出现。
        void setRetryCallback(RetryCallback callback);

    protected:
        // 换肤与语言变化只更新文字和画布，不重新读取原档或目标进程。
        void changeEvent(QEvent* event) override;
        void showEvent(QShowEvent* event) override; // 隐藏期间只保存最新快照，显示前补绘图元和原包选择。

    private:
        class Impl;
        std::unique_ptr<Impl> m_impl; // 图模型、画布与选择回调的唯一拥有者。
    };
}
