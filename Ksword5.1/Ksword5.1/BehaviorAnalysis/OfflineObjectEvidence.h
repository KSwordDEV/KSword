#pragma once

#include "OfflineSegmentReader.h"

#include <QList>
#include <QUuid>
#include <QWidget>
#include <functional>
#include <optional>

class QBoxLayout;
class QLabel;
class QPaintEvent;
class QPushButton;
class QResizeEvent;

namespace ks::behavior_analysis
{
    enum class ArchivedObjectKind { Process, Thread };

    // 只表示采样内已验证的对象引用。没有 PID/TID、创建时间或实时身份。
    struct ArchivedObjectObservation
    {
        QUuid projectId; // 归档段头项目身份。
        QUuid sampleId; // 对象引用所属采样。
        ArchivedObjectKind kind = ArchivedObjectKind::Process; // CanonicalEvent 引用的实际对象种类。
        quint64 id = 0; // 采样内的对象编号。

        bool operator==(const ArchivedObjectObservation&) const = default;
    };

    class ObjectContextMenu;

    // 按正文实例引用匹配。调用方先核对范围，返回该行是否引用同种类和编号的对象。
    bool RowReferencesObject(const SegmentRow& row, const ArchivedObjectObservation& object);

    enum class EvidenceGraphSource { Archive, Live }; // 决定事件节点和空态的来源说明。
    enum class ArchivedRelationKind { ApiCandidate, SourceContext }; // 候选和来源上下文都由原始证据支撑。

    struct ArchivedRelationAnchor
    {
        ArchivedRelationKind kind; // 已选记录在图中的证据分类。
        SegmentRowAnchor record; // 实际归档通道、段号和已核验的记录序号。

        bool operator==(const ArchivedRelationAnchor&) const = default;
    };

    // 事件节点携带冻结的范围及已知编号，缺失的编号由调用方保留为空。
    struct EvidenceGraphEvent
    {
        QUuid projectId; // 事件归属的实际项目。
        QUuid sampleId; // 事件归属的实际采样。
        std::optional<quint64> eventOrdinal; // 事件规范序号，零有效。
        std::optional<quint64> recordSequence; // 归档段内记录序号，零有效。
        std::optional<quint32> sourcePid; // 可选：事件记录头里的进程 PID，只显示在标题里，不参与对象推断。
        QString sourceProcessName; // 可选：同一记录已匹配的进程名；空值不现场补全。

        bool operator==(const EvidenceGraphEvent&) const = default;
    };

    // 显示当前事件的直接证据引用。采集或读盘由调用方拥有。
    struct EvidenceGraphSnapshot
    {
        EvidenceGraphSource source = EvidenceGraphSource::Archive; // 当前事件的实际来源。
        std::optional<EvidenceGraphEvent> event; // 空值清除节点，显示对应来源的空态。
        std::optional<quint64> actorProcessId; // 规范事件的执行方引用。
        std::optional<quint64> targetProcessId; // 规范事件的目标方引用。
        std::optional<quint64> observedThreadId; // 规范事件的观测线程引用。
        std::optional<quint64> associatedProcessId; // 类型化网络证据给出的关联进程引用。
        std::optional<ArchivedRelationAnchor> archivedRelation; // 同一行的候选或来源上下文及其物理坐标。

        bool operator==(const EvidenceGraphSnapshot&) const = default;
    };

    // 节点上显示的已核验身份：由宿主的对象字典解析，不从事件头 PID 推断。
    struct EvidenceObjectLabel
    {
        quint32 pid = 0; // 进程 PID（线程节点为所属进程 PID）。
        quint32 tid = 0; // 线程 TID；进程节点为 0。
        QString processName; // 采样里记录的进程名，可为空。
    };

    // 宿主提供的解析函数：输入采样内对象引用，返回已核验身份；解析不到返回空。只查内存，不读盘。
    using EvidenceObjectResolver = std::function<std::optional<EvidenceObjectLabel>(const ArchivedObjectObservation&)>;

    // 行为分析→监控与事件→详情区“相关对象”。对象节点是可独立聚焦及读取的原生按钮。
    class OfflineObjectEvidence final : public QWidget
    {
    public:
        // owner 同时持有图和 menu。菜单提供当前来源的对象能力回调。
        OfflineObjectEvidence(QWidget* owner, ObjectContextMenu* menu);

        // 在 GUI 线程提交已核验且仍属当前请求代次的事件。按完整对象身份保留焦点。
        void setEvidence(const EvidenceGraphSnapshot& snapshot);

        // setObjectResolver：
        // - 作用：登记把采样内对象编号解析成“PID · 进程名”的函数，节点据此显示可读身份；
        // - 调用：宿主创建后调用一次；对象字典更新后调用 refreshObjectLabels；
        // - 入参 resolver：GUI 线程调用、只查内存的解析函数；传空时节点只显示角色与“身份未确认”；
        // - 返回：无。内部编号只保留在对象菜单的复制和导出里。
        void setObjectResolver(EvidenceObjectResolver resolver);
        // 重新解析当前节点的显示身份（对象字典变化后调用），不改变节点和焦点。
        void refreshObjectLabels();

    protected:
        // 子按钮的鼠标和菜单键事件共用同一个冻结对象；方向键只切焦点。
        bool eventFilter(QObject* watched, QEvent* event) override;
        void paintEvent(QPaintEvent* event) override;
        void resizeEvent(QResizeEvent* event) override;
        void changeEvent(QEvent* event) override;

    private:
        struct Node
        {
            ArchivedObjectObservation object; // 节点的实际采样、种类和编号。
            unsigned roles = 0; // 同一对象可在当前事件承担多个有证据的角色。
            QPushButton* button = nullptr; // 由证据图持有并保留对象身份。
            std::optional<EvidenceObjectLabel> label; // 宿主解析出的 PID 与进程名；空值显示“身份未确认”。
        };

        // 根据当前宽度调整节点方向，并更新可见文字和无障碍名称。
        void layoutNodes();
        void updateText();
        // 从当前节点打开正式对象菜单，使用给定的全局锚点。
        bool showObjectMenu(const QPoint& globalPosition, const ArchivedObjectObservation& object);

        EvidenceGraphSnapshot m_snapshot; // 最后提交的事件和值范围。
        QList<Node> m_nodes; // 按角色顺序排列的唯一对象节点。
        ObjectContextMenu* m_menu; // 归工作台持有的共享菜单。
        EvidenceObjectResolver m_resolver; // 可选：宿主的对象编号 → PID 与进程名解析。
        QLabel* m_eventLabel = nullptr; // 图的实际事件节点。
        QLabel* m_stateLabel = nullptr; // 未选择或无可画关系时的说明。
        QBoxLayout* m_nodeLayout = nullptr; // 同一组按钮随宽度横排或纵排。
        bool m_vertical = false; // 当前窄宽布局和连线路由。
    };
}
