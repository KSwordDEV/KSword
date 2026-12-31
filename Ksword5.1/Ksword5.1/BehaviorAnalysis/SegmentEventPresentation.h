#pragma once

#include <QStringList>
#include <QtGlobal>
#include <optional>

namespace ks::behavior_analysis
{
    struct SegmentRow;
    struct SegmentSnapshot;

    // 跨来源时间只在同一时钟域内比较，绝不把 QPC 与 FILETIME 混算。
    enum class SegmentEventClockDomain : quint8
    {
        Qpc = 1,
        FileTime = 2
    };

    // 输入单条已采事件，保留原始刻度；QPC只有身份完整时才允许共轴比较。
    struct SegmentEventClockPoint
    {
        SegmentEventClockDomain domain; // 原事件声明或保存的时钟域。
        quint64 value; // QPC tick 或 FILETIME 100 ns tick，不做跨域偏移。
        QString clockId; // 来源明确声明的时钟；缺失不从当前机器补造。
        QString sourceEpoch; // 来源采集代次；不同代次的QPC不互相排序。
    };

    // 输入已冻结的事件，输出当前语言的事件名称；不查询现场或重新执行规则。
    QString SegmentEventName(const SegmentRow& row);
    // 返回记录的原始事件时刻；无法确认时钟域或时间值时返回空。
    std::optional<SegmentEventClockPoint> SegmentEventClock(const SegmentRow& row);
    // 输入真实时钟域，返回当前语言的瀑布泳道标题。
    QString SegmentEventClockName(SegmentEventClockDomain domain);
    // 输入原始时钟点，返回可比较分组键；缺少QPC身份时返回空，原始刻度仍可展示。
    QString SegmentEventClockKey(const SegmentEventClockPoint& point);
    // 输入原始时钟点，输出含真实来源身份的轴名或未知身份说明。
    QString SegmentEventClockGroupName(const SegmentEventClockPoint& point);
    // 格式化原始时钟刻度用于轴标签，不改变其数值或来源。
    QString SegmentEventClockLabel(SegmentEventClockDomain domain, quint64 value);
    // 返回归档通道及段内序号构成的稳定来源身份。
    QString SegmentEventSourceIdentity(const SegmentRow& row);
    // 已采UTC时间转为本地时间；没有墙上时钟的来源保留明确QPC刻度，不混算时钟域。
    QString SegmentEventTime(const SegmentRow& row);
    // 同一原包的语义展示值；普通调用名称独立保留，不再拼入规则说明。
    struct SegmentEventSemantic
    {
        QString text; // 当前语言的已命中规则标题，沿用既有多标题顺序。
        int severity = 0; // 0绿、1黄、2橙、3红；只用于语义行填色。
    };
    // 输入冻结窗口，输出与原始行一一对应的语义；完整坐标不匹配时保持空值。
    QList<SegmentEventSemantic> SegmentEventSemantics(const SegmentSnapshot& snapshot);
    // 输入原记录，输出已解码对象/路径或空；不解析摘要、不查当前进程。
    QString SegmentEventTarget(const SegmentRow& row);
    // 输入原记录，输出明确返回观察或原始结果位；未知约定不解释为成功。
    QString SegmentEventResult(const SegmentRow& row);

    // 事件“对象/路径”可以跳转到的对象种类；None 表示没有可跳转的对象。
    enum class SegmentEventTargetKind : quint8
    {
        None,     // 无可跳转对象。
        File,     // 本地文件或可执行文件路径，可在文件页定位或交给扫描器。
        Registry, // 注册表键路径，可转到注册表页。
        Service,  // 服务短名，可转到服务页。
        Process,  // 目标进程（PID + 启动时间），可打开进程详情。
        Address   // 目标进程内的用户态地址，可在内存工作台查看。
    };

    // 一个可跳转的对象；只取原记录里已解码的字段，不访问现场。
    struct SegmentEventNavigationTarget
    {
        SegmentEventTargetKind kind = SegmentEventTargetKind::None; // 对象种类。
        QString text; // 文件路径、注册表键、服务名，或进程映像路径（可空）。
        quint32 pid = 0; // 目标进程 PID；零表示原记录没有目标进程。
        quint64 processCreation = 0; // 与 pid 成对的进程启动时间（FILETIME），零表示未知。
        quint64 address = 0; // Address 种类的用户态地址。
    };

    // 输入原记录，返回“对象/路径”列里可以跳转的全部对象（按出现顺序，可能为空）。
    // 调用方式：事件表右键菜单、详情区“转到”按钮共用；不读取文件、不查询进程。
    QList<SegmentEventNavigationTarget> SegmentEventNavigationTargets(const SegmentRow& row);
    // 输入已核验快照及其可见行下标，原位按完整时钟分组、原始刻度升序排列；不改快照或证据坐标。
    // 仅排序本次窗口，同刻度及未知身份保持传入顺序，不授予全采样时间对齐结论。
    void SortSegmentEventRows(const SegmentSnapshot& snapshot, QList<qsizetype>& indices);
    // 原始类别保留原编号；API和独立来源使用显示专用编号，不写回归档协议。
    quint16 SegmentEventCategory(const SegmentRow& row);
    // 将显示类别编号转为当前语言；未知原始编号原样保留。
    QString SegmentEventCategoryName(quint16 category);
}
