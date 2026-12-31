#pragma once

#include "ExecutionGroupSession.h"
#include "../UI/StructuredFieldView.h"
#include <QAbstractTableModel>

#include <map>
#include <utility>

namespace ks::behavior_analysis
{
    // 成员进程名表：键为 PID + 启动时间，值为加入时读到的进程文件名；只用于显示。
    using ExecutionGroupProcessNames = std::map<std::pair<std::uint32_t, std::uint64_t>, QString>;

    // 四列成员表只放进程、断点位置、状态和结果说明；完整身份及内部编号保留在统一字段文档的技术信息里。
    class ExecutionGroupMemberModel final : public QAbstractTableModel
    {
    public:
        using QAbstractTableModel::QAbstractTableModel;
        int rowCount(const QModelIndex& parent = {}) const override; // 输入父节点，返回平表成员数。
        int columnCount(const QModelIndex& parent = {}) const override; // 平表固定四列，避免密集扩展视图。
        QVariant data(const QModelIndex& index, int role) const override; // 只从当前待开始列表或实际刷新结果取值。
        QVariant headerData(int section, Qt::Orientation orientation, int role) const override; // 动态双语表头。
        void Replace(std::vector<execution_group_native::ExecutionGroupSite> sites); // 修改待开始列表，重置旧结果。
        void Apply(const execution_group_native::ExecutionGroupResult& result); // 更新固定成员值，保留多选和行身份。
        void Relocalize(); // 通知表头和已显示值重译，不改变列表或停下记录。
        QString NameOf(std::uint32_t pid, std::uint64_t creationFileTime) const; // 返回成员进程名，未知时为空。

        std::vector<execution_group_native::ExecutionGroupSite> sites; // 已加入的待开始列表或开始时固定的成员目录。
        execution_group_native::ExecutionGroupResult result; // 最近一次公布的真实成员及操作结果。
        ExecutionGroupProcessNames names; // 加入成员时读到的进程名，仅用于显示。
        ExecutionGroupProcessNames paths; // 加入成员时读到的映像路径，用于右键“在文件页定位映像”。
    };

    QString ExecutionGroupStateText(execution_group_native::ExecutionGroupState state); // 集合汇总状态的界面短词。
    // 输入后台发布的值快照，追加完整控制字段（内部编号收进默认收起的“技术信息”子分组）；
    // 采集页和集合页共用，不查询目标也不授予动作资格。调用后继续 field() 仍写入同一分区。
    void AppendNativeControlFields(ks::ui::FieldDocument& document,
        const execution_group_native::NativeControlResult& state);
    bool ExecutionGroupCanRelease(const execution_group_native::ExecutionGroupMember& member); // 仅提示资格，实际由后台复核。
    bool ExecutionGroupCanStep(const execution_group_native::ExecutionGroupMember& member,
        execution_group_native::NativeStepMode mode); // 核对已停下及写前推进/跳出限制，不访问目标。
    // 统一字段、复制和导出源；names 提供成员进程名，缺省时只显示 PID。
    ks::ui::FieldDocument ExecutionGroupDocument(const ExecutionGroupSessionSnapshot& snapshot,
        const std::vector<execution_group_native::ExecutionGroupSite>& sites, const std::vector<int>& selected,
        const ExecutionGroupProcessNames& names = {});
}
