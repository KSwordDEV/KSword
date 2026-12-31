#pragma once

// ============================================================
// ProcessGroupPresentation.h
// 作用：进程集合页的展示部分——成员表模型、状态/操作短词与规范字段文档。
// 调用方式：ProcessGroupPage 创建模型并在刷新时调用 Apply；选择或结果变化时调用 ProcessGroupDocument。
// 这里只读已发布的值快照，不提交任何后台操作。
// ============================================================

#include "ProcessGroupSession.h"
#include "../UI/StructuredFieldView.h"

#include <QAbstractTableModel>
#include <QString>

#include <map>
#include <string>
#include <utility>
#include <vector>

namespace ks::behavior_analysis
{
    using ProcessGroupTargetKey = std::pair<std::uint32_t, std::uint64_t>; // 成员身份键：PID + 启动时间。

    // ProcessGroupMemberModel：五列成员表（进程、启动时间、状态、已解除调试、结果说明）；内部 ID 只进详情的技术信息。
    class ProcessGroupMemberModel final : public QAbstractTableModel
    {
    public:
        using QAbstractTableModel::QAbstractTableModel;

        std::vector<process_group_native::ProcessGroupTarget> targets; // 当前显示的成员目录，不随下拉框编辑变化。
        process_group_native::ProcessGroupResult result; // 最近一次真实刷新结果；为空时目录仍是待核验列表。
        std::map<ProcessGroupTargetKey, QString> names; // 加入时记录的进程名。
        std::map<ProcessGroupTargetKey, QString> paths; // 加入时或核验后取得的映像路径。

        QString NameOf(const process_group_native::ProcessGroupTarget& target) const; // 进程名；没有时从映像路径取文件名。
        QString PathOf(const process_group_native::ProcessGroupTarget& target) const; // 映像路径；未知时为空。
        int rowCount(const QModelIndex& parent = {}) const override; // 成员行数。
        int columnCount(const QModelIndex& parent = {}) const override; // 固定五列。
        QVariant data(const QModelIndex& index, int role) const override; // 显示文字与悬停提示。
        QVariant headerData(int section, Qt::Orientation orientation, int role) const override; // 动态双语表头。
        void Replace(std::vector<process_group_native::ProcessGroupTarget> rows); // 修改待核验目录时重置模型。
        void Apply(const process_group_native::ProcessGroupResult& snapshot); // 固定目录只更新值，保留多选。
    };

    // ProcessGroupStateText：集合汇总状态的界面短词（已翻译）。
    QString ProcessGroupStateText(process_group_native::ProcessGroupState state);
    // ProcessGroupActionText：操作记录里的操作名称（已翻译）。
    QString ProcessGroupActionText(process_group_native::ProcessGroupAction action);
    // ProcessGroupAppliedOperation：只有首次准入且真实执行过成员的记录才有“可重试继续”资格。
    bool ProcessGroupAppliedOperation(const process_group_native::ProcessGroupOperation& operation);

    // ProcessGroupDocument：
    // - 作用：生成集合、最近操作、所选成员、所选操作记录与内存结果的唯一字段文档；
    // - 入参 shown：界面最后显示的完整结果；model：成员目录与名称；selected：当前选中成员；
    //   configured：是否已有会话；sessionId：本轮监控会话 ID；selectedTicket：操作记录下拉框当前编号；
    // - 返回：可直接交给 StructuredFieldView 的文档；搜索、复制和导出同源。
    ks::ui::FieldDocument ProcessGroupDocument(const ProcessGroupSessionSnapshot& shown,
        const ProcessGroupMemberModel& model, const std::vector<process_group_native::ProcessGroupTarget>& selected,
        bool configured, const std::string& sessionId, const std::string& selectedTicket);
}
