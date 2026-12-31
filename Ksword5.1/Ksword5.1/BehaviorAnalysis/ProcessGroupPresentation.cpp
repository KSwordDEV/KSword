#include "../Framework.h"
#include "ProcessGroupPresentation.h"
#include "ProcessGroupMemoryPane.h"
#include "GroupControlPresentation.h"
#include "../Internationalization/LanguageManager.h"

#include <QStringList>
#include <algorithm>

namespace ks::behavior_analysis
{
    namespace native = process_group_native;
    using ks::i18n::sourceText;

    QString ProcessGroupStateText(native::ProcessGroupState state)
    {
        switch (state)
        {
        case native::ProcessGroupState::Idle: return sourceText(QStringLiteral("尚未核验集合"));
        case native::ProcessGroupState::Ready: return sourceText(QStringLiteral("集合已核验，成员未暂停"));
        case native::ProcessGroupState::Active: return sourceText(QStringLiteral("正在等待成员响应"));
        case native::ProcessGroupState::HeldPartial: return sourceText(QStringLiteral("部分成员已停下"));
        case native::ProcessGroupState::HeldComplete: return sourceText(QStringLiteral("全部成员已停下"));
        case native::ProcessGroupState::Closing: return sourceText(QStringLiteral("正在收尾"));
        case native::ProcessGroupState::Closed: return sourceText(QStringLiteral("集合控制已停止"));
        case native::ProcessGroupState::RecoveryRequired: return sourceText(QStringLiteral("有成员恢复运行未确认"));
        }
        return sourceText(QStringLiteral("未知"));
    }

    QString ProcessGroupActionText(native::ProcessGroupAction action)
    {
        switch (action)
        {
        case native::ProcessGroupAction::Pause: return sourceText(QStringLiteral("暂停"));
        case native::ProcessGroupAction::Continue: return sourceText(QStringLiteral("继续"));
        case native::ProcessGroupAction::Recover: return sourceText(QStringLiteral("重试继续"));
        }
        return sourceText(QStringLiteral("未知"));
    }

    bool ProcessGroupAppliedOperation(const native::ProcessGroupOperation& operation)
    {
        // 被拒绝的记录没有成员结果，不能当作已执行的操作。
        return operation.ledgerResult == native::LedgerResult::Applied && !operation.outcomes.empty();
    }

    QString ProcessGroupMemberModel::NameOf(const native::ProcessGroupTarget& target) const
    {
        const ProcessGroupTargetKey key{target.pid, target.creationFileTime}; // 成员身份键。
        const auto name = names.find(key); // 加入时的进程名。
        if (name != names.end() && !name->second.isEmpty())
        {
            return name->second;
        }
        const auto path = paths.find(key); // 映像路径。
        return path != paths.end() ? ProcessNameFromPath(path->second) : QString();
    }

    QString ProcessGroupMemberModel::PathOf(const native::ProcessGroupTarget& target) const
    {
        const auto path = paths.find({target.pid, target.creationFileTime}); // 映像路径。
        return path != paths.end() ? path->second : QString();
    }

    int ProcessGroupMemberModel::rowCount(const QModelIndex& parent) const
    {
        return parent.isValid() ? 0 : static_cast<int>(targets.size());
    }

    int ProcessGroupMemberModel::columnCount(const QModelIndex& parent) const
    {
        return parent.isValid() ? 0 : 5;
    }

    QVariant ProcessGroupMemberModel::data(const QModelIndex& index, int role) const
    {
        if (!index.isValid() || index.row() < 0 || index.row() >= rowCount() ||
            (role != Qt::DisplayRole && role != Qt::ToolTipRole))
        {
            return {};
        }
        const auto& target = targets.at(index.row()); // 行身份只使用 PID 和启动时间。
        const auto found = std::find_if(result.members.begin(), result.members.end(), [&](const auto& member) {
            return member.target == target;
        });
        // 第 0 列：进程名 (PID)；悬停显示完整身份和映像路径。
        if (index.column() == 0)
        {
            if (role == Qt::ToolTipRole)
            {
                const QString path = PathOf(target); // 映像路径，未知时不显示。
                const QString identity = ProcessIdentityText(NameOf(target), target.pid, target.creationFileTime);
                return path.isEmpty() ? identity : identity + QLatin1Char('\n') + path;
            }
            return ProcessLabelText(NameOf(target), target.pid);
        }
        // 第 1 列：本地启动时间。
        if (index.column() == 1)
        {
            const QString local = FileTimeLocalText(target.creationFileTime); // 本地时间。
            return local.isEmpty() ? sourceText(QStringLiteral("未知")) : local;
        }
        if (found == result.members.end())
        {
            return index.column() == 2 ? sourceText(QStringLiteral("待核验")) : QString();
        }
        // 第 2 列：成员当前状态。
        if (index.column() == 2)
        {
            return found->control ? NativeControlStatusText(found->control->status) : sourceText(QStringLiteral("未暂停"));
        }
        // 第 3 列：是否已解除调试（没有待处理的停下或附加）。
        if (index.column() == 3)
        {
            return YesNoText(found->clean);
        }
        // 第 4 列：失败或被拒绝时的原因与原始码。
        return found->control ? MemberResultText(*found->control) : QString();
    }

    QVariant ProcessGroupMemberModel::headerData(int section, Qt::Orientation orientation, int role) const
    {
        if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
        {
            return {};
        }
        const QStringList titles{QStringLiteral("进程"), QStringLiteral("启动时间"), QStringLiteral("状态"),
            QStringLiteral("已解除调试"), QStringLiteral("结果说明")}; // 中文源文，显示时翻译。
        return section >= 0 && section < titles.size() ? sourceText(titles.at(section)) : QVariant();
    }

    void ProcessGroupMemberModel::Replace(std::vector<native::ProcessGroupTarget> rows)
    {
        beginResetModel();
        targets = std::move(rows);
        result = {};
        endResetModel();
    }

    void ProcessGroupMemberModel::Apply(const native::ProcessGroupResult& snapshot)
    {
        result = snapshot;
        if (!targets.empty())
        {
            emit dataChanged(index(0, 0), index(rowCount() - 1, 4));
        }
    }

    // 字段文档包含成员、集合与操作记录；复制/导出不从可见列反向拼装。
    ks::ui::FieldDocument ProcessGroupDocument(const ProcessGroupSessionSnapshot& shown,
        const ProcessGroupMemberModel& model, const std::vector<native::ProcessGroupTarget>& selected,
        bool configured, const std::string& sessionId, const std::string& selectedTicket)
    {
        ks::ui::FieldDocument document; // 唯一字段源随当前选择更新，不改控制状态。
        document.title = QStringLiteral("进程集合");

        // 集合概况：结论字段在前，会话与原始码收进技术信息。
        document.section(QStringLiteral("集合"))
            .field(QStringLiteral("状态"), configured ? ProcessGroupStateText(shown.result.state) : sourceText(QStringLiteral("尚未核验集合")))
            .field(QStringLiteral("成员数量"), QString::number(model.targets.size()))
            .field(QStringLiteral("刷新时间"), FileTimeLocalText(shown.observedFileTime));
        TechnicalFields groupTech; // 集合技术信息。
        groupTech.add(QStringLiteral("监控会话 ID"), QString::fromStdString(sessionId));
        groupTech.add(QStringLiteral("采样 ID"), QString::fromStdString(shown.sampleId));
        groupTech.add(QStringLiteral("项目 ID"), QString::fromStdString(shown.projectId));
        groupTech.add(QStringLiteral("刷新时间 FILETIME"), shown.observedFileTime ? QString::number(shown.observedFileTime) : QString());
        groupTech.add(QStringLiteral("阶段码"), QString::fromLatin1(shown.result.stage));
        groupTech.add(QStringLiteral("错误码"), shown.result.win32Error ? QString::number(shown.result.win32Error) : QString());
        groupTech.add(QStringLiteral("后台异常摘要"), QString::fromStdString(shown.workerDiagnostic));
        AppendTechnicalGroup(document, groupTech);

        // 最近一次操作：操作名、结果与说明。
        if (shown.lastCommandResult)
        {
            const auto& last = *shown.lastCommandResult;
            document.section(QStringLiteral("最近一次操作"));
            TechnicalFields lastTech; // 最近操作的原始码。
            if (last.operation)
            {
                document.field(QStringLiteral("操作"), ProcessGroupActionText(last.operation->action))
                    .field(QStringLiteral("结果"), LedgerResultText(last.operation->ledgerResult))
                    .field(QStringLiteral("说明"), StageText(last.operation->stage, last.operation->win32Error));
                if (last.ledgerResult == native::LedgerResult::Duplicate)
                {
                    document.field(QStringLiteral("备注"), QStringLiteral("这是重复请求，结果沿用首次执行。"), true);
                }
                lastTech.add(QStringLiteral("操作编号"), QString::fromStdString(last.operation->requestId));
                lastTech.add(QStringLiteral("阶段码"), QString::fromLatin1(last.operation->stage));
                lastTech.add(QStringLiteral("错误码"), last.operation->win32Error ? QString::number(last.operation->win32Error) : QString());
            }
            else
            {
                document.field(QStringLiteral("结果"), LedgerResultText(last.ledgerResult))
                    .field(QStringLiteral("说明"), StageText(last.stage, last.win32Error));
                lastTech.add(QStringLiteral("阶段码"), QString::fromLatin1(last.stage));
                lastTech.add(QStringLiteral("错误码"), last.win32Error ? QString::number(last.win32Error) : QString());
            }
            AppendTechnicalGroup(document, lastTech);
        }

        // 每个选中成员一个分区：身份、状态、停下信息；ID 与修订进技术信息。
        for (const auto& target : selected)
        {
            const QString name = model.NameOf(target); // 成员进程名。
            document.section(sourceText(QStringLiteral("成员 %1")).arg(ProcessLabelText(name, target.pid)))
                .field(QStringLiteral("进程"), ProcessIdentityText(name, target.pid, target.creationFileTime))
                .field(QStringLiteral("映像路径"), model.PathOf(target));
            TechnicalFields memberTech; // 成员技术信息。
            memberTech.add(QStringLiteral("PID"), QString::number(target.pid));
            memberTech.add(QStringLiteral("启动时间 FILETIME"), QString::number(target.creationFileTime));
            for (const auto& identity : shown.identities)
            {
                if (identity.target == target && identity.error != 0)
                {
                    document.field(QStringLiteral("身份核对"), sourceText(QStringLiteral("未通过：进程可能已退出、已被替换或没有权限。")) +
                        TechnicalSuffix({}, identity.error));
                }
            }
            for (const auto& member : shown.result.members)
            {
                if (member.target != target)
                {
                    continue;
                }
                document.field(QStringLiteral("状态"), member.control ? NativeControlStatusText(member.control->status)
                    : sourceText(QStringLiteral("未暂停")))
                    .field(QStringLiteral("已解除调试"), YesNoText(member.clean))
                    .field(QStringLiteral("可以继续"), YesNoText(member.stop.has_value()));
                if (member.control)
                {
                    document.field(QStringLiteral("停下原因"), NativeStopReasonText(member.control->stopReason))
                        .field(QStringLiteral("暂停的线程数"), QString::number(member.control->frozenThreads.size()))
                        .field(QStringLiteral("结果说明"), MemberResultText(*member.control));
                    memberTech.add(QStringLiteral("阶段码"), QString::fromLatin1(member.control->stage));
                    memberTech.add(QStringLiteral("错误码"), member.control->win32Error ? QString::number(member.control->win32Error) : QString());
                }
                if (member.stop)
                {
                    memberTech.add(QStringLiteral("停下记录组 ID"), QString::fromStdString(member.stop->groupId));
                    memberTech.add(QStringLiteral("停下记录 ID"), QString::fromStdString(member.stop->stopId));
                    memberTech.add(QStringLiteral("后端实例 ID"), QString::fromStdString(member.stop->event.backendInstanceId));
                    memberTech.add(QStringLiteral("事件序号"), QString::number(member.stop->event.serial));
                    memberTech.add(QStringLiteral("状态修订"), QString::number(member.stop->stateRevision));
                }
            }
            AppendTechnicalGroup(document, memberTech);
        }

        // 所选操作记录：每个成员的结果说明；原编号与停下记录进技术信息。
        for (const auto& operation : shown.history)
        {
            if (operation.requestId != selectedTicket)
            {
                continue;
            }
            document.section(QStringLiteral("所选操作记录"))
                .field(QStringLiteral("操作"), ProcessGroupActionText(operation.action))
                .field(QStringLiteral("结果"), LedgerResultText(operation.ledgerResult))
                .field(QStringLiteral("说明"), StageText(operation.stage, operation.win32Error));
            TechnicalFields ticketTech; // 记录技术信息。
            ticketTech.add(QStringLiteral("操作编号"), QString::fromStdString(operation.requestId));
            for (const auto& outcome : operation.outcomes)
            {
                const QString label = ProcessLabelText(model.NameOf(outcome.target), outcome.target.pid); // 成员名。
                const QString outcomeText = MemberResultText(outcome.control); // 失败原因，成功时为空。
                document.field(label, outcomeText.isEmpty() ? NativeControlStatusText(outcome.control.status) : outcomeText);
                if (outcome.control.responsibility)
                {
                    const auto& stop = *outcome.control.responsibility; // 历史定位，不授予当前继续资格。
                    ticketTech.add(sourceText(QStringLiteral("%1 停下记录 ID")).arg(label), QString::fromStdString(stop.stopId));
                    ticketTech.add(sourceText(QStringLiteral("%1 事件序号")).arg(label), QString::number(stop.event.serial));
                }
            }
            AppendTechnicalGroup(document, ticketTech);
        }
        ProcessGroupMemoryPane::Append(document, shown); // 内存结果由共享窗格追加，不随当前选择重新解释。
        return document;
    }
}
