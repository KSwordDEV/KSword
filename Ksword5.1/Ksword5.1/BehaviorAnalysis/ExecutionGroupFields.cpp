#include "../Framework.h"
#include "ExecutionGroupFields.h"
#include "GroupControlPresentation.h"
#include "NativeSessionApiPane.h"
#include "ApiTransferPresentation.h"
#include "ProcessGroupMemoryPane.h"
#include "NativeExecutionPresentation.h"
#include "../Internationalization/LanguageManager.h"

#include <QFileInfo>
#include <QStringList>
#include <algorithm>

namespace ks::behavior_analysis
{
    namespace native = execution_group_native;
    namespace
    {
        using ks::i18n::sourceText;

        // Hex：地址仅作显示，零值仍有明确数值含义。
        QString Hex(std::uint64_t value)
        {
            return QStringLiteral("0x%1").arg(value, 0, 16);
        }

        // SiteText：输入固定的断点位置，生成表格里的紧凑位置；完整模块路径放在悬停提示和详情里。
        QString SiteText(const native::ExecutionGroupSite& site)
        {
            if (site.imageWritePages)
            {
                return sourceText(QStringLiteral("监视映像页写入 %1（%2 字节）")).arg(Hex(site.address)).arg(site.rangeBytes);
            }
            if (site.address)
            {
                return site.rangeBytes
                    ? sourceText(QStringLiteral("%1（%2 字节）")).arg(Hex(site.address)).arg(site.rangeBytes)
                    : Hex(site.address);
            }
            const QString module = QFileInfo(QString::fromStdWString(site.modulePath)).fileName(); // 模块文件名。
            return module + QLatin1Char('!') + (site.rva ? Hex(*site.rva) : QString::fromStdString(site.exactExport));
        }

        // SiteKindText：断点类型的界面短词。
        QString SiteKindText(const native::ExecutionGroupSite& site)
        {
            if (site.imageWritePages)
            {
                return sourceText(QStringLiteral("监视映像页写入"));
            }
            if (site.address)
            {
                return site.rangeBytes ? sourceText(QStringLiteral("私有页范围执行")) : sourceText(QStringLiteral("私有地址执行"));
            }
            return site.rva ? sourceText(QStringLiteral("模块 RVA 执行")) : sourceText(QStringLiteral("模块导出执行"));
        }

        // ActionText：执行组操作名称。
        QString ActionText(native::ExecutionGroupAction action)
        {
            switch (action)
            {
            case native::ExecutionGroupAction::Start: return sourceText(QStringLiteral("开始监控"));
            case native::ExecutionGroupAction::Continue: return sourceText(QStringLiteral("继续"));
            case native::ExecutionGroupAction::Step: return sourceText(QStringLiteral("单步"));
            case native::ExecutionGroupAction::CancelStep: return sourceText(QStringLiteral("取消单步"));
            case native::ExecutionGroupAction::Close: return sourceText(QStringLiteral("停止集合控制"));
            case native::ExecutionGroupAction::Pause: return sourceText(QStringLiteral("暂停"));
            case native::ExecutionGroupAction::AddRange: return sourceText(QStringLiteral("追加执行范围"));
            case native::ExecutionGroupAction::AppendMembers: return sourceText(QStringLiteral("追加成员"));
            case native::ExecutionGroupAction::Rearm: return sourceText(QStringLiteral("重新设置断点"));
            default: break;
            }
            return sourceText(QStringLiteral("其他操作"));
        }

        // DispositionText：批量操作中每个成员的处理方式。
        QString DispositionText(const char* disposition)
        {
            const QString code = QString::fromLatin1(disposition ? disposition : ""); // 原始分类码。
            if (code == QStringLiteral("already-held"))
            {
                return sourceText(QStringLiteral("已停下，保持原状"));
            }
            if (code == QStringLiteral("already-running"))
            {
                return sourceText(QStringLiteral("已在运行，跳过"));
            }
            return sourceText(QStringLiteral("已执行"));
        }

        // AppendOutcome：批量操作的单个成员结果；成员名用名称表，失败原因放在值里。
        void AppendOutcome(ks::ui::FieldDocument& document, TechnicalFields& tech, const native::ExecutionGroupOutcome& outcome,
            const ExecutionGroupProcessNames& names)
        {
            const auto name = names.find({outcome.pid, outcome.creationFileTime}); // 进程名。
            const QString label = ProcessLabelText(name != names.end() ? name->second : QString(), outcome.pid); // 成员名。
            const QString problem = MemberResultText(outcome.control); // 失败原因，成功时为空。
            document.field(label, problem.isEmpty()
                ? DispositionText(outcome.disposition) + QStringLiteral(" · ") + NativeControlStatusText(outcome.control.status)
                : problem);
            tech.add(sourceText(QStringLiteral("%1 启动时间 FILETIME")).arg(label), QString::number(outcome.creationFileTime));
            tech.add(sourceText(QStringLiteral("%1 处理分类")).arg(label), QString::fromLatin1(outcome.disposition));
            tech.add(sourceText(QStringLiteral("%1 阶段码")).arg(label), QString::fromLatin1(outcome.control.stage));
            tech.add(sourceText(QStringLiteral("%1 错误码")).arg(label),
                outcome.control.win32Error ? QString::number(outcome.control.win32Error) : QString());
        }

        // AppendControl：把同一份原始控制结果写成字段；用户判断所需字段在当前分区，内部编号进 tech。
        void AppendControl(ks::ui::FieldDocument& document, TechnicalFields& tech, const native::NativeControlResult& state)
        {
            // 状态与结论。
            document.field(QStringLiteral("状态"), NativeControlStatusText(state.status));
            if (state.stopReason != native::NativeStopReason::None)
            {
                document.field(QStringLiteral("停下原因"), NativeStopReasonText(state.stopReason));
            }
            const QString problem = MemberResultText(state); // 失败或被拒绝的原因。
            if (!problem.isEmpty())
            {
                document.field(QStringLiteral("结果说明"), problem);
            }
            if (state.ledgerResult != native::LedgerResult::Applied)
            {
                document.field(QStringLiteral("处理结果"), LedgerResultText(state.ledgerResult));
            }
            document.field(QStringLiteral("已解除调试"), YesNoText(state.clean));
            tech.add(QStringLiteral("进程实例 ID"), QString::fromStdString(state.processInstanceId));
            tech.add(QStringLiteral("阶段码"), QString::fromLatin1(state.stage));
            tech.add(QStringLiteral("错误码"), state.win32Error ? QString::number(state.win32Error) : QString());

            // 手动暂停回执：与断点命中、继续和单步分开。
            if (state.armedPause)
            {
                const auto& pause = *state.armedPause;
                document.field(QStringLiteral("手动暂停"), ArmedPauseStateText(pause.state));
                const QString pauseProblem = StageText(pause.stage, pause.win32Error); // 暂停失败原因。
                if (!pauseProblem.isEmpty())
                {
                    document.field(QStringLiteral("手动暂停说明"), pauseProblem);
                }
                tech.add(QStringLiteral("暂停请求编号"), QString::fromStdString(pause.request.requestId));
                tech.add(QStringLiteral("暂停停下记录组"), pause.groupId ? QString::fromStdString(*pause.groupId) : QString());
                tech.add(QStringLiteral("暂停事件序号"), pause.event ? QString::number(pause.event->serial) : QString());
            }

            // 停下记录：内部编号只进技术信息。
            if (state.responsibility)
            {
                const auto& stop = *state.responsibility;
                tech.add(QStringLiteral("停下记录 ID"), QString::fromStdString(stop.stopId));
                tech.add(QStringLiteral("停下记录组 ID"), QString::fromStdString(stop.groupId));
                tech.add(QStringLiteral("事件序号"), QString::number(stop.event.serial));
                tech.add(QStringLiteral("后端实例 ID"), QString::fromStdString(stop.event.backendInstanceId));
                tech.add(QStringLiteral("事件线程身份"), QString::fromStdString(stop.actualEventThread.threadId));
            }
            if (state.group)
            {
                const auto& group = *state.group; // 当前停下范围与修订。
                document.field(QStringLiteral("停下范围"), StopGroupStateText(group.state))
                    .field(QStringLiteral("暂停的线程数"), QString::number(state.frozenThreads.size()));
                tech.add(QStringLiteral("状态修订"), QString::number(group.stateRevision));
                tech.add(QStringLiteral("成员修订"), QString::number(group.membershipRevision));
                tech.add(QStringLiteral("成员摘要"), QString::fromStdString(group.membershipSha256));
            }
            if (state.pending)
            {
                document.field(QStringLiteral("命中线程 TID"), QString::number(state.pending->tid));
                tech.add(QStringLiteral("事件类型码"), QString::number(state.pending->eventCode));
            }

            // 实际断点：地址、状态与说明；装载文件散列进技术信息。
            if (state.breakpoint)
            {
                const auto& binding = *state.breakpoint;
                document.field(binding.imageWritePages ? QStringLiteral("映像页起点") : QStringLiteral("断点地址"), Hex(binding.address))
                    .field(binding.imageWritePages ? QStringLiteral("写入关注字节数") : QStringLiteral("执行范围字节数"),
                        QString::number(binding.rangeBytes))
                    .field(QStringLiteral("断点状态"), BreakpointStateText(binding.state))
                    .field(QStringLiteral("等待模块加载"), YesNoText(binding.waitingForModule));
                const QString bindingProblem = StageText(binding.stage, binding.win32Error); // 断点设置失败原因。
                if (!bindingProblem.isEmpty())
                {
                    document.field(QStringLiteral("断点说明"), bindingProblem);
                }
                tech.add(QStringLiteral("实际装载文件 SHA256"), binding.imageSha256 ? QString::fromStdString(*binding.imageSha256) : QString());
                tech.add(QStringLiteral("断点阶段码"), QString::fromLatin1(binding.stage));
                tech.add(QStringLiteral("断点错误码"), binding.win32Error ? QString::number(binding.win32Error) : QString());
                if (binding.imageWritePages && binding.imageWrite)
                {
                    const auto& write = *binding.imageWrite; // 写入事务字段，来源为同一快照。
                    const auto bytes = [](const std::vector<std::uint8_t>& values) // 原字节按顺序格式化为十六进制。
                    {
                        QStringList parts; // 空数组表示尚未取得，不补零。
                        for (const auto value : values)
                        {
                            parts.append(QStringLiteral("%1").arg(static_cast<unsigned>(value), 2, 16, QLatin1Char('0')));
                        }
                        return parts.isEmpty() ? sourceText(QStringLiteral("尚未取得")) : parts.join(QLatin1Char(' '));
                    };
                    document.field(QStringLiteral("写入阶段"), write.completed ? sourceText(QStringLiteral("已读到写入后的字节"))
                        : sourceText(QStringLiteral("写入之前")))
                        .field(QStringLiteral("指令地址"), Hex(write.instructionAddress))
                        .field(QStringLiteral("写入线程 TID"), QString::number(write.tid))
                        .field(QStringLiteral("可以受控推进"), YesNoText(write.advanceSupported))
                        .field(QStringLiteral("实际写入地址"), write.advanceSupported ? Hex(write.writeAddress) : sourceText(QStringLiteral("尚未取得")))
                        .field(QStringLiteral("实际写入字节数"), write.advanceSupported
                            ? QString::number(write.before.size()) : sourceText(QStringLiteral("尚未取得")))
                        .field(QStringLiteral("写入前字节"), bytes(write.before))
                        .field(QStringLiteral("写入后字节"), write.completed ? bytes(write.after) : sourceText(QStringLiteral("尚未取得")));
                    tech.add(QStringLiteral("写入事务序号"), QString::number(write.sequence));
                    tech.add(QStringLiteral("写入故障地址"), Hex(write.faultAddress));
                    tech.add(QStringLiteral("写入线程启动 FILETIME"), QString::number(write.threadCreation));
                    tech.add(QStringLiteral("指令解码错误码"), QString::number(write.decodeError));
                }
                if (!binding.imageWritePages)
                {
                    document.field(QStringLiteral("已加入的执行范围"), QString::number(binding.executionRanges.size()));
                    std::uint64_t totalRangeBytes = 0; // 已加入范围的总字节数。
                    bool totalValid = true; // 总量溢出时显示不可用。
                    for (const auto& range : binding.executionRanges)
                    {
                        document.field(QStringLiteral("范围起点 / 字节数 / 分配基址"),
                            QStringLiteral("%1 / %2 / %3").arg(Hex(range.base)).arg(range.bytes).arg(Hex(range.allocationBase)));
                        if (range.bytes > UINT64_MAX - totalRangeBytes)
                        {
                            totalValid = false;
                        }
                        else
                        {
                            totalRangeBytes += range.bytes;
                        }
                    }
                    document.field(QStringLiteral("范围总字节数"), totalValid ? QString::number(totalRangeBytes) : sourceText(QStringLiteral("不可用")))
                        .field(QStringLiteral("范围总页数"), totalValid ? QString::number(totalRangeBytes / 4096) : sourceText(QStringLiteral("不可用")));
                }
            }

            // 追加执行范围的回执：结论在前，请求坐标进技术信息。
            if (state.executionRange)
            {
                const auto& receipt = *state.executionRange;
                const auto& stop = receipt.request.stop; // 提交时的停下记录坐标。
                const QString rangeProblem = StageText(receipt.stage, receipt.win32Error); // 失败原因。
                document.field(QStringLiteral("追加范围结果"), rangeProblem.isEmpty() ? YesNoText(receipt.added) : rangeProblem)
                    .field(QStringLiteral("新范围起点"), Hex(receipt.request.address))
                    .field(QStringLiteral("范围字节数"), QString::number(receipt.request.bytes))
                    .field(QStringLiteral("失败时已完整撤回"), YesNoText(receipt.rollbackComplete));
                tech.add(QStringLiteral("范围请求编号"), QString::fromStdString(stop.requestId));
                tech.add(QStringLiteral("范围结果状态修订"), QString::number(receipt.stateRevision));
                tech.add(QStringLiteral("范围请求状态修订"), QString::number(stop.expectedStateRevision));
                tech.add(QStringLiteral("范围请求停下记录组"), QString::fromStdString(stop.groupId));
                tech.add(QStringLiteral("范围请求停下记录"), QString::fromStdString(stop.stopId));
                tech.add(QStringLiteral("范围请求事件"), QStringLiteral("%1 / %2")
                    .arg(QString::fromStdString(stop.event.backendInstanceId)).arg(stop.event.serial));
                tech.add(QStringLiteral("范围请求采样"), QString::fromStdString(stop.owner.sampleId));
                tech.add(QStringLiteral("范围请求会话"), QString::fromStdString(stop.owner.sessionId));
                tech.add(QStringLiteral("范围请求代次"), QString::fromStdString(stop.owner.epoch));
                tech.add(QStringLiteral("范围请求后端"), QString::fromStdString(stop.owner.backendInstanceId));
            }

            // 寄存器、调用栈与单步结果：与单目标页共用同一套字段。
            if (state.registers)
            {
                for (const auto& field : native::NativeStopRegisterFields)
                {
                    document.field(QString::fromLatin1(field.name).toUpper(), Hex((*state.registers).*(field.value)));
                }
            }
            AppendNativeStopStackFields(document, state.stack);
            if (state.step)
            {
                AppendNativeStepFields(document, *state.step);
            }

            // 继续结果与恢复失败。
            if (state.release)
            {
                if (state.release->receipt)
                {
                    document.field(QStringLiteral("继续结果"), ReleaseResultText(state.release->receipt->result));
                }
                if (state.release->readback)
                {
                    document.field(QStringLiteral("继续后确认"), ReleaseResultText(state.release->readback->result));
                }
                tech.add(QStringLiteral("继续请求编号"), state.releaseRequestId ? QString::fromStdString(*state.releaseRequestId) : QString());
                tech.add(QStringLiteral("继续发出修订"), QString::number(state.release->issuedRevision));
            }
            if (state.firstRecoveryFailure)
            {
                document.field(QStringLiteral("首次恢复失败"),
                    StageText(state.firstRecoveryFailure->stage, state.firstRecoveryFailure->win32Error));
            }
        }
    }

    // 采集页与集合页共用：控制字段写入当前分区，内部编号作为收起的子分组附在末尾。
    void AppendNativeControlFields(ks::ui::FieldDocument& document, const native::NativeControlResult& state)
    {
        TechnicalFields tech; // 本次控制结果的技术信息。
        AppendControl(document, tech, state);
        AppendTechnicalGroup(document, tech); // 子分组不改变后续 field() 的归属。
    }

    // 输入集合枚举，返回准确状态文字；“全部成员已停下”指各成员分别停下，不承诺同时停下。
    QString ExecutionGroupStateText(native::ExecutionGroupState state)
    {
        using ks::i18n::sourceText;
        switch (state)
        {
        case native::ExecutionGroupState::Idle: return sourceText(QStringLiteral("尚未开始"));
        case native::ExecutionGroupState::Active: return sourceText(QStringLiteral("监控中，等待断点命中"));
        case native::ExecutionGroupState::HeldPartial: return sourceText(QStringLiteral("部分成员已停下"));
        case native::ExecutionGroupState::HeldComplete: return sourceText(QStringLiteral("全部成员已停下"));
        case native::ExecutionGroupState::PartialFailure: return sourceText(QStringLiteral("部分成员启动失败"));
        case native::ExecutionGroupState::RecoveryRequired: return sourceText(QStringLiteral("有成员恢复运行未确认"));
        case native::ExecutionGroupState::Closing: return sourceText(QStringLiteral("正在收尾"));
        case native::ExecutionGroupState::Closed: return sourceText(QStringLiteral("集合控制已停止"));
        }
        return sourceText(QStringLiteral("未知"));
    }

    // 输入已发布成员，核对停下与条件同一版本；不执行查询，后台实际动作仍再次核对完整停下记录。
    bool ExecutionGroupCanRelease(const native::ExecutionGroupMember& member)
    {
        const auto& binding = member.control.breakpoint; // 写前未知指令保持原停下，不能亮起推进按钮。
        // 单成员单步仍要求已停下；批量继续的“已在运行”资格由后台单独判断。
        return native::DataWatchHeldStop(member.control) && native::OwnedExecutionGroup::CanContinueMember(member) &&
            !(binding && binding->imageWritePages && binding->imageWrite &&
                !binding->imageWrite->completed && !binding->imageWrite->advanceSupported);
    }

    // 输入同一成员及目标模式，输出已停下时的单步资格；手动暂停与写前跳出明确拒绝。
    bool ExecutionGroupCanStep(const native::ExecutionGroupMember& member, native::NativeStepMode mode)
    {
        const auto& binding = member.control.breakpoint; // 只使用后台发布的写入阶段，不从地址推断。
        return ExecutionGroupCanRelease(member) && member.control.stopReason != native::NativeStopReason::ManualPause &&
            !(binding && binding->imageWritePages && binding->imageWrite && !binding->imageWrite->completed &&
                mode == native::NativeStepMode::Out);
    }

    int ExecutionGroupMemberModel::rowCount(const QModelIndex& parent) const
    {
        return parent.isValid() ? 0 : static_cast<int>(sites.size()); // 开始后目录不会被刷新隐式扩展。
    }

    int ExecutionGroupMemberModel::columnCount(const QModelIndex& parent) const
    {
        return parent.isValid() ? 0 : 4; // 管理概览四列，完整字段在下方统一文档。
    }

    QString ExecutionGroupMemberModel::NameOf(std::uint32_t pid, std::uint64_t creationFileTime) const
    {
        const auto found = names.find({pid, creationFileTime}); // 加入时记录的进程名。
        return found != names.end() ? found->second : QString();
    }

    QVariant ExecutionGroupMemberModel::data(const QModelIndex& index, int role) const
    {
        if (!index.isValid() || index.row() < 0 || index.row() >= rowCount() || index.column() < 0 || index.column() >= 4 ||
            (role != Qt::DisplayRole && role != Qt::ToolTipRole))
        {
            return {};
        }
        const auto& site = sites.at(index.row()); // PID 和启动时间共同构成行身份。
        const auto member = std::find_if(result.members.begin(), result.members.end(), [&](const auto& item)
        {
            return item.site.pid == site.pid && item.site.creationFileTime == site.creationFileTime;
        });
        // 第 0 列：进程名 (PID)；悬停显示启动时间。
        if (index.column() == 0)
        {
            const QString name = NameOf(site.pid, site.creationFileTime); // 进程名，未知时为空。
            return role == Qt::ToolTipRole ? ProcessIdentityText(name, site.pid, site.creationFileTime)
                : ProcessLabelText(name, site.pid);
        }
        // 第 1 列：断点位置；悬停显示类型、完整模块路径与期望文件散列。
        if (index.column() == 1)
        {
            if (role == Qt::ToolTipRole)
            {
                QStringList lines{SiteKindText(site)}; // 提示各行。
                if (!site.modulePath.empty())
                {
                    lines.append(QString::fromStdWString(site.modulePath));
                }
                if (site.imageSha256)
                {
                    lines.append(sourceText(QStringLiteral("期望文件 SHA256：%1")).arg(QString::fromStdString(*site.imageSha256)));
                }
                return lines.join(QLatin1Char('\n'));
            }
            return SiteText(site);
        }
        if (member == result.members.end())
        {
            return index.column() == 2 ? sourceText(QStringLiteral("待开始")) : QString();
        }
        // 第 2 列：成员状态；已附加但模块尚未加载时单独说明。
        if (index.column() == 2)
        {
            if (member->control.breakpoint && member->control.breakpoint->waitingForModule)
            {
                return sourceText(QStringLiteral("等待模块加载"));
            }
            return NativeControlStatusText(member->control.status);
        }
        // 第 3 列：失败或被拒绝的原因。
        return MemberResultText(member->control);
    }

    QVariant ExecutionGroupMemberModel::headerData(int section, Qt::Orientation orientation, int role) const
    {
        const QStringList titles{QStringLiteral("进程"), QStringLiteral("断点位置"),
            QStringLiteral("状态"), QStringLiteral("结果说明")}; // 四列互补，中文源文显示时翻译。
        return orientation == Qt::Horizontal && role == Qt::DisplayRole && section >= 0 && section < titles.size()
            ? sourceText(titles.at(section)) : QVariant();
    }

    void ExecutionGroupMemberModel::Replace(std::vector<native::ExecutionGroupSite> rows)
    {
        beginResetModel(); // 只有增删待开始列表时才重置，调用方恢复选择。
        sites = std::move(rows);
        result = {};
        endResetModel();
    }

    void ExecutionGroupMemberModel::Apply(const native::ExecutionGroupResult& snapshot)
    {
        result = snapshot; // 原成员只更新值；追加的新行保持已有多选和行身份。
        if (!snapshot.collectionId.empty() && snapshot.members.size() > sites.size())
        {
            const auto first = sites.size(); // 原成员不会移除或重排，新增成员只出现在末尾。
            beginInsertRows({}, static_cast<int>(first), static_cast<int>(snapshot.members.size() - 1));
            for (std::size_t row = first; row < snapshot.members.size(); ++row)
            {
                sites.push_back(snapshot.members[row].site); // 使用后台解析后的实际位置，不借当前表单重建。
            }
            endInsertRows();
        }
        if (!sites.empty())
        {
            emit dataChanged(index(0, 0), index(rowCount() - 1, 3));
        }
    }

    void ExecutionGroupMemberModel::Relocalize()
    {
        emit headerDataChanged(Qt::Horizontal, 0, 3); // 切换语言不重置模型身份。
        Apply(result);
    }

    // 输入实际快照、固定目录和选择，输出唯一可搜索/复制/导出的字段文档。
    ks::ui::FieldDocument ExecutionGroupDocument(const ExecutionGroupSessionSnapshot& snapshot,
        const std::vector<native::ExecutionGroupSite>& sites, const std::vector<int>& selected,
        const ExecutionGroupProcessNames& names)
    {
        ks::ui::FieldDocument document; // 全部字段同源，不维护隐藏的第二份数据树。
        document.title = QStringLiteral("执行组");

        // 集合概况：状态与策略在前，集合编号和原始时间进技术信息。
        document.section(QStringLiteral("集合"))
            .field(QStringLiteral("状态"), snapshot.revision ? ExecutionGroupStateText(snapshot.result.state)
                : sourceText(QStringLiteral("尚未开始")))
            .field(QStringLiteral("成员数量"), QString::number(sites.size()))
            .field(QStringLiteral("刷新时间"), FileTimeLocalText(snapshot.observedFileTime))
            .field(QStringLiteral("命中后暂停其他成员"), YesNoText(snapshot.result.holdPeersOnHit))
            .note(QStringLiteral("各成员分别命中、分别停下，不保证同时停下。"));
        TechnicalFields groupTech; // 集合技术信息。
        groupTech.add(QStringLiteral("集合 ID"), QString::fromStdString(snapshot.result.collectionId));
        groupTech.add(QStringLiteral("刷新时间 FILETIME"), snapshot.observedFileTime ? QString::number(snapshot.observedFileTime) : QString());
        groupTech.add(QStringLiteral("后台异常摘要"), QString::fromStdString(snapshot.diagnostic));
        AppendTechnicalGroup(document, groupTech);

        // 保存位置：项目目录、保存结果；项目/采样编号与完整 JSON 进技术信息。
        if (snapshot.archive.configured || !snapshot.archive.setup)
        {
            const auto archive = Ksword::BehaviorAnalysis::DescribeExecutionGroupArchive(snapshot.archive); // 后台纯值。
            const QString setupProblem = ProjectResultText(snapshot.archive.setup); // 项目准备失败原因。
            document.section(QStringLiteral("保存位置"))
                .field(QStringLiteral("项目目录"), QString::fromStdWString(snapshot.archive.directory))
                .field(QStringLiteral("项目准备"), setupProblem.isEmpty() ? sourceText(QStringLiteral("成功")) : setupProblem)
                .field(QStringLiteral("自动保存新的断点命中"), YesNoText(snapshot.archive.autoSaveExecution))
                .field(QStringLiteral("已保存的命中数"), QString::number(snapshot.archive.verifiedExecutionSaves));
            if (snapshot.archive.saved && !snapshot.archive.saved->status)
            {
                document.field(QStringLiteral("最近一次保存"), ProjectResultText(snapshot.archive.saved->status));
            }
            if (snapshot.archive.autoSaveStopped)
            {
                document.field(QStringLiteral("自动保存"), ProjectResultText(snapshot.archive.automaticStatus).isEmpty()
                    ? sourceText(QStringLiteral("已停止")) : ProjectResultText(snapshot.archive.automaticStatus));
            }
            TechnicalFields archiveTech; // 保存技术信息。
            archiveTech.add(QStringLiteral("项目 ID"), QString::fromStdString(snapshot.archive.projectId));
            archiveTech.add(QStringLiteral("采样 ID"), QString::fromStdString(snapshot.archive.sampleId));
            archiveTech.add(QStringLiteral("保存结果 JSON"), QString::fromStdString(Ksword::Evidence::WriteJson(archive)));
            AppendTechnicalGroup(document, archiveTech);
        }

        // API 采集、内存读取与保存：由共享窗格追加，不随当前选择改写来源。
        if (snapshot.archive.api)
        {
            NativeSessionApiPane::AppendFields(document, *snapshot.archive.api);
        }
        if (snapshot.archive.memory.capture || snapshot.archive.memory.receipt)
        {
            if (snapshot.archive.memory.capture)
            {
                ProcessGroupMemoryPane::AppendCapture(document, *snapshot.archive.memory.capture);
            }
            document.section(QStringLiteral("本次读取的内存"));
            const QString memoryProblem = ProjectResultText(snapshot.archive.memory.status); // 读取或保存失败原因。
            if (!memoryProblem.isEmpty())
            {
                document.field(QStringLiteral("读取或保存"), memoryProblem);
            }
            TechnicalFields memoryTech; // 内存结果技术信息。
            memoryTech.add(QStringLiteral("内存结果 JSON"), QString::fromStdString(Ksword::Evidence::WriteJson(
                Ksword::BehaviorAnalysis::DescribeExecutionGroupMemory(snapshot.archive.memory))));
            AppendTechnicalGroup(document, memoryTech);
        }
        if (snapshot.apiStartup)
        {
            NativeSessionApiPane::AppendProgress(document, *snapshot.apiStartup);
        }
        if (snapshot.apiCheckpoint && snapshot.apiRules)
        {
            NativeSessionApiPane::AppendCheckpoint(document, *snapshot.apiCheckpoint, *snapshot.apiRules);
        }
        if (snapshot.apiTransfers)
        {
            // 候选与实际执行分别显示；共享投影保留写入/请求双方各自的保存位置。
            const auto& transfers = *snapshot.apiTransfers;
            AppendApiTransferProgress(document, transfers.candidateCount, transfers.evictedWrites,
                transfers.recent.empty() ? nullptr : &transfers.recent.back(),
                transfers.networkTraffic.type() == Ksword::Evidence::JsonType::Null ? QString() :
                    QString::fromStdString(Ksword::Evidence::WriteJson(transfers.networkTraffic)),
                transfers.agentEtw.type() == Ksword::Evidence::JsonType::Null ? QString() :
                    QString::fromStdString(Ksword::Evidence::WriteJson(transfers.agentEtw)));
            AppendApiApcProgress(document, transfers.apcCandidateCount,
                transfers.recentApc.empty() ? nullptr : &transfers.recentApc.back());
            AppendApiContextProgress(document, transfers.contextCandidateCount,
                transfers.recentContext.empty() ? nullptr : &transfers.recentContext.back());
        }

        // 每个选中成员一个分区：位置与条件在前，实际状态随后，内部编号进技术信息。
        for (const int row : selected)
        {
            if (row < 0 || row >= static_cast<int>(sites.size()))
            {
                continue;
            }
            const auto& site = sites.at(row); // 所选成员以 PID + 启动时间定位。
            const auto nameIt = names.find({site.pid, site.creationFileTime}); // 进程名。
            const QString name = nameIt != names.end() ? nameIt->second : QString();
            document.section(sourceText(QStringLiteral("成员 %1")).arg(ProcessLabelText(name, site.pid)))
                .field(QStringLiteral("进程"), ProcessIdentityText(name, site.pid, site.creationFileTime))
                .field(QStringLiteral("断点类型"), SiteKindText(site))
                .field(site.imageWritePages ? QStringLiteral("映像页起点") : QStringLiteral("断点位置"),
                    site.imageWritePages ? Hex(site.address) : SiteText(site));
            if (!site.modulePath.empty())
            {
                document.field(QStringLiteral("模块路径"), QString::fromStdWString(site.modulePath));
            }
            if (site.imageSha256)
            {
                document.field(QStringLiteral("期望文件 SHA256"), QString::fromStdString(*site.imageSha256));
            }
            if (site.imageWritePages)
            {
                document.field(QStringLiteral("写入关注字节数"), QString::number(site.rangeBytes));
            }
            else
            {
                document.field(QStringLiteral("命中条件"), site.conditionSource.empty()
                    ? sourceText(QStringLiteral("无（每次命中都停）")) : QString::fromStdWString(site.conditionSource));
            }
            TechnicalFields memberTech; // 成员技术信息。
            memberTech.add(QStringLiteral("PID"), QString::number(site.pid));
            memberTech.add(QStringLiteral("启动时间 FILETIME"), QString::number(site.creationFileTime));
            memberTech.add(QStringLiteral("关联的断点定义 ID"), QString::fromStdString(site.definitionId));
            for (const auto& member : snapshot.result.members)
            {
                if (member.site.pid != site.pid || member.site.creationFileTime != site.creationFileTime)
                {
                    continue;
                }
                if (!member.site.definitionId.empty())
                {
                    // 后台核对后继承的定义约束，不能以输入框空值显示成无约束。
                    memberTech.add(QStringLiteral("核对后的断点定义 ID"), QString::fromStdString(member.site.definitionId));
                    memberTech.add(QStringLiteral("继承的期望文件 SHA256"), member.site.imageSha256
                        ? QString::fromStdString(*member.site.imageSha256) : QString());
                }
                document.field(QStringLiteral("已附加"), YesNoText(member.attachAccepted));
                memberTech.add(QStringLiteral("采样 ID"), QString::fromStdString(member.owner.sampleId));
                memberTech.add(QStringLiteral("监控会话 ID"), QString::fromStdString(member.owner.sessionId));
                memberTech.add(QStringLiteral("会话代次"), QString::fromStdString(member.owner.epoch));
                memberTech.add(QStringLiteral("后端实例 ID"), QString::fromStdString(member.owner.backendInstanceId));
                AppendControl(document, memberTech, member.control);

                // 条件统计与最近一次结论；求值码与事件编号进技术信息。
                document.field(QStringLiteral("条件为真 / 为假 / 未知"), QStringLiteral("%1 / %2 / %3")
                    .arg(member.condition.trueCount).arg(member.condition.falseCount).arg(member.condition.unknownCount));
                if (member.condition.last)
                {
                    const auto& decision = *member.condition.last; // 最近一次条件判断。
                    const auto fault = Ksword::BehaviorAnalysis::Rules::EvaluationFaultId(decision.evaluation.fault); // 故障名。
                    document.field(QStringLiteral("最近条件结论"),
                        decision.evaluation.truth == Ksword::BehaviorAnalysis::Rules::Truth::True
                            ? sourceText(QStringLiteral("条件为真，已停下"))
                            : decision.evaluation.truth == Ksword::BehaviorAnalysis::Rules::Truth::False
                                ? sourceText(QStringLiteral("条件为假，已自动继续")) : sourceText(QStringLiteral("条件未知，已停下")));
                    if (decision.failureStage || decision.release == native::ReleaseResult::Continued)
                    {
                        document.field(QStringLiteral("自动继续"), decision.failureStage
                            ? StageText(decision.failureStage, decision.releaseError) : sourceText(QStringLiteral("已自动继续")));
                    }
                    memberTech.add(QStringLiteral("条件事件序号"), QString::number(decision.event.serial));
                    memberTech.add(QStringLiteral("条件停下记录组"), QString::fromStdString(decision.groupId));
                    memberTech.add(QStringLiteral("条件状态修订"), QString::number(decision.stateRevision));
                    memberTech.add(QStringLiteral("条件真值码"), QString::number(static_cast<int>(decision.evaluation.truth)));
                    memberTech.add(QStringLiteral("条件求值故障"), QStringLiteral("%1 (%2)")
                        .arg(static_cast<int>(decision.evaluation.fault))
                        .arg(QString::fromLatin1(fault.data(), static_cast<qsizetype>(fault.size()))));
                    memberTech.add(QStringLiteral("自动继续错误码"), decision.releaseError ? QString::number(decision.releaseError) : QString());
                }
            }
            AppendTechnicalGroup(document, memberTech);
        }

        // 最近一次“命中后暂停其他成员”：与用户手动操作分开显示。
        if (snapshot.result.peerHold)
        {
            const auto& hold = *snapshot.result.peerHold;
            document.section(QStringLiteral("最近一次命中联动暂停"));
            TechnicalFields holdTech; // 触发来源技术信息。
            holdTech.add(QStringLiteral("触发成员后端实例"), QString::fromStdString(hold.triggerOwner.backendInstanceId));
            holdTech.add(QStringLiteral("触发成员采样 ID"), QString::fromStdString(hold.triggerOwner.sampleId));
            holdTech.add(QStringLiteral("触发成员会话 ID"), QString::fromStdString(hold.triggerOwner.sessionId));
            holdTech.add(QStringLiteral("触发事件序号"), QString::number(hold.triggerEvent.serial));
            for (const auto& outcome : hold.outcomes)
            {
                AppendOutcome(document, holdTech, outcome, names);
            }
            AppendTechnicalGroup(document, holdTech);
        }

        // 最近一次手动操作：操作名、是否受理、说明，以及每个成员的处理结果。
        if (snapshot.result.operation)
        {
            const auto& operation = *snapshot.result.operation;
            const QString problem = StageText(operation.stage, operation.win32Error); // 批次失败原因。
            document.section(QStringLiteral("最近一次操作"))
                .field(QStringLiteral("操作"), ActionText(operation.action))
                .field(QStringLiteral("已受理"), YesNoText(operation.admitted));
            if (!problem.isEmpty())
            {
                document.field(QStringLiteral("说明"), problem);
            }
            TechnicalFields operationTech; // 操作技术信息。
            operationTech.add(QStringLiteral("阶段码"), QString::fromLatin1(operation.stage));
            operationTech.add(QStringLiteral("错误码"), operation.win32Error ? QString::number(operation.win32Error) : QString());
            for (const auto& outcome : operation.outcomes)
            {
                AppendOutcome(document, operationTech, outcome, names);
            }
            AppendTechnicalGroup(document, operationTech);
        }
        return document;
    }
}
