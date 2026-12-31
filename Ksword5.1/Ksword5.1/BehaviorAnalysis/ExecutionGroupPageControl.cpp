#include "../Framework.h"
#include "ExecutionGroupPage.h"
#include "ExecutionGroupFields.h"
#include "ExecutionGroupSiteEditor.h"
#include "GroupControlPresentation.h"
#include "PrivateExecutionRangePane.h"
#include "NativeSessionApiPane.h"
#include "ProcessGroupMemoryPane.h"
#include "../Framework/BackgroundTaskRegistry.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/ResultTableHost.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/ThemeStatusRole.h"

#include <QCheckBox>
#include <QGroupBox>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QTimer>
#include <QUuid>
#include <algorithm>

namespace ks::behavior_analysis
{
    namespace native = execution_group_native;
    using ks::i18n::sourceText;

    namespace
    {
        // SameInstance：判断成员是否是列表中的同一进程（PID + 启动时间）。
        bool SameInstance(const native::ExecutionGroupMember& member, const native::ExecutionGroupSite& site)
        {
            return member.site.pid == site.pid && member.site.creationFileTime == site.creationFileTime;
        }

        // WriteBeforeAdvanceBlocked：映像页写入停在写入前且指令无法受控推进时，不能继续。
        bool WriteBeforeAdvanceBlocked(const native::ExecutionGroupMember& member)
        {
            const auto& binding = member.control.breakpoint; // 同一成员的写前推进范围。
            return binding && binding->imageWritePages && binding->imageWrite &&
                !binding->imageWrite->completed && !binding->imageWrite->advanceSupported;
        }
    }

    // 工作台转交从采样带入的成员；只追加列表，不覆盖表单或启动任何会话。
    bool ExecutionGroupPage::AddEvidenceDraft(const Ksword::Evidence::NativeExecutionSiteDraft& draft)
    {
        if (m_session ||
            std::any_of(m_model->sites.begin(), m_model->sites.end(), [&](const auto& site) { return site.pid == draft.pid; }))
        {
            return false;
        }
        native::ExecutionGroupSite site; // 无旧会话、条件或停下记录的新成员。
        site.pid = draft.pid;
        site.creationFileTime = draft.creationFileTime;
        site.address = draft.address;
        site.rangeBytes = draft.rangeBytes;
        auto rows = m_model->sites; // 成功追加后才一次发布，表单保持不变。
        rows.push_back(std::move(site));
        std::erase_if(m_evidenceDrafts, [&](const auto& origin) // 淘汰已移除成员的来源，存储有界。
        {
            return std::none_of(m_model->sites.begin(), m_model->sites.end(), [&](const auto& existing)
            {
                return existing.pid == origin.pid && existing.creationFileTime == origin.creationFileTime &&
                    existing.address == origin.address && existing.rangeBytes == origin.rangeBytes;
            });
        });
        m_evidenceDrafts.push_back(draft);
        RememberName(draft.pid, draft.creationFileTime);
        m_model->Replace(std::move(rows));
        m_members->selectRow(m_model->rowCount() - 1);
        m_inputError.clear();
        Render();
        Detail();
        return true;
    }

    // 输入 all 范围开关，返回点击时全部所选行；不从第一行推断批次。
    std::vector<int> ExecutionGroupPage::Selected(bool all) const
    {
        std::vector<int> rows; // 行号只在本次操作中定位固定目录，不传给后台。
        if (all)
        {
            for (int row = 0; row < m_model->rowCount(); ++row)
            {
                rows.push_back(row);
            }
        }
        else
        {
            for (const auto& index : m_members->selectionModel()->selectedRows())
            {
                rows.push_back(index.row());
            }
            std::sort(rows.begin(), rows.end()); // 按目录顺序提交所选子集。
        }
        return rows;
    }

    // RememberName：记入进程名与映像路径；表单已知时直接使用，否则核对启动时间后读取一次。
    void ExecutionGroupPage::RememberName(std::uint32_t pid, std::uint64_t creationFileTime, const QString& knownName,
        const QString& knownPath)
    {
        auto& name = m_model->names[{pid, creationFileTime}]; // 名称表项，已有名称时不重复读取。
        if (!knownName.isEmpty())
        {
            name = knownName;
        }
        else if (name.isEmpty())
        {
            name = LookupProcessName(pid, creationFileTime);
        }
        if (!knownPath.isEmpty())
        {
            m_model->paths[{pid, creationFileTime}] = knownPath; // 映像路径，用于右键定位。
        }
    }

    // DescribeRows：确认框目标清单，每行“进程名 (PID) · 启动于 …”。
    QStringList ExecutionGroupPage::DescribeRows(const std::vector<int>& rows) const
    {
        QStringList lines; // 目标清单。
        for (const int row : rows)
        {
            if (row < 0 || row >= static_cast<int>(m_model->sites.size()))
            {
                continue;
            }
            const auto& site = m_model->sites.at(row);
            lines.append(ProcessIdentityText(m_model->NameOf(site.pid, site.creationFileTime), site.pid, site.creationFileTime));
        }
        return lines;
    }

    // 输入加入/替换方式，完整校验表单再修改列表；已开始的集合不可重新配置。
    void ExecutionGroupPage::AddSite(bool replace)
    {
        if (m_session)
        {
            return;
        }
        const auto selected = Selected(); // 替换必须是唯一选中行。
        if (replace && selected.size() != 1)
        {
            return;
        }
        native::ExecutionGroupSite site; // 表单全部字段和条件通过后才给出固定值。
        if (m_editor->Prepare(site, m_inputError))
        {
            auto rows = m_model->sites; // 失败时原列表保持不变。
            const auto duplicate = std::find_if(rows.begin(), rows.end(), [&](const auto& existing)
            {
                return existing.pid == site.pid;
            });
            const bool sameRow = replace && duplicate != rows.end() && std::distance(rows.begin(), duplicate) == selected.front();
            if (duplicate != rows.end() && !sameRow)
            {
                m_inputError = sourceText(QStringLiteral("这个进程已在列表中，每个进程只能设一个断点位置。"));
            }
            else
            {
                RememberName(site.pid, site.creationFileTime, m_editor->ProcessName(), m_editor->ProcessImagePath());
                const int changedRow = replace ? selected.front() : static_cast<int>(rows.size()); // 修改后选中新项。
                if (replace)
                {
                    rows.at(changedRow) = std::move(site);
                }
                else
                {
                    rows.push_back(std::move(site));
                }
                m_model->Replace(std::move(rows));
                m_members->selectRow(changedRow);
                m_inputError.clear();
            }
        }
        Render();
        Detail();
    }

    // 载入唯一选中项；不从实际断点反推期望散列，不改变已保存的列表。
    void ExecutionGroupPage::LoadSite()
    {
        const auto selected = Selected(); // 选择变化只显示详情，只有本动作会覆盖表单。
        if (m_session || selected.size() != 1)
        {
            return;
        }
        m_editor->LoadDraft(m_model->sites.at(selected.front()));
        m_inputError.clear();
        Render();
    }

    // 移除未开始列表中全部所选行；已开始集合的成员不会被删除以掩盖收尾责任。
    void ExecutionGroupPage::RemoveSites()
    {
        if (m_session)
        {
            return;
        }
        const auto selected = Selected(); // 删除前冻结全部行，倒序删除避免索引漂移。
        auto rows = m_model->sites;
        for (auto row = selected.rbegin(); row != selected.rend(); ++row)
        {
            rows.erase(rows.begin() + *row);
        }
        m_model->Replace(std::move(rows));
        m_inputError.clear();
        Render();
        Detail();
    }

    // 输入当前表单，确认后把新进程追加到本轮集合；已有成员、停下记录与旧结果不变。
    void ExecutionGroupPage::AppendMember()
    {
        if (!m_session || !m_append->isEnabled())
        {
            return;
        }
        native::ExecutionGroupSite site; // 表单统一校验身份、位置、期望散列和条件。
        if (!m_editor->Prepare(site, m_inputError))
        {
            Render();
            return;
        }
        RememberName(site.pid, site.creationFileTime, m_editor->ProcessName(), m_editor->ProcessImagePath());

        // 追加会附加新进程，确认框写明目标与后果；确认即视为授权。
        GroupConfirmText confirm; // 确认框文字。
        confirm.windowTitle = sourceText(QStringLiteral("追加到集合"));
        confirm.headline = sourceText(QStringLiteral("把这个进程追加到正在运行的集合？"));
        confirm.actionTitle = sourceText(QStringLiteral("附加并追加"));
        confirm.targets = QStringList{ProcessIdentityText(m_model->NameOf(site.pid, site.creationFileTime), site.pid, site.creationFileTime)};
        confirm.risk = sourceText(QStringLiteral("KSword 会以调试方式附加该进程并设置断点；命中时进程停下、界面无响应，直到继续。停止集合控制时恢复运行并解除调试。"));
        const QPointer<ExecutionGroupPage> guard(this); // 模态确认期间页面可能被关闭。
        const bool confirmed = ConfirmGroupAction(this, confirm);
        if (!guard || !confirmed || !m_session || !m_append->isEnabled())
        {
            return;
        }
        ExecutionGroupRequest request; // 表单、授权和集合身份按值冻结，不借列表选择补目标。
        request.command = ExecutionGroupCommand::AppendMembers;
        request.sites.push_back(std::move(site));
        request.authorized = true; // 用户已在确认框中允许控制。
        request.collectionId = m_shown.result.collectionId;
        m_inputError = m_session->Submit(std::move(request)) ? QString() :
            sourceText(QStringLiteral("上一个操作还没结束，请稍后重试。"));
        Poll(); // 只显示已公布状态，不在界面线程附加。
    }

    // 用户确认后开始：冻结列表、授权与共同采样；全部会话在同一后台线程创建。
    void ExecutionGroupPage::Start()
    {
        if (!m_start->isEnabled())
        {
            return;
        }
        GroupConfirmText confirm; // 确认框文字。
        const auto rows = Selected(true); // 全部成员。
        confirm.windowTitle = sourceText(QStringLiteral("开始监控"));
        confirm.headline = sourceText(QStringLiteral("附加这 %1 个进程并设置断点？")).arg(rows.size());
        confirm.actionTitle = sourceText(QStringLiteral("附加并开始"));
        confirm.targets = DescribeRows(rows);
        confirm.risk = sourceText(QStringLiteral("KSword 会以调试方式附加这些进程并在指定位置设置断点；命中时进程停下、界面无响应，直到继续。停止集合控制时恢复运行并解除调试。"));
        const QPointer<ExecutionGroupPage> guard(this); // 模态确认期间页面可能被关闭。
        const bool confirmed = ConfirmGroupAction(this, confirm);
        if (!guard || !confirmed || m_session)
        {
            return;
        }
        ExecutionGroupRequest request; // 不读取之后的参数框或选择变化。
        request.command = ExecutionGroupCommand::Start;
        request.sites = m_model->sites;
        request.authorized = true; // 用户已在确认框中允许控制。
        request.sampleId = QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
        request.projectDirectory = m_projectDirectory->text().toStdWString(); // 开始时冻结，交后台持唯一写租约。
        request.openExistingProject = m_openProject->isChecked();
        request.holdPeersOnHit = m_holdPeersOnHit->isChecked(); // 开始后只读，不热改会话。
        request.autoSaveExecution = m_autoSaveExecution->isChecked(); // 与目录一起冻结，后台附加前核对。
        m_session = std::make_unique<ExecutionGroupSession>(); // 唯一本页会话，项目准备完成后才附加。
        m_shown = {};
        m_inputError = m_session->Submit(std::move(request)) ? QString()
            : sourceText(QStringLiteral("后台没有接受开始请求，请稍后重试。"));
        m_poll->start();
        Poll();
    }

    // 输入已解析范围，确认后把唯一选中成员的当前停下记录交后台；失败保留范围与列表。
    void ExecutionGroupPage::AddRange(std::uint64_t address, std::uint64_t bytes)
    {
        if (!m_session || m_shown.busy || m_shown.closing || m_shown.retired)
        {
            return;
        }
        const auto selected = Selected(); // 只在点击当下定位单个成员。
        if (selected.size() != 1)
        {
            return;
        }
        const auto site = m_model->sites.at(selected.front()); // PID 和启动时间共同确定成员（值副本，确认期间不失效）。
        GroupConfirmText confirm; // 确认框文字。
        confirm.windowTitle = sourceText(QStringLiteral("追加执行范围"));
        confirm.headline = sourceText(QStringLiteral("把 0x%1 起 %2 字节加入执行监控？")).arg(address, 0, 16).arg(bytes);
        confirm.actionTitle = sourceText(QStringLiteral("加入范围"));
        confirm.targets = DescribeRows(selected);
        confirm.risk = sourceText(QStringLiteral("这些页会被临时设为不可执行，目标执行到这里时停下；停止集合控制时恢复。追加本身不会继续目标。"));
        const QPointer<ExecutionGroupPage> guard(this); // 模态确认期间页面可能被关闭。
        const bool confirmed = ConfirmGroupAction(this, confirm);
        if (!guard || !confirmed || !m_session || m_shown.busy || m_shown.closing || m_shown.retired)
        {
            return;
        }
        // 确认后按最新结果定位成员，复制当前停下记录。
        const auto member = std::find_if(m_shown.result.members.begin(), m_shown.result.members.end(), [&](const auto& item)
        {
            return SameInstance(item, site);
        });
        if (member == m_shown.result.members.end() || !native::OwnedExecutionGroup::CanAddRangeMember(*member))
        {
            m_inputError = sourceText(QStringLiteral("确认期间成员不再处于可追加范围的停下状态，没有执行。"));
            Render();
            return;
        }
        ExecutionGroupRequest request; // 独立的追加范围动作，不提交继续。
        request.command = ExecutionGroupCommand::AddRange;
        request.stops.push_back(member->control);
        request.rangeAddress = address;
        request.rangeBytes = bytes;
        m_inputError = m_session->Submit(std::move(request)) ? QString()
            : sourceText(QStringLiteral("上一个操作还没结束，请稍后重试。"));
        Poll();
    }

    // 输入当前单选和来源设置，输出冻结请求；确认期间集合关闭或更换时不派发旧请求。
    void ExecutionGroupPage::CaptureApi()
    {
        if (!m_captureApi->isEnabled() || !m_session)
        {
            return;
        }
        const auto rows = Selected(); // 确认前固定目标身份。
        if (rows.size() != 1)
        {
            return;
        }
        const auto& site = m_model->sites.at(rows.front()); // 以 PID + 启动时间定位成员。
        const auto member = std::find_if(m_shown.result.members.begin(), m_shown.result.members.end(), [&](const auto& item) {
            return SameInstance(item, site);
        });
        if (member == m_shown.result.members.end())
        {
            return;
        }
        ExecutionGroupRequest request; // 显示确认前冻结全部输入，不向后台传控件。
        request.command = ExecutionGroupCommand::CaptureApi;
        request.sessions.push_back({member->owner, member->control});
        const auto collection = m_shown.result.collectionId; // 确认期间关闭或新建集合时拒绝旧请求。
        const QPointer<ExecutionGroupPage> guard(this); // 模态确认期间页面可能被关闭。
        if (!m_apiPane->Prepare({member->control.pid, member->control.processCreationTime, member->control.attached}, request.api) ||
            !m_apiPane->Confirm(request.api) || !guard)
        {
            return;
        }
        if (!m_session || m_shown.result.collectionId != collection || m_shown.closing || m_shown.retired)
        {
            return;
        }
        m_inputError = m_session->Submit(std::move(request)) ? QString()
            : sourceText(QStringLiteral("上一个操作还没结束，请稍后重试。"));
        Poll(); // 实际来源与成员由共享服务在后台再次核对。
    }

    // 输入读/保存动作；读取只冻结唯一成员的当前停下记录，保存只冻结已读出的字节。
    void ExecutionGroupPage::Memory(bool save)
    {
        if (!m_session || m_shown.busy || m_shown.closing || m_shown.retired)
        {
            return;
        }
        ExecutionGroupRequest request; // 后台处理全部读取和写入，界面不打开目标。
        request.command = save ? ExecutionGroupCommand::SaveMemory : ExecutionGroupCommand::ReadMemory;
        if (save)
        {
            request.memorySource = m_shown.archive.memory.capture; // 保存原读取结果，即使已选中另一成员。
        }
        else
        {
            const auto rows = Selected(); // 读取必须有唯一成员。
            if (rows.size() != 1)
            {
                return;
            }
            const auto& site = m_model->sites.at(rows.front());
            const auto member = std::find_if(m_shown.result.members.begin(), m_shown.result.members.end(), [&](const auto& item) {
                return SameInstance(item, site);
            });
            ProcessGroupRequest prepared; // 复用共享范围解析，不创建进程集合或项目。
            if (member == m_shown.result.members.end() || !m_memoryPane->PrepareNative(member->control, prepared))
            {
                return;
            }
            request.sessions.push_back({member->owner, member->control});
            request.rangeAddress = prepared.memory->plan.range.base;
            request.rangeBytes = prepared.memory->plan.range.length;
        }
        m_inputError = m_session->Submit(std::move(request)) ? QString()
            : sourceText(QStringLiteral("上一个操作还没结束，请稍后重试。"));
        Poll();
    }

    // 输入动作和范围；暂停/继续先确认，确认后按最新结果复制完整控制快照，不重造停下记录。
    void ExecutionGroupPage::Submit(ExecutionGroupCommand command, bool all, native::NativeStepMode mode)
    {
        if (!m_session || m_shown.busy || m_shown.closing || m_shown.retired)
        {
            return;
        }
        ExecutionGroupRequest request; // 所有控制依据点击时冻结的值，后台不借控件。
        request.command = command;
        request.all = all;
        request.mode = mode;
        const auto selected = command == ExecutionGroupCommand::Query ? std::vector<int>() : Selected(all); // 操作范围。
        if (command != ExecutionGroupCommand::Query && (selected.empty() ||
            ((command == ExecutionGroupCommand::Step || command == ExecutionGroupCommand::CancelStep ||
                command == ExecutionGroupCommand::SaveExecution) && selected.size() != 1)))
        {
            return;
        }

        // 暂停与继续：确认框写明目标和后果；单步、取消单步、保存和刷新不弹确认。
        const bool confirmable = command == ExecutionGroupCommand::Pause || command == ExecutionGroupCommand::Continue;
        if (confirmable)
        {
            GroupConfirmText confirm; // 确认框文字。
            const auto count = static_cast<qulonglong>(selected.size()); // 目标数量。
            confirm.targets = DescribeRows(selected);
            if (command == ExecutionGroupCommand::Pause)
            {
                confirm.windowTitle = sourceText(QStringLiteral("暂停进程"));
                confirm.headline = sourceText(QStringLiteral("暂停 %1 个成员？")).arg(count);
                confirm.actionTitle = sourceText(QStringLiteral("暂停进程"));
                confirm.risk = sourceText(QStringLiteral("正在运行的成员会停下，界面无响应，直到继续；已停下的成员保持原状。"));
            }
            else
            {
                confirm.windowTitle = sourceText(QStringLiteral("继续运行"));
                confirm.headline = sourceText(QStringLiteral("继续 %1 个成员？")).arg(count);
                confirm.actionTitle = sourceText(QStringLiteral("继续运行"));
                confirm.risk = sourceText(QStringLiteral("已停下的成员从停下的位置接着运行，停下时的现场会改变，不能撤销；仍在运行的成员跳过。"));
            }
            const QPointer<ExecutionGroupPage> guard(this); // 模态确认期间页面可能被关闭。
            const bool confirmed = ConfirmGroupAction(this, confirm);
            if (!guard || !confirmed || !m_session || m_shown.busy || m_shown.closing || m_shown.retired)
            {
                return;
            }
        }

        // 逐成员核对资格并复制完整控制快照；任一不符时整批不提交。
        for (const auto row : selected)
        {
            const auto& site = m_model->sites.at(row); // 完整身份定位，不单凭 PID 或 TID 授控制权。
            const auto member = std::find_if(m_shown.result.members.begin(), m_shown.result.members.end(), [&](const auto& item)
            {
                return SameInstance(item, site);
            });
            bool eligible = member != m_shown.result.members.end(); // 不从历史或列表重建缺失成员的会话。
            if (eligible)
            {
                eligible = ExecutionGroupCanStep(*member, mode); // 按请求模式核对，不借继续资格允许跳出。
                if (command == ExecutionGroupCommand::Pause)
                {
                    eligible = native::OwnedExecutionGroup::CanPauseMember(*member);
                }
                else if (command == ExecutionGroupCommand::Continue)
                {
                    eligible = native::OwnedExecutionGroup::CanContinueMember(*member) && !WriteBeforeAdvanceBlocked(*member);
                }
                else if (command == ExecutionGroupCommand::CancelStep)
                {
                    eligible = native::OwnedExecutionGroup::MatchesStep(member->control, member->control);
                }
                else if (command == ExecutionGroupCommand::SaveExecution)
                {
                    eligible = m_shown.archive.writerHeld && (native::NativeExecutionFromOwnedStop(member->control).has_value() ||
                        native::NativeImageWriteFromOwnedStop(member->control).has_value()); // 写入事务保持独立种类。
                }
                else if (command == ExecutionGroupCommand::Step && member->control.stopReason == native::NativeStopReason::ManualPause)
                {
                    eligible = false; // 手动暂停不借断点命中或旧单步的单步资格。
                }
            }
            if (!eligible)
            {
                if (confirmable)
                {
                    m_inputError = sourceText(QStringLiteral("确认期间有成员状态变化，没有执行。刷新状态后重新操作。"));
                    Render();
                }
                return; // 已复制的临时数组不产生副作用。
            }
            if (command == ExecutionGroupCommand::Pause || command == ExecutionGroupCommand::Continue ||
                command == ExecutionGroupCommand::SaveExecution)
            {
                request.sessions.push_back({member->owner, member->control}); // 完整会话身份与显示快照。
            }
            else
            {
                request.stops.push_back(member->control); // 单步/取消保留原事件、线程、修订和单步请求。
            }
        }
        m_inputError = m_session->Submit(std::move(request)) ? QString()
            : sourceText(QStringLiteral("上一个操作还没结束，请稍后重试。"));
        Poll();
    }

    // 关闭集合会恢复运行并解除调试，确认后请求后台收尾；操作进行中也允许请求关闭。
    void ExecutionGroupPage::CloseGroup()
    {
        if (!m_session || !m_close->isEnabled())
        {
            return;
        }
        GroupConfirmText confirm; // 确认框文字。
        confirm.windowTitle = sourceText(QStringLiteral("停止集合控制"));
        confirm.headline = sourceText(QStringLiteral("停止控制这个执行组？"));
        confirm.actionTitle = sourceText(QStringLiteral("停止集合控制"));
        confirm.targets = DescribeRows(Selected(true));
        confirm.risk = sourceText(QStringLiteral("断点会被移除，停下的进程恢复运行并解除调试；进行中的 API 采集会被取消。停止后不能再操作这些进程。"));
        const QPointer<ExecutionGroupPage> guard(this); // 模态确认期间页面可能被关闭。
        const bool confirmed = ConfirmGroupAction(this, confirm);
        if (!guard || !confirmed || !m_session)
        {
            return;
        }
        m_session->Close(); // 不释放当前后台线程。
        Poll();
    }

    // 界面只读取已公布状态；后台按周期查询并保留原始操作结果。
    void ExecutionGroupPage::Poll()
    {
        if (!m_session)
        {
            return;
        }
        m_session->SetCpuToken(ks::ui::BackgroundTaskRegistry::instance().cpuToken(
            QStringLiteral("monitor.behavior_analysis.execution_group"))); // 任务计量身份交给下一轮后台。
        const auto snapshot = m_session->Read(); // 不枚举进程、不查询调试会话。
        const bool changed = snapshot.revision != m_shown.revision;
        m_shown = snapshot;
        if (changed)
        {
            m_model->Apply(snapshot.result); // 固定目录只更新数据，不重置选择。
            Detail();
        }
        Render();
        if (snapshot.retired)
        {
            m_poll->stop(); // 收尾完成后才停止刷新。
        }
    }
}
