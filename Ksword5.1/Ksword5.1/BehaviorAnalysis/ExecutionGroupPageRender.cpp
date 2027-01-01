// ============================================================
// ExecutionGroupPageRender.cpp
// 作用：执行组页的状态呈现部分——按钮资格、悬停/灰显原因、状态行、字段详情与成员右键菜单。
// 调用方式：由 ExecutionGroupPage 在刷新、选择变化和语言切换时调用；不提交任何后台操作。
// ============================================================

#include "../Framework.h"
#include "ExecutionGroupPage.h"
#include "ExecutionGroupFields.h"
#include "ExecutionGroupSiteEditor.h"
#include "GroupControlPresentation.h"
#include "PrivateExecutionRangePane.h"
#include "NativeSessionApiPane.h"
#include "ProcessGroupMemoryPane.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/ResultTableHost.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/ThemeStatusRole.h"

#include <QCheckBox>
#include <QGroupBox>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <algorithm>
#include <optional>

namespace ks::behavior_analysis
{
    namespace native = execution_group_native;
    using ks::i18n::sourceText;

    namespace
    {
        // FindMember：按 PID + 启动时间在已显示结果中找成员；找不到返回 nullptr。
        const native::ExecutionGroupMember* FindMember(const ExecutionGroupSessionSnapshot& shown,
            const native::ExecutionGroupSite& site)
        {
            const auto found = std::find_if(shown.result.members.begin(), shown.result.members.end(), [&](const auto& member)
            {
                return member.site.pid == site.pid && member.site.creationFileTime == site.creationFileTime;
            });
            return found != shown.result.members.end() ? &*found : nullptr;
        }

        // ContinueAllowed：成员可以继续，且不在“写入前、无法受控推进”的状态。
        bool ContinueAllowed(const native::ExecutionGroupMember& member)
        {
            const auto& binding = member.control.breakpoint; // 同一成员的写前推进范围。
            return native::OwnedExecutionGroup::CanContinueMember(member) &&
                !(binding && binding->imageWritePages && binding->imageWrite && !binding->imageWrite->completed &&
                    !binding->imageWrite->advanceSupported);
        }
    }

    // 依据同一显示快照计算全部所选资格；不可用时由 RenderHints 与按钮提示说明原因。
    void ExecutionGroupPage::Render()
    {
        const bool editable = !m_session; // 关闭后仍显示旧结果，点“返回编辑”才允许修改列表。
        const bool ready = m_session && !m_shown.busy && !m_shown.closing && !m_shown.retired;
        const auto selected = Selected(); // 所有资格按完整多选范围评估。
        const auto allRows = Selected(true); // 全部成员。
        const auto everyMember = [&](const std::vector<int>& rows, const auto& predicate)
        {
            return !rows.empty() && std::all_of(rows.begin(), rows.end(), [&](int row)
            {
                const auto* member = FindMember(m_shown, m_model->sites.at(row)); // 成员当前结果。
                return member != nullptr && predicate(*member);
            });
        };
        const auto canPause = [](const native::ExecutionGroupMember& member) { return native::OwnedExecutionGroup::CanPauseMember(member); };
        const auto canContinue = [](const native::ExecutionGroupMember& member) { return ContinueAllowed(member); };

        // 唯一选中成员的单步、取消、范围、保存、API 和内存资格。
        bool cancellable = false; // 取消只针对正在进行的单步。
        bool stepAllowed = false; // 手动暂停只允许继续，不开放单步。
        bool stepOutAllowed = false; // 写入前不支持跳出。
        bool rangeAllowed = false; // 在范围断点处停下时才能追加范围。
        bool saveAllowed = false; // 断点命中或映像写入现场才能保存。
        bool apiAllowed = false; // 需要保存位置可写，且成员仍在调试中。
        bool memoryAllowed = false; // 已停下（含手动暂停）时可读取内存。
        QString rangeTarget; // 追加范围的目标成员说明。
        std::optional<std::uint64_t> quickHit; // 内存快照“命中页”快捷填入的地址。
        std::optional<std::uint64_t> quickStack; // 内存快照“栈顶”快捷填入的地址。
        if (selected.size() == 1)
        {
            const auto& site = m_model->sites.at(selected.front());
            if (const auto* member = FindMember(m_shown, site))
            {
                cancellable = native::OwnedExecutionGroup::MatchesStep(member->control, member->control);
                stepAllowed = ExecutionGroupCanStep(*member, native::NativeStepMode::Into);
                stepOutAllowed = ExecutionGroupCanStep(*member, native::NativeStepMode::Out);
                rangeAllowed = native::OwnedExecutionGroup::CanAddRangeMember(*member);
                saveAllowed = m_shown.archive.writerHeld && (native::NativeExecutionFromOwnedStop(member->control).has_value() ||
                    native::NativeImageWriteFromOwnedStop(member->control).has_value());
                apiAllowed = m_shown.archive.writerHeld && member->control.attached;
                memoryAllowed = native::OwnedExecutionGroup::Matches(member->control, member->control);
                // 已停下时给内存窗格提供“命中页 / 栈顶”快捷填入：优先断点命中地址，其次当前指令地址。
                if (memoryAllowed && member->control.breakpointHit && member->control.breakpointHit->address)
                {
                    quickHit = member->control.breakpointHit->address;
                }
                else if (memoryAllowed && member->control.registers)
                {
                    quickHit = member->control.registers->rip;
                }
                if (memoryAllowed && member->control.registers)
                {
                    quickStack = member->control.registers->rsp;
                }
                rangeTarget = sourceText(QStringLiteral("追加范围到：%1"))
                    .arg(ProcessIdentityText(m_model->NameOf(site.pid, site.creationFileTime), site.pid, site.creationFileTime));
            }
        }

        // 按钮可用状态。
        const bool appendable = ready && native::OwnedExecutionGroup::CanAppendMembers(m_shown.result); // 与后台共用资格。
        const bool archiveReady = !m_autoSaveExecution->isChecked() || !m_projectDirectory->text().trimmed().isEmpty(); // 自动保存需目录。
        m_editor->setEnabled(editable || appendable); // 已开始时只允许编辑待追加的表单。
        m_projectSection->setEnabled(editable); // 目录不能重定向已产生的结果。
        m_holdPeersOnHit->setEnabled(editable); // 策略只在开始时固定。
        m_autoSaveExecution->setEnabled(editable);
        m_authorized->setEnabled(editable || appendable); // 开始前和可追加成员时都可以勾选授权。
        m_append->setEnabled(appendable && m_authorized->isChecked());
        m_add->setEnabled(editable);
        m_replace->setEnabled(editable && selected.size() == 1);
        m_load->setEnabled(editable && selected.size() == 1);
        m_remove->setEnabled(editable && !selected.empty());
        m_start->setEnabled(m_registered && editable && !m_model->sites.empty() && m_authorized->isChecked() && archiveReady);
        m_newDraft->setEnabled(m_session && m_shown.retired);
        m_pauseAll->setEnabled(ready && everyMember(allRows, canPause));
        m_pauseSelected->setEnabled(ready && everyMember(selected, canPause));
        m_continueAll->setEnabled(ready && everyMember(allRows, canContinue));
        m_continueSelected->setEnabled(ready && everyMember(selected, canContinue));
        m_into->setEnabled(ready && stepAllowed);
        m_over->setEnabled(ready && stepAllowed);
        m_out->setEnabled(ready && stepOutAllowed);
        m_cancel->setEnabled(ready && cancellable);
        m_save->setEnabled(ready && saveAllowed); // 同一命中重复保存时后台返回原位置，不重复写入。
        m_captureApi->setEnabled(ready && apiAllowed);
        m_stopApi->setEnabled(m_session && m_shown.apiCapturing && !m_shown.closing);
        m_apiPane->setEnabled(ready && apiAllowed); // 编辑只形成下一次的设置，不改写旧采集来源。
        const auto& memory = m_shown.archive.memory; // 保存来源与当前选中成员分别判断。
        m_memoryPane->SetSharedAvailable(ready && memoryAllowed, ready && m_shown.archive.writerHeld &&
            !memory.appendBlocked && memory.capture && memory.capture->snapshot && memory.capture->snapshot->round &&
            !memory.capture->snapshot->round->pages.empty());
        m_memoryPane->SetQuickFill(quickHit, quickStack);
        m_query->setEnabled(ready);
        m_close->setEnabled(m_session && !m_shown.retired); // 操作进行中仍允许请求关闭。
        m_rangeTarget->setVisible(m_session && !m_shown.retired);
        m_rangeTarget->setText(rangeTarget);
        m_rangePane->setVisible(m_session && !m_shown.retired);
        m_rangePane->SetAvailable(ready && rangeAllowed, ready && rangeAllowed ? QString()
            : sourceText(QStringLiteral("先选中一个在范围断点处停下的成员；追加范围不会继续目标。")));
        RenderHints(selected);

        // 依赖选择与成员状态的灰显原因。
        const QString runReason = !m_session ? sourceText(QStringLiteral("先开始监控。"))
            : m_shown.busy ? sourceText(QStringLiteral("上一个操作还在进行，请稍候。"))
            : (m_shown.closing || m_shown.retired) ? sourceText(QStringLiteral("集合控制正在停止或已停止。")) : QString(); // 共用前置原因。
        const QString pickOne = sourceText(QStringLiteral("先在列表中选中一个成员。")); // 需要唯一选中。
        const QString pickSome = sourceText(QStringLiteral("先在列表中选中成员。")); // 需要至少一个选中。
        const auto reason = [&](const QString& specific, bool needsOne)
        {
            if (!runReason.isEmpty())
            {
                return runReason;
            }
            if (needsOne && selected.size() != 1)
            {
                return pickOne;
            }
            return specific;
        };
        SetActionHint(m_pauseAll, sourceText(QStringLiteral("暂停集合")),
            sourceText(QStringLiteral("暂停全部正在运行的成员。")),
            reason(sourceText(QStringLiteral("有成员当前不能暂停，可能已退出或正在收尾。")), false));
        SetActionHint(m_pauseSelected, sourceText(QStringLiteral("暂停所选成员")),
            sourceText(QStringLiteral("只暂停选中的成员。")),
            reason(selected.empty() ? pickSome : sourceText(QStringLiteral("所选成员中有不能暂停的。")), false));
        SetActionHint(m_continueAll, sourceText(QStringLiteral("继续集合")),
            sourceText(QStringLiteral("让全部已停下的成员接着运行。")),
            reason(sourceText(QStringLiteral("有成员不能继续（未附加，或停在无法推进的写入前）。")), false));
        SetActionHint(m_continueSelected, sourceText(QStringLiteral("继续所选成员")),
            sourceText(QStringLiteral("让选中的已停下成员接着运行。")),
            reason(selected.empty() ? pickSome : sourceText(QStringLiteral("所选成员中有不能继续的。")), false));
        const QString stepReason = sourceText(QStringLiteral("选中成员没有在断点处停下；手动暂停的不能单步。")); // 单步共用原因。
        SetActionHint(m_into, sourceText(QStringLiteral("步入")),
            sourceText(QStringLiteral("步入：执行一条指令，遇到调用时进入函数。")), reason(stepReason, true));
        SetActionHint(m_over, sourceText(QStringLiteral("步过")),
            sourceText(QStringLiteral("步过：执行一条指令，调用整体执行完再停。")), reason(stepReason, true));
        SetActionHint(m_out, sourceText(QStringLiteral("跳出")),
            sourceText(QStringLiteral("跳出：运行到当前函数返回再停。")),
            reason(sourceText(QStringLiteral("选中成员没有在断点处停下，或停在写入前（写入前不能跳出）。")), true));
        SetActionHint(m_cancel, sourceText(QStringLiteral("取消单步")),
            sourceText(QStringLiteral("取消选中成员正在进行的单步。")),
            reason(sourceText(QStringLiteral("选中成员没有进行中的单步。")), true));
        SetActionHint(m_save, sourceText(QStringLiteral("保存证据")),
            sourceText(QStringLiteral("把选中成员当前的断点命中现场保存到项目，不会继续目标。")),
            reason(!m_shown.archive.writerHeld ? sourceText(QStringLiteral("开始前没有填写项目文件夹，无法保存。"))
                : sourceText(QStringLiteral("选中成员没有因断点命中而停下。")), true));
        SetActionHint(m_captureApi, sourceText(QStringLiteral("采集 API")),
            sourceText(QStringLiteral("为选中成员采集 API 调用，存入同一采样；开始前会确认。")),
            reason(!m_shown.archive.writerHeld ? sourceText(QStringLiteral("开始前没有填写项目文件夹，无法采集。"))
                : sourceText(QStringLiteral("选中成员已不在调试中。")), true));

        // 状态行：第一行结论，后续每行一个问题（发生了什么 + 怎么办 + 原始码）。
        QString headline = !m_session ? sourceText(QStringLiteral("尚未开始"))
            : !m_shown.revision ? sourceText(QStringLiteral("正在启动…")) : ExecutionGroupStateText(m_shown.result.state);
        if (m_shown.busy && m_shown.revision)
        {
            headline += sourceText(QStringLiteral(" · 正在执行操作…"));
        }
        const QString refreshed = FileTimeLocalText(m_shown.observedFileTime); // 最近刷新时间。
        if (!refreshed.isEmpty())
        {
            headline += sourceText(QStringLiteral(" · 刷新于 %1")).arg(refreshed);
        }
        if (m_shown.closing && !m_shown.retired)
        {
            headline += sourceText(QStringLiteral(" · 正在收尾，暂停的进程恢复后才算完成"));
        }
        QStringList problems; // 逐条问题，去重后显示。
        const auto addProblem = [&problems](const QString& text) {
            if (!text.isEmpty() && !problems.contains(text))
            {
                problems.append(text);
            }
        };
        if (m_shown.failed)
        {
            addProblem(sourceText(QStringLiteral("后台处理出错，已保留上次结果。详情见“技术信息”。")));
        }
        if (m_shown.result.operation)
        {
            addProblem(StageText(m_shown.result.operation->stage, m_shown.result.operation->win32Error));
        }
        const QString setupProblem = ProjectResultText(m_shown.archive.setup); // 项目准备失败。
        if (!setupProblem.isEmpty())
        {
            addProblem(sourceText(QStringLiteral("保存位置不可用：")) + setupProblem);
        }
        if (m_shown.archive.saved && !m_shown.archive.saved->status)
        {
            addProblem(sourceText(QStringLiteral("保存证据失败：")) + ProjectResultText(m_shown.archive.saved->status));
        }
        if (m_shown.archive.memberSetup && !*m_shown.archive.memberSetup)
        {
            addProblem(sourceText(QStringLiteral("追加成员失败：")) + ProjectResultText(*m_shown.archive.memberSetup));
        }
        if (m_shown.archive.autoSaveStopped)
        {
            addProblem(sourceText(QStringLiteral("自动保存已停止，目标保持原状；原因见详情的“保存位置”。")));
        }
        else if (editable && !archiveReady)
        {
            addProblem(sourceText(QStringLiteral("勾选了自动保存，需要先填写项目文件夹。")));
        }
        if (!m_registered)
        {
            addProblem(sourceText(QStringLiteral("另一个执行组页正在运行。先关闭它，再在这里开始。")));
        }
        addProblem(m_inputError);
        m_status->setText(problems.isEmpty() ? headline : headline + QLatin1Char('\n') + problems.join(QLatin1Char('\n')));
        const bool error = m_shown.failed || (m_shown.result.operation && m_shown.result.operation->win32Error); // 失败或系统错误。
        ks::ui::ApplyStatusRole(m_status, error ? ks::ui::StatusRole::Error
            : problems.isEmpty() ? ks::ui::StatusRole::Info : ks::ui::StatusRole::Warning);
    }

    // 只依赖会话、编辑状态与选中数量的按钮提示。
    void ExecutionGroupPage::RenderHints(const std::vector<int>& selected)
    {
        const bool editable = !m_session; // 未开始时可编辑列表。
        const QString started = sourceText(QStringLiteral("集合已开始。用“追加到集合”添加新进程，或停止集合控制后返回编辑。")); // 已开始。
        SetActionHint(m_add, sourceText(QStringLiteral("加入列表")),
            sourceText(QStringLiteral("把表单中的断点位置加入待开始列表；每个进程只能加一次，此时不附加。")), started);
        SetActionHint(m_replace, sourceText(QStringLiteral("替换选中")),
            sourceText(QStringLiteral("用表单内容替换列表中选中的一项。")),
            editable ? sourceText(QStringLiteral("先在列表中选中一项。")) : started);
        SetActionHint(m_load, sourceText(QStringLiteral("载入选中")),
            sourceText(QStringLiteral("把选中项的全部设置载回表单，便于修改。")),
            editable ? sourceText(QStringLiteral("先在列表中选中一项。")) : started);
        SetActionHint(m_remove, sourceText(QStringLiteral("移除所选")),
            sourceText(QStringLiteral("从待开始列表移除选中项。")),
            editable ? sourceText(QStringLiteral("先在列表中选中要移除的项。")) : started);
        SetActionHint(m_start, sourceText(QStringLiteral("开始监控")),
            sourceText(QStringLiteral("附加列表中的全部进程并设置断点。")),
            !m_registered ? sourceText(QStringLiteral("另一个执行组页正在运行，先关闭它。"))
            : !editable ? sourceText(QStringLiteral("集合已开始。"))
            : m_model->sites.empty() ? sourceText(QStringLiteral("先把至少一个断点位置加入列表。"))
            : !m_authorized->isChecked() ? sourceText(QStringLiteral("先勾选授权选项。"))
            : sourceText(QStringLiteral("勾选了自动保存，需要先填写项目文件夹。")));
        SetActionHint(m_append, sourceText(QStringLiteral("追加到集合")),
            sourceText(QStringLiteral("把表单中的新进程追加到正在运行的集合。")),
            !m_session ? sourceText(QStringLiteral("集合开始后才能追加。"))
            : m_shown.busy ? sourceText(QStringLiteral("上一个操作还在进行，请稍候。"))
            : native::OwnedExecutionGroup::CanAppendMembers(m_shown.result) && !m_authorized->isChecked()
                ? sourceText(QStringLiteral("先勾选授权选项。"))
            : sourceText(QStringLiteral("当前集合不再接受新成员。")));
        SetActionHint(m_newDraft, sourceText(QStringLiteral("返回编辑")),
            sourceText(QStringLiteral("回到待开始列表，修改后可重新开始。")),
            sourceText(QStringLiteral("停止集合控制并等收尾完成后才能返回编辑。")));
        SetActionHint(m_stopApi, sourceText(QStringLiteral("停止采集 API")),
            sourceText(QStringLiteral("停止本次 API 采集并保存已收到的数据，不影响断点。")),
            sourceText(QStringLiteral("当前没有进行中的 API 采集。")));
        SetActionHint(m_query, sourceText(QStringLiteral("刷新状态")),
            sourceText(QStringLiteral("重新读取每个成员的当前状态。")),
            !m_session ? sourceText(QStringLiteral("先开始监控。"))
            : m_shown.busy ? sourceText(QStringLiteral("上一个操作还在进行，请稍候。"))
            : sourceText(QStringLiteral("集合控制正在停止或已停止。")));
        SetActionHint(m_close, sourceText(QStringLiteral("停止集合控制")),
            sourceText(QStringLiteral("移除断点，恢复运行并解除调试。")),
            !m_session ? sourceText(QStringLiteral("先开始监控。")) : sourceText(QStringLiteral("集合控制已停止。")));
        Q_UNUSED(selected);
    }

    // 统一字段文档；从采样带入的成员另附来源分区（编号进技术信息）。
    void ExecutionGroupPage::Detail()
    {
        auto document = ExecutionGroupDocument(m_shown, m_model->sites, Selected(), m_model->names); // 搜索、复制和导出同源。
        for (const auto row : Selected()) // 手动替换后不再冒用不匹配的旧来源。
        {
            const auto& site = m_model->sites.at(row); // 所选成员身份。
            for (const auto& origin : m_evidenceDrafts)
            {
                if (site.pid == origin.pid && site.creationFileTime == origin.creationFileTime &&
                    site.address == origin.address && site.rangeBytes == origin.rangeBytes)
                {
                    document.section(QStringLiteral("成员来自采样"))
                        .note(QStringLiteral("这个成员由采样中记录的执行位置带入。"));
                    TechnicalFields originTech; // 来源技术信息。
                    originTech.add(QStringLiteral("项目 ID"), QString::fromStdString(origin.projectId));
                    originTech.add(QStringLiteral("采样 ID"), QString::fromStdString(origin.sampleId));
                    originTech.add(QStringLiteral("采样数据段"), QString::number(origin.nativeOrdinal));
                    originTech.add(QStringLiteral("SHA256"), QString::fromStdString(origin.nativeSha256));
                    AppendTechnicalGroup(document, originTech);
                }
            }
        }
        m_fields->setDocument(document);
    }

    // 成员表右键菜单：进程详情、在内存工作台打开断点/停下地址、在文件页定位模块。
    void ExecutionGroupPage::ShowMemberMenu(const QPoint& position)
    {
        const QModelIndex index = m_members->indexAt(position); // 右键命中的单元格。
        GroupMemberMenuTarget target; // 右键成员身份，弹菜单前冻结。
        if (index.isValid() && index.row() >= 0 && index.row() < static_cast<int>(m_model->sites.size()))
        {
            const auto& site = m_model->sites.at(index.row()); // 右键行的成员。
            target.pid = site.pid;
            target.creationFileTime = site.creationFileTime;
            target.processName = m_model->NameOf(site.pid, site.creationFileTime);
            target.modulePath = QString::fromStdWString(site.modulePath);
            const auto path = m_model->paths.find({site.pid, site.creationFileTime}); // 加入时读到的映像路径。
            target.imagePath = path != m_model->paths.end() ? path->second : QString();
            if (const auto* member = FindMember(m_shown, site))
            {
                // 优先停下的位置，其次实际断点地址。
                if (member->control.pending && member->control.pending->exceptionAddress)
                {
                    target.address = *member->control.pending->exceptionAddress;
                    target.addressLabel = sourceText(QStringLiteral("停下的位置"));
                }
                else if (member->control.breakpoint && member->control.breakpoint->address)
                {
                    target.address = member->control.breakpoint->address;
                    target.addressLabel = sourceText(QStringLiteral("断点地址"));
                }
            }
            else if (site.address)
            {
                target.address = site.address;
                target.addressLabel = sourceText(QStringLiteral("断点地址"));
            }
        }
        ShowGroupMemberMenu(this, m_members, position, target);
    }
}
