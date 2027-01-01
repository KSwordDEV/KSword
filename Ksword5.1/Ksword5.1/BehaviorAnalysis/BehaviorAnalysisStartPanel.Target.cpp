#include "../Framework.h"
#include "BehaviorAnalysisStartPanel.h"

#include "../Framework/DestructiveActionConfirmation.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/ProcessSelector.h"
#include "../UI/ThemeStatusRole.h"
#include "../ksword/process/process.h"

#include <QAction>
#include <QApplication>
#include <QComboBox>
#include <QDateTime>
#include <QLabel>
#include <QPushButton>
#include <QSignalBlocker>
#include <QTimeZone>
#include <QUuid>

// ============================================================
// BehaviorAnalysisStartPanel.Target.cpp
// 作用：开始面板里与“目标进程/线程选择、草稿校验、风险确认、开始按钮旁状态行”相关的实现。
// 构造与模式切换见 BehaviorAnalysisStartPanel.cpp。
// ============================================================

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;

    // LocalStartTime 作用：把进程创建 FILETIME（100ns，UTC）转成本地时间文字；0 返回空串。
    QString LocalStartTime(quint64 creation)
    {
        if (creation == 0)
        {
            return {};
        }
        constexpr qint64 epochOffsetMillis = 11644473600000; // FILETIME 与 Unix 纪元的毫秒差。
        const auto utc = QDateTime::fromMSecsSinceEpoch(
            static_cast<qint64>(creation / 10000) - epochOffsetMillis, QTimeZone::utc());
        return utc.toLocalTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
    }

    // ThreadRequest：线程列表读取请求，只含值。
    struct ThreadRequest
    {
        quint32 pid = 0;       // 目标进程 PID。
        quint64 creation = 0;  // 目标进程创建时间，枚举期间核对同一实例。
    };
}

// 读取选择器当前解析出的进程：PID、创建时间、名称、路径；无法确定时 PID 为 0。
void BehaviorAnalysisStartPanel::captureSelectedProcess(AnalysisStartDraft& target) const
{
    target.pid = m_processSelector->resolvedSinglePid();
    target.processCreation = target.pid != 0 ? m_processSelector->resolvedSingleCreationTime() : 0;
    target.processName = m_processSelector->chosenCandidateName();
    target.processPath = m_processSelector->chosenCandidateImagePath();
}

// 后台读取所选进程的线程列表；进程无法确定时只更新提示，保留用户手输的 TID。
void BehaviorAnalysisStartPanel::refreshThreadCandidates()
{
    const bool threadMode = m_activeKind == AnalysisStartKind::ExistingThread; // 只在线程方式下显示提示。
    const quint32 pid = m_processSelector->resolvedSinglePid(); // 当前选中的进程。
    const quint64 creation = pid != 0 ? m_processSelector->resolvedSingleCreationTime() : 0; // 同一实例的创建时间。
    if (pid == 0 || creation == 0)
    {
        m_threadOperation->cancel();
        m_threadPid = 0;
        m_threadCreation = 0;
        m_threadHint->setText(pid == 0
            ? sourceText(QStringLiteral("先在上方选择目标进程，再选择线程。"))
            : sourceText(QStringLiteral("读不到所选进程的启动时间，请刷新进程列表后重选。")));
        m_threadHint->setVisible(threadMode);
        return;
    }
    m_threadHint->setText(sourceText(QStringLiteral("正在读取线程列表…")));
    m_threadHint->setVisible(threadMode);
    using Threads = std::vector<ks::process::ProcessThreadRecord>; // 共享进程模块的线程记录。
    m_threadOperation->submit<ThreadRequest, Threads>(ThreadRequest{pid, creation},
        [](const ThreadRequest& request, const ks::ui::AsyncOperationToken& token)
        {
            // 枚举期间保持同一进程句柄并核对创建时间，PID 复用时返回空列表。
            const auto snapshot = ks::process::EnumerateProcessModulesAndThreadsIfIdentityMatches(
                request.pid, request.creation, false, [&token]() { return token.isCanceled(); });
            return snapshot.threads;
        },
        [this, pid, creation](const Threads& threads, quint64)
        {
            const QString typed = m_threadSelector->currentText(); // 用户已输入或选中的文字。
            const quint32 wanted = m_drafts[static_cast<std::size_t>(AnalysisStartKind::ExistingThread)].tid; // 草稿里的 TID。
            const QSignalBlocker blocker(m_threadSelector); // 重建列表时不触发缺项提示清除。
            m_threadSelector->clear();
            int restored = -1; // 重建后要选中的行。
            for (const auto& thread : threads)
            {
                m_threadSelector->addItem(sourceText(QStringLiteral("TID %1 · 优先级 %2"))
                    .arg(thread.threadId).arg(thread.basePriority), QVariant::fromValue<uint>(thread.threadId));
                if (thread.threadId == wanted && wanted != 0)
                {
                    restored = m_threadSelector->count() - 1;
                }
            }
            m_threadSelector->setCurrentIndex(restored);
            if (restored < 0)
            {
                m_threadSelector->setEditText(typed); // 没有对应项时保留手输内容。
            }
            m_threadPid = pid;
            m_threadCreation = creation;
            m_threadHint->setText(threads.empty()
                ? sourceText(QStringLiteral("读不到线程列表：进程可能已退出或没有权限。可以直接输入 TID。"))
                : sourceText(QStringLiteral("共 %1 个线程。")).arg(static_cast<qulonglong>(threads.size())));
            m_threadHint->setVisible(m_activeKind == AnalysisStartKind::ExistingThread);
            return true;
        },
        [this](std::exception_ptr)
        {
            m_threadHint->setText(sourceText(QStringLiteral("读取线程列表失败，可以直接输入 TID，或点刷新重试。")));
            m_threadHint->setVisible(m_activeKind == AnalysisStartKind::ExistingThread);
        });
}

// 返回草稿缺什么；完整时返回空串。只检查界面能判断的项，进程身份等由后台再次核对。
QString BehaviorAnalysisStartPanel::draftProblem(const AnalysisStartDraft& value) const
{
    if (m_addingTarget && (value.kind == AnalysisStartKind::CooperativeProcess || value.kind == AnalysisStartKind::JsonlFollow))
    {
        return sourceText(QStringLiteral("监控进行中只能添加启动、附加、Shellcode 或线程目标。"));
    }
    if (m_addingTarget && value.kind == AnalysisStartKind::EtwProvider)
    {
        return sourceText(QStringLiteral("监控进行中不能开始“仅 ETW”监控，先结束当前监控。"));
    }
    switch (value.kind)
    {
    case AnalysisStartKind::PortableExecutable:
        return value.executable.trimmed().isEmpty() ? sourceText(QStringLiteral("请选择要启动的程序。")) : QString();
    case AnalysisStartKind::PowerShell:
        return value.command.trimmed().isEmpty() ? sourceText(QStringLiteral("请输入 PowerShell 指令。")) : QString();
    default:
        break;
    }
    // 其余方式都需要一个正在运行的目标进程。
    if (value.pid == 0)
    {
        return sourceText(QStringLiteral("请先在“目标进程”中选择一个进程。"));
    }
    if (value.pid <= 4 || value.pid == ::GetCurrentProcessId())
    {
        return sourceText(QStringLiteral("不能选择系统进程或 KSword 自身。"));
    }
    if (value.processCreation == 0)
    {
        return sourceText(QStringLiteral("读不到所选进程的启动时间：进程可能已退出或受保护，请刷新列表后重选。"));
    }
    if (value.kind == AnalysisStartKind::Shellcode && value.shellcode.trimmed().isEmpty())
    {
        return sourceText(QStringLiteral("请输入要执行的字节。"));
    }
    if (value.kind == AnalysisStartKind::ExistingThread && value.tid == 0)
    {
        return sourceText(QStringLiteral("请选择或输入线程 TID。"));
    }
    if (value.kind == AnalysisStartKind::EtwProvider && QUuid(value.etwProvider).isNull())
    {
        return sourceText(QStringLiteral("请选择要记录的 ETW 提供程序，或输入提供程序 GUID。"));
    }
    if (value.kind == AnalysisStartKind::JsonlFollow)
    {
        if (value.jsonlPath.isEmpty())
        {
            return sourceText(QStringLiteral("请选择 API 日志文件。"));
        }
        if (value.sessionId == 0)
        {
            return sourceText(QStringLiteral("请填写日志里记录的会话 ID（十进制数字）。"));
        }
    }
    return {};
}

// 附加、Shellcode、已有线程会向正在运行的进程注入监控组件，开始前写清目标、后果与能否撤销。
bool BehaviorAnalysisStartPanel::confirmRisk(const AnalysisStartDraft& value)
{
    const bool attach = value.kind == AnalysisStartKind::AttachProcess; // 附加到进程。
    const bool thread = value.kind == AnalysisStartKind::ExistingThread; // 附加到已有线程。
    const bool shellcode = value.kind == AnalysisStartKind::Shellcode; // 执行用户字节。
    if (!attach && !thread && !shellcode)
    {
        return true;
    }
    const QString name = value.processName.isEmpty() ? sourceText(QStringLiteral("未知进程")) : value.processName; // 确认框里的进程名。
    QString target = sourceText(QStringLiteral("进程：%1（PID %2）")).arg(name).arg(value.pid); // 目标清单，逐行追加。
    const QString started = LocalStartTime(value.processCreation); // 进程启动时间（本地）。
    if (!started.isEmpty())
    {
        target += u'\n' + sourceText(QStringLiteral("启动于 %1")).arg(started);
    }
    if (!value.processPath.isEmpty())
    {
        target += u'\n' + sourceText(QStringLiteral("路径：%1")).arg(value.processPath);
    }
    if (thread)
    {
        target += u'\n' + sourceText(QStringLiteral("线程：TID %1")).arg(value.tid);
    }
    ks::ui::DestructiveConfirmRequest request; // 无“不再弹出”的确认，每次都问。
    request.windowTitle = sourceText(QStringLiteral("确认注入监控组件"));
    request.targetDescription = target;
    if (shellcode)
    {
        request.headline = sourceText(QStringLiteral("即将在 %1（PID %2）中执行输入的字节。")).arg(name).arg(value.pid);
        request.actionTitle = sourceText(QStringLiteral("注入并执行"));
        request.riskDescription = sourceText(QStringLiteral(
            "会注入监控组件，并在目标进程中新建线程执行这段字节；执行后无法撤销，字节有误可能让目标崩溃。"));
    }
    else
    {
        request.headline = thread
            ? sourceText(QStringLiteral("即将附加到 %1（PID %2）的线程 %3。")).arg(name).arg(value.pid).arg(value.tid)
            : sourceText(QStringLiteral("即将向 %1（PID %2）注入监控组件并开始记录。")).arg(name).arg(value.pid);
        request.actionTitle = m_addingTarget ? sourceText(QStringLiteral("附加并添加目标"))
            : sourceText(QStringLiteral("附加并开始监控"));
        request.riskDescription = sourceText(QStringLiteral(
            "会把监控组件 APIMonitor_x64.dll 装入目标进程并拦截 API 调用；停止监控后拦截会卸下，组件留在进程中直到它退出。少数程序注入后可能崩溃。"));
    }
    return ks::ui::confirmDestructiveAction(this, request);
}

// 点击开始：先查草稿缺项（写在按钮旁），再确认风险，最后把冻结的草稿交给宿主。
void BehaviorAnalysisStartPanel::submit()
{
    saveCurrentDraft();
    const AnalysisStartDraft value = m_drafts[static_cast<std::size_t>(m_activeKind)]; // 本次点击冻结的草稿。
    m_localProblem = draftProblem(value);
    if (!m_localProblem.isEmpty() || !m_submissionEnabled)
    {
        updateFooter();
        return;
    }
    updateFooter();
    if (!confirmRisk(value))
    {
        return; // 用户取消：草稿原样保留。
    }
    if (startRequested)
    {
        startRequested(value);
    }
}

// 开始按钮旁的状态行：优先显示本地缺项，其次显示宿主给出的不可用原因；同时决定恢复入口。
void BehaviorAnalysisStartPanel::updateFooter()
{
    if (m_start == nullptr || m_reason == nullptr)
    {
        return;
    }
    m_start->setEnabled(m_submissionEnabled);
    m_start->setToolTip(!m_submissionEnabled ? m_submissionReason
        : m_addingTarget ? sourceText(QStringLiteral("把这个目标加入正在进行的监控。"))
        : m_activeKind == AnalysisStartKind::EtwProvider
            ? sourceText(QStringLiteral("开始记录所选提供程序在目标进程里的事件，不注入目标。"))
        : sourceText(QStringLiteral("按上面选择的方式和目标开始监控，结果保存到当前项目。")));
    m_start->setAccessibleName(m_start->text());
    const QString reason = !m_localProblem.isEmpty() ? m_localProblem
        : !m_submissionEnabled ? m_submissionReason : QString(); // 状态行文字。
    if (m_reason->text() != reason)
    {
        m_reason->setText(reason);
    }
    m_reason->setVisible(!reason.isEmpty());
    ks::ui::ApplyStatusRole(m_reason, !m_localProblem.isEmpty() ? ks::ui::StatusRole::Error : ks::ui::StatusRole::Warning);
    // 表单顶部的项目提示（含“转到项目页”按钮）：没有项目且不是给运行中的监控添加目标时显示。
    if (m_projectNotice != nullptr)
    {
        m_projectNotice->setVisible(!m_projectAvailable && !m_addingTarget);
    }
    switch (m_recoveryAction)
    {
    case StartRecoveryAction::RetryCleanup:
        m_recovery->setText(sourceText(QStringLiteral("重试收尾")));
        m_recovery->setToolTip(sourceText(QStringLiteral("再次结束上次监控并恢复目标，完成后才能开始新的监控。")));
        break;
    case StartRecoveryAction::OpenBackgroundTasks:
        m_recovery->setText(sourceText(QStringLiteral("打开后台任务")));
        m_recovery->setToolTip(sourceText(QStringLiteral("在后台任务里查看并重试上次监控的收尾。")));
        break;
    case StartRecoveryAction::None:
        break;
    }
    m_recovery->setVisible(m_recoveryAction != StartRecoveryAction::None);
}

// 触发主窗口工具菜单里的“后台任务”动作；找不到主窗口时什么也不做（状态行已写明原因）。
void BehaviorAnalysisStartPanel::openBackgroundTasks()
{
    for (QWidget* window : QApplication::topLevelWidgets())
    {
        if (auto* action = window->findChild<QAction*>(QStringLiteral("ks_background_tasks_action")))
        {
            action->trigger();
            return;
        }
    }
}
}
