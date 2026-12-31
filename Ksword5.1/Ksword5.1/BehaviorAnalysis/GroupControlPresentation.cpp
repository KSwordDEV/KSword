#include "../Framework.h"
#include "GroupControlPresentation.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/MainWindowNavigation.h"
#include "../theme.h"

#include <QAbstractButton>
#include <QAbstractItemView>
#include <QAction>
#include <QDateTime>
#include <QFileInfo>
#include <QIcon>
#include <QMenu>
#include <QPoint>
#include <QWidget>

#include <cstring>
#include <limits>

namespace ks::behavior_analysis
{
    namespace native = ks::cli::behavior_analysis::control;
    using ks::i18n::sourceText;

    namespace
    {
        // StageIs：比较阶段码是否等于给定字面量；空指针按不相等处理。
        bool StageIs(const char* stage, const char* expected)
        {
            return stage != nullptr && std::strcmp(stage, expected) == 0;
        }

        // StageContains：阶段码是否包含给定片段；用于按“过期/外来/容量”等类别归纳提示。
        bool StageContains(const char* stage, const char* part)
        {
            return stage != nullptr && std::strstr(stage, part) != nullptr;
        }

        // StageEndsWith：阶段码是否以给定后缀结尾；用于识别“已提交/空闲/已停下”等正常阶段。
        bool StageEndsWith(const char* stage, const char* suffix)
        {
            if (stage == nullptr || suffix == nullptr)
            {
                return false;
            }
            const auto stageLength = std::strlen(stage);   // 阶段码长度。
            const auto suffixLength = std::strlen(suffix); // 后缀长度。
            return stageLength >= suffixLength && std::strcmp(stage + stageLength - suffixLength, suffix) == 0;
        }

        // NormalStage：正常阶段不需要提示，例如已提交、空闲、已回读、已停下。
        bool NormalStage(const char* stage)
        {
            if (stage == nullptr || *stage == '\0')
            {
                return true;
            }
            return StageEndsWith(stage, "-submitted") || StageEndsWith(stage, "-idle") ||
                StageEndsWith(stage, "-observed") || StageEndsWith(stage, "-held") ||
                StageIs(stage, "idle");
        }

        // KnownStageSentence：已知阶段码的人话说明；未登记时返回空字符串，由调用方按类别归纳。
        QString KnownStageSentence(const char* stage)
        {
            // 进程集合的组层阶段。
            if (StageIs(stage, "process-group-allocate-owner"))
                return sourceText(QStringLiteral("无法为成员建立调试会话。确认进程仍在运行、KSword 以管理员身份运行后重试。"));
            if (StageIs(stage, "process-group-already-configured"))
                return sourceText(QStringLiteral("集合已核验，不能再改成员。停止集合控制后新建。"));
            if (StageIs(stage, "process-group-closing"))
                return sourceText(QStringLiteral("集合控制正在停止，不再接受新操作。"));
            if (StageIs(stage, "process-group-continue-unavailable"))
                return sourceText(QStringLiteral("有成员没有停下，不能继续。刷新状态后只选已停下的成员。"));
            if (StageIs(stage, "process-group-duplicate-pid"))
                return sourceText(QStringLiteral("同一个进程加入了两次。移除重复项后重试。"));
            if (StageIs(stage, "process-group-explicit-instances-required"))
                return sourceText(QStringLiteral("集合里没有进程。先选择进程加入集合。"));
            if (StageIs(stage, "process-group-member-still-owned"))
                return sourceText(QStringLiteral("有成员仍在暂停中。先继续或停止集合控制。"));
            if (StageIs(stage, "process-group-original-release-required"))
                return sourceText(QStringLiteral("上一次继续尚未完成。在操作记录中选中它，再点“重试继续”。"));
            if (StageIs(stage, "process-group-pause-unavailable"))
                return sourceText(QStringLiteral("有成员当前不能暂停，可能已暂停或已退出。刷新状态后重试。"));
            if (StageIs(stage, "process-group-pin-instance") || StageIs(stage, "execution-group-identity-failed"))
                return sourceText(QStringLiteral("无法确认进程身份，进程可能已退出或已被替换。重新选择进程。"));
            if (StageIs(stage, "process-group-receipt-capacity"))
                return sourceText(QStringLiteral("操作记录已满。停止集合控制后新建。"));
            if (StageIs(stage, "process-group-recovery-required"))
                return sourceText(QStringLiteral("有成员恢复运行未确认。点“重试继续”或停止集合控制。"));
            if (StageIs(stage, "process-group-replay-expired"))
                return sourceText(QStringLiteral("这条操作记录已过期，不能重试。刷新状态后重新操作。"));
            if (StageIs(stage, "process-group-request-conflict") || StageIs(stage, "process-group-require-group-sequence"))
                return sourceText(QStringLiteral("操作编号冲突。刷新状态后重新操作。"));
            if (StageIs(stage, "process-group-selection-mismatch"))
                return sourceText(QStringLiteral("所选成员不属于当前集合。刷新状态后重新选择。"));
            if (StageIs(stage, "process-group-memory-project-failed"))
                return sourceText(QStringLiteral("无法新建保存内存的项目。换一个不存在的文件夹后重新核验。"));

            // 执行组的组层阶段。
            if (StageIs(stage, "execution-group-sample-identity-failed"))
                return sourceText(QStringLiteral("无法建立本次采样。检查项目文件夹后重试。"));
            if (StageIs(stage, "execution-group-invalid-or-duplicate-site"))
                return sourceText(QStringLiteral("断点位置无效或重复。检查成员列表后重试。"));
            if (StageIs(stage, "execution-group-explicit-sites-required") ||
                StageIs(stage, "execution-group-append-explicit-sites-required"))
                return sourceText(QStringLiteral("成员列表为空。先加入至少一个断点位置。"));
            if (StageIs(stage, "execution-group-explicit-sessions-required") ||
                StageIs(stage, "execution-group-explicit-stops-required"))
                return sourceText(QStringLiteral("没有选中可操作的成员。先在列表中选中成员。"));
            if (StageIs(stage, "execution-group-already-used"))
                return sourceText(QStringLiteral("这个集合已经开始过，不能再次开始。返回编辑后重新开始。"));
            if (StageIs(stage, "execution-group-partial-operation"))
                return sourceText(QStringLiteral("部分成员操作失败。查看各成员的结果说明。"));
            if (StageIs(stage, "execution-group-range-invalid-range"))
                return sourceText(QStringLiteral("范围无效。起点须按 4 KB 对齐且不能越界。"));
            if (StageIs(stage, "execution-group-step-request-stale"))
                return sourceText(QStringLiteral("这次单步已被新的操作取代，无需取消。"));
            return {};
        }
    }

    QString FileTimeLocalText(std::uint64_t fileTime)
    {
        constexpr std::uint64_t kUnixEpoch100ns = 116444736000000000ULL; // 1970-01-01 对应的 FILETIME。
        if (fileTime < kUnixEpoch100ns)
        {
            return {};
        }
        const std::uint64_t milliseconds = (fileTime - kUnixEpoch100ns) / 10000ULL; // 自 1970 起的毫秒数。
        if (milliseconds > static_cast<std::uint64_t>((std::numeric_limits<qint64>::max)()))
        {
            return {};
        }
        // 转成本地时间显示；格式与全程序时间列一致。
        return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(milliseconds)).toLocalTime()
            .toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
    }

    QString ProcessStartText(std::uint64_t creationFileTime)
    {
        const QString local = FileTimeLocalText(creationFileTime); // 本地时间文字，无效时为空。
        if (local.isEmpty())
        {
            return sourceText(QStringLiteral("启动时间未知"));
        }
        return sourceText(QStringLiteral("启动于 %1")).arg(local);
    }

    QString ProcessLabelText(const QString& name, std::uint32_t pid)
    {
        if (name.trimmed().isEmpty())
        {
            return sourceText(QStringLiteral("PID %1")).arg(pid);
        }
        return QStringLiteral("%1 (%2)").arg(name.trimmed()).arg(pid);
    }

    QString ProcessIdentityText(const QString& name, std::uint32_t pid, std::uint64_t creationFileTime)
    {
        // 进程名 (PID) · 启动于 本地时间；分隔符与总览、进程页一致。
        return ProcessLabelText(name, pid) + QStringLiteral(" · ") + ProcessStartText(creationFileTime);
    }

    QString ProcessNameFromPath(const QString& path)
    {
        if (path.trimmed().isEmpty())
        {
            return {};
        }
        return QFileInfo(path.trimmed()).fileName();
    }

    QString LookupProcessName(std::uint32_t pid, std::uint64_t creationFileTime)
    {
        if (pid == 0 || creationFileTime == 0)
        {
            return {};
        }
        std::uint64_t actual = 0; // 当前占用该 PID 的进程创建时间。
        if (!ks::process::QueryProcessCreationTimeByPid(pid, &actual, nullptr) || actual != creationFileTime)
        {
            return {}; // 进程已退出或 PID 已被复用，不能把别的进程名写到这个成员上。
        }
        return QString::fromStdString(ks::process::GetProcessNameByPID(pid));
    }

    QString TechnicalSuffix(const QString& code, std::uint32_t win32Error)
    {
        const QString trimmed = code.trimmed(); // 内部阶段码或错误名。
        if (trimmed.isEmpty() && win32Error == 0)
        {
            return {};
        }
        if (trimmed.isEmpty())
        {
            return sourceText(QStringLiteral("（错误码 %1）")).arg(win32Error);
        }
        if (win32Error == 0)
        {
            return sourceText(QStringLiteral("（%1）")).arg(trimmed);
        }
        return sourceText(QStringLiteral("（%1，错误码 %2）")).arg(trimmed).arg(win32Error);
    }

    QString StageText(const char* stage, std::uint32_t win32Error)
    {
        if (NormalStage(stage) && win32Error == 0)
        {
            return {}; // 正常阶段不提示，避免把“已提交”当成错误。
        }
        QString sentence = KnownStageSentence(stage); // 已登记阶段的说明。
        if (sentence.isEmpty())
        {
            // 未登记阶段按类别归纳，原始码仍放在句末，便于反馈问题。
            if (StageContains(stage, "stale") || StageContains(stage, "changed") || StageContains(stage, "no-longer-held"))
                sentence = sourceText(QStringLiteral("成员状态已变化。刷新状态后重试。"));
            else if (StageContains(stage, "foreign") || StageContains(stage, "not-found"))
                sentence = sourceText(QStringLiteral("该成员不属于当前监控会话。刷新状态后重新选择。"));
            else if (StageContains(stage, "capacity"))
                sentence = sourceText(QStringLiteral("数量已达上限。停止集合控制后新建。"));
            else if (StageContains(stage, "unavailable"))
                sentence = sourceText(QStringLiteral("当前状态不允许此操作。刷新状态后重试。"));
            else if (StageContains(stage, "exception"))
                sentence = sourceText(QStringLiteral("后台处理出错，已保留上次结果。刷新状态后重试。"));
            else if (win32Error == 5)
                sentence = sourceText(QStringLiteral("没有权限操作该进程。以管理员身份运行 KSword 后重试。"));
            else
                sentence = sourceText(QStringLiteral("操作未完成。刷新状态后重试。"));
        }
        const QString code = stage != nullptr ? QString::fromLatin1(stage) : QString(); // 原始阶段码。
        return sentence + TechnicalSuffix(code, win32Error);
    }

    QString ProjectErrorSentenceSource(Ksword::BehaviorAnalysis::ProjectError error)
    {
        using Ksword::BehaviorAnalysis::ProjectError;
        // 只返回中文源文，不调用翻译；后台线程写入字段文档时以 translateValue 交给界面翻译。
        switch (error)
        {
        case ProjectError::None: return {};
        case ProjectError::InvalidArgument: return QStringLiteral("参数无效。检查项目路径和采样后重试。");
        case ProjectError::AlreadyOpen: return QStringLiteral("项目已在其它位置打开。关闭后重试。");
        case ProjectError::NotOpen: return QStringLiteral("项目未打开。先打开项目。");
        case ProjectError::NotFound: return QStringLiteral("找不到项目或采样。确认路径正确，或在项目页重新打开。");
        case ProjectError::AlreadyExists: return QStringLiteral("目标文件夹已存在。换一个文件夹名。");
        case ProjectError::ReadOnly: return QStringLiteral("项目只能读取，不能写入。");
        case ProjectError::WriterBusy: return QStringLiteral("项目正被其它页面写入。等它结束后重试。");
        case ProjectError::StaleRevision: return QStringLiteral("项目已被修改。重新打开项目后重试。");
        case ProjectError::Unsupported: return QStringLiteral("项目版本不受支持。用较新版本的 KSword 打开。");
        case ProjectError::RecoveryRequired: return QStringLiteral("项目上次没有正常关闭。在项目页重新打开以恢复。");
        case ProjectError::UnsafePath: return QStringLiteral("路径不可用（链接目录或非本地磁盘）。换一个本地文件夹。");
        case ProjectError::Corrupt: return QStringLiteral("项目文件已损坏或被改动，无法读取。");
        case ProjectError::LimitExceeded: return QStringLiteral("数据量超过上限。新建采样后重试。");
        case ProjectError::IoError: return QStringLiteral("读写项目文件失败。检查磁盘空间和权限后重试。");
        }
        return QStringLiteral("项目操作失败。");
    }

    QString ProjectResultText(const Ksword::BehaviorAnalysis::ProjectResult& result)
    {
        if (result.error == Ksword::BehaviorAnalysis::ProjectError::None)
        {
            return {};
        }
        const QString sentence = sourceText(ProjectErrorSentenceSource(result.error)); // 发生了什么 + 怎么办。
        const QString code = QString::fromLatin1(Ksword::BehaviorAnalysis::ProjectErrorName(result.error)); // 错误名。
        return sentence + TechnicalSuffix(code, result.nativeError);
    }

    QString YesNoText(bool value)
    {
        return value ? sourceText(QStringLiteral("是")) : sourceText(QStringLiteral("否"));
    }

    QString NativeControlStatusText(native::NativeControlStatus status)
    {
        switch (status)
        {
        case native::NativeControlStatus::Idle: return sourceText(QStringLiteral("未暂停"));
        case native::NativeControlStatus::Accepted: return sourceText(QStringLiteral("等待停下"));
        case native::NativeControlStatus::Held: return sourceText(QStringLiteral("已停下"));
        case native::NativeControlStatus::Released: return sourceText(QStringLiteral("已继续，正在解除调试"));
        case native::NativeControlStatus::Detached: return sourceText(QStringLiteral("已解除调试"));
        case native::NativeControlStatus::Ended: return sourceText(QStringLiteral("进程已退出"));
        case native::NativeControlStatus::ClosePending: return sourceText(QStringLiteral("正在收尾"));
        case native::NativeControlStatus::Closed: return sourceText(QStringLiteral("已结束并恢复"));
        case native::NativeControlStatus::Rejected: return sourceText(QStringLiteral("操作被拒绝"));
        case native::NativeControlStatus::RecoveryRequired: return sourceText(QStringLiteral("恢复运行未确认"));
        }
        return sourceText(QStringLiteral("未知"));
    }

    QString NativeStopReasonText(native::NativeStopReason reason)
    {
        switch (reason)
        {
        case native::NativeStopReason::None: return sourceText(QStringLiteral("无"));
        case native::NativeStopReason::Breakpoint: return sourceText(QStringLiteral("断点命中"));
        case native::NativeStopReason::NativeStep: return sourceText(QStringLiteral("单步完成"));
        case native::NativeStopReason::ManualPause: return sourceText(QStringLiteral("手动暂停"));
        case native::NativeStopReason::DebugThreadCreate: return sourceText(QStringLiteral("调试线程创建"));
        case native::NativeStopReason::BreakpointException: return sourceText(QStringLiteral("断点异常"));
        }
        return sourceText(QStringLiteral("未知"));
    }

    QString LedgerResultText(native::LedgerResult result)
    {
        switch (result)
        {
        case native::LedgerResult::Applied: return sourceText(QStringLiteral("已执行"));
        case native::LedgerResult::Duplicate: return sourceText(QStringLiteral("重复请求，沿用首次结果"));
        case native::LedgerResult::InvalidEvidence: return sourceText(QStringLiteral("停下记录无效"));
        case native::LedgerResult::MissingGroup: return sourceText(QStringLiteral("找不到对应的停下记录"));
        case native::LedgerResult::IdentityMismatch: return sourceText(QStringLiteral("进程身份不符"));
        case native::LedgerResult::Conflict: return sourceText(QStringLiteral("与已有请求冲突"));
        case native::LedgerResult::Capacity: return sourceText(QStringLiteral("操作记录已满"));
        case native::LedgerResult::StaleRevision: return sourceText(QStringLiteral("状态已变化"));
        case native::LedgerResult::InvalidTransition: return sourceText(QStringLiteral("当前状态不允许此操作"));
        case native::LedgerResult::Historical: return sourceText(QStringLiteral("已是历史记录"));
        case native::LedgerResult::ReadbackRequired: return sourceText(QStringLiteral("需要刷新状态后再试"));
        case native::LedgerResult::ReplayExpired: return sourceText(QStringLiteral("记录已过期"));
        }
        return sourceText(QStringLiteral("未知"));
    }

    QString StopGroupStateText(native::GroupState state)
    {
        switch (state)
        {
        case native::GroupState::GroupBuilding: return sourceText(QStringLiteral("正在建立"));
        case native::GroupState::OriginHeld: return sourceText(QStringLiteral("命中线程已停下"));
        case native::GroupState::HeldComplete: return sourceText(QStringLiteral("全部线程已停下"));
        case native::GroupState::HeldPartial: return sourceText(QStringLiteral("部分线程已停下"));
        case native::GroupState::NotHeld: return sourceText(QStringLiteral("未停下"));
        case native::GroupState::ReleasePending: return sourceText(QStringLiteral("正在继续"));
        case native::GroupState::Released: return sourceText(QStringLiteral("已继续"));
        case native::GroupState::RecoveryRequired: return sourceText(QStringLiteral("恢复运行未确认"));
        case native::GroupState::Ended: return sourceText(QStringLiteral("已结束"));
        case native::GroupState::UnprojectableNativeHold: return sourceText(QStringLiteral("停下状态无法确认"));
        }
        return sourceText(QStringLiteral("未知"));
    }

    QString ArmedPauseStateText(native::NativeArmedPauseState state)
    {
        switch (state)
        {
        case native::NativeArmedPauseState::Pending: return sourceText(QStringLiteral("等待暂停"));
        case native::NativeArmedPauseState::Held: return sourceText(QStringLiteral("已暂停"));
        case native::NativeArmedPauseState::Preempted: return sourceText(QStringLiteral("断点先命中"));
        case native::NativeArmedPauseState::Rejected: return sourceText(QStringLiteral("操作被拒绝"));
        case native::NativeArmedPauseState::Cancelled: return sourceText(QStringLiteral("已取消"));
        case native::NativeArmedPauseState::Ended: return sourceText(QStringLiteral("已结束"));
        case native::NativeArmedPauseState::RecoveryRequired: return sourceText(QStringLiteral("恢复运行未确认"));
        }
        return sourceText(QStringLiteral("未知"));
    }

    QString BreakpointStateText(native::NativeBreakpointState state)
    {
        switch (state)
        {
        case native::NativeBreakpointState::Installing: return sourceText(QStringLiteral("正在设置"));
        case native::NativeBreakpointState::Armed: return sourceText(QStringLiteral("已设置"));
        case native::NativeBreakpointState::Held: return sourceText(QStringLiteral("已命中"));
        case native::NativeBreakpointState::Retiring: return sourceText(QStringLiteral("正在移除"));
        case native::NativeBreakpointState::Retired: return sourceText(QStringLiteral("已移除"));
        case native::NativeBreakpointState::Rejected: return sourceText(QStringLiteral("设置失败"));
        case native::NativeBreakpointState::RecoveryRequired: return sourceText(QStringLiteral("恢复运行未确认"));
        }
        return sourceText(QStringLiteral("未知"));
    }

    QString ReleaseResultText(native::ReleaseResult result)
    {
        switch (result)
        {
        case native::ReleaseResult::Continued: return sourceText(QStringLiteral("已继续"));
        case native::ReleaseResult::StillPending: return sourceText(QStringLiteral("仍在等待"));
        case native::ReleaseResult::Indeterminate: return sourceText(QStringLiteral("结果不确定"));
        }
        return sourceText(QStringLiteral("未知"));
    }

    QString MemberResultText(const native::NativeControlResult& control)
    {
        // 被拒绝、恢复未确认或带系统错误时才说明原因；正常进行中的成员留空。
        const bool problem = control.status == native::NativeControlStatus::Rejected ||
            control.status == native::NativeControlStatus::RecoveryRequired || control.win32Error != 0;
        if (!problem)
        {
            return {};
        }
        const QString text = StageText(control.stage, control.win32Error); // 阶段说明与原始码。
        if (!text.isEmpty())
        {
            return text;
        }
        return sourceText(QStringLiteral("操作未完成。刷新状态后重试。")) +
            TechnicalSuffix(QString::fromLatin1(control.stage), control.win32Error);
    }

    void TechnicalFields::add(const QString& name, const QString& value)
    {
        if (!value.isEmpty())
        {
            items.append(qMakePair(name, value));
        }
    }

    void AppendTechnicalGroup(ks::ui::FieldDocument& document, const TechnicalFields& tech)
    {
        if (tech.items.isEmpty())
        {
            return;
        }
        ks::ui::FieldNode group; // 默认收起的“技术信息”子分组。
        group.kind = ks::ui::FieldNode::Kind::Section;
        group.name = QStringLiteral("技术信息");
        group.initiallyExpanded = false;
        for (const auto& item : tech.items)
        {
            ks::ui::FieldNode field; // 原值字段：名称可翻译，值保持原样便于复制核对。
            field.kind = ks::ui::FieldNode::Kind::Field;
            field.name = item.first;
            field.value = item.second;
            group.children.append(field);
        }
        // 插入当前顶层分区；之后的 field() 仍归属同一分区。
        if (!document.nodes.isEmpty() && document.nodes.last().kind == ks::ui::FieldNode::Kind::Section)
        {
            document.nodes.last().children.append(group);
        }
        else
        {
            document.nodes.append(group);
        }
    }

    bool ConfirmGroupAction(QWidget* parent, const GroupConfirmText& text)
    {
        constexpr int kListedTargets = 8; // 正文最多列出的目标数，其余放进详细信息。
        ks::ui::DestructiveConfirmRequest request; // 共享确认框请求，默认按钮与 Esc 都落在取消。
        request.windowTitle = text.windowTitle;
        request.headline = text.headline;
        request.actionTitle = text.actionTitle;
        request.riskDescription = text.risk;

        // 目标清单：前 8 个进正文，超出时写明总数，完整清单放进“显示详细信息”。
        QStringList listed = text.targets.mid(0, kListedTargets); // 正文里列出的目标。
        if (text.targets.size() > kListedTargets)
        {
            listed.append(sourceText(QStringLiteral("……共 %1 个")).arg(text.targets.size()));
            request.detailedText = text.targets.join(QLatin1Char('\n'));
        }
        request.targetDescription = listed.join(QLatin1Char('\n'));
        return ks::ui::confirmDestructiveAction(parent, request);
    }

    void ShowGroupMemberMenu(QWidget* owner, QAbstractItemView* view, const QPoint& position,
        const GroupMemberMenuTarget& target)
    {
        if (owner == nullptr || view == nullptr)
        {
            return;
        }
        // 菜单显式套用不透明主题样式，避免浅色模式下黑底黑字。
        QMenu menu(owner);
        menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        menu.setToolTipsVisible(true);
        const bool hasRow = target.pid != 0; // 右键是否落在成员行上。
        const QString noRowTip = sourceText(QStringLiteral("请在成员行上右键")); // 空白处共用的禁用原因。
        const QString label = ProcessLabelText(target.processName, target.pid); // 菜单说明里的进程名。

        // 1) 打开进程详情：按 PID + 启动时间打开，进程已退出或 PID 被复用时由进程页拒绝。
        QAction* const detailAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_details.svg")),
            sourceText(QStringLiteral("打开进程详情")));
        detailAction->setEnabled(hasRow);
        detailAction->setToolTip(hasRow ? sourceText(QStringLiteral("打开 %1 的进程详情")).arg(label) : noRowTip);

        // 2) 在内存工作台打开地址：需要地址和启动时间才能确认进程身份。
        QAction* const memoryAction = menu.addAction(QIcon(QStringLiteral(":/Icon/memwb_tab_hex.svg")),
            sourceText(QStringLiteral("在内存工作台打开地址")));
        const bool canOpenMemory = hasRow && target.address != 0 && target.creationFileTime != 0; // 跳转条件。
        memoryAction->setEnabled(canOpenMemory);
        memoryAction->setToolTip(!hasRow ? noRowTip
            : target.address == 0 ? sourceText(QStringLiteral("此成员当前没有可查看的地址"))
            : target.creationFileTime == 0 ? sourceText(QStringLiteral("没有记录进程启动时间，无法确认进程身份"))
            : sourceText(QStringLiteral("在内存页打开 %1 的%2 0x%3"))
                .arg(label, target.addressLabel).arg(target.address, 0, 16));

        // 3) 在文件页定位映像：只预填位置，结果留在 KSword 内继续分析。
        QAction* const imageAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_open_folder.svg")),
            sourceText(QStringLiteral("在文件页定位映像")));
        imageAction->setEnabled(hasRow && !target.imagePath.isEmpty());
        imageAction->setToolTip(!hasRow ? noRowTip
            : target.imagePath.isEmpty() ? sourceText(QStringLiteral("没有读到此进程的映像路径"))
            : target.imagePath);

        // 4) 在文件页定位模块：只有断点设在模块上时才出现。
        QAction* moduleAction = nullptr; // 模块定位动作，可能不存在。
        if (!target.modulePath.isEmpty())
        {
            moduleAction = menu.addAction(QIcon(QStringLiteral(":/Icon/file_find.svg")),
                sourceText(QStringLiteral("在文件页定位模块")));
            moduleAction->setToolTip(target.modulePath);
        }

        // 用户选择后再跳转；目标身份已在弹菜单前冻结。
        const QAction* const chosen = menu.exec(view->viewport()->mapToGlobal(position));
        if (chosen == nullptr)
        {
            return;
        }
        if (chosen == detailAction && hasRow)
        {
            ks::ui::RequestOpenProcessDetail(target.pid, target.creationFileTime);
        }
        else if (chosen == memoryAction && canOpenMemory)
        {
            ks::ui::RequestOpenProcessAddressInWorkbench(target.pid, target.creationFileTime, target.address);
        }
        else if (chosen == imageAction && !target.imagePath.isEmpty())
        {
            ks::ui::RequestLocateFileInFileDock(target.imagePath);
        }
        else if (moduleAction != nullptr && chosen == moduleAction)
        {
            ks::ui::RequestLocateFileInFileDock(target.modulePath);
        }
    }

    void SetActionHint(QAbstractButton* button, const QString& name, const QString& enabledTip,
        const QString& disabledReason)
    {
        if (button == nullptr)
        {
            return;
        }
        button->setAccessibleName(name);
        const QString enabledText = enabledTip.isEmpty() ? name : enabledTip; // 可用时的说明。
        const QString tip = button->isEnabled() || disabledReason.isEmpty() ? enabledText : disabledReason; // 当前提示。
        if (button->toolTip() != tip)
        {
            button->setToolTip(tip); // 只在变化时写入，避免周期刷新反复触发提示更新。
        }
    }
}
