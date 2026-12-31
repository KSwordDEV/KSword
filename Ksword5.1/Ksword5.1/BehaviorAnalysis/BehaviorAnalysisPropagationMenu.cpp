#include "../Framework.h"
#include "BehaviorAnalysisPropagationMenu.h"
#include "BehaviorAnalysisPropagationText.h"
#include "../Internationalization/LanguageManager.h"
#include "../ProcessDock/ThreadDetailWindow.h"
#include "../ProcessDock/ThreadStackWindow.h"
#include "../UI/MainWindowNavigation.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ThemedMessageBox.h"
#include "../theme.h"

#include <QAction>
#include <QApplication>
#include <QClipboard>
#include <QIcon>
#include <QMenu>
#include <QPointer>
#include <QStringList>
#include <QTimer>
#include <array>
#include <cstdint>
#include <utility>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;

    // AddDeferredAction：
    // - 作用：向菜单加一项，触发后等菜单关闭、回到事件循环再执行回调；
    // - 入参 menu：目标菜单；owner：延迟执行的上下文，销毁后回调自动作废；
    //   text：菜单文字；callback：要执行的动作；icon：可选的资源路径；
    // - 返回：新建的菜单项，调用方再设置可用性与悬停提示。
    QAction* AddDeferredAction(QMenu* menu, QWidget* owner, const QString& text,
        std::function<void()> callback, const char* icon = nullptr)
    {
        QAction* action = icon
            ? menu->addAction(ks::ui::MakeThemeAccentIcon(QIcon(QString::fromLatin1(icon))), text)
            : menu->addAction(text); // 只复用现有图标资源，普通项保持文字。
        const QPointer<QWidget> guard(owner); // 菜单关闭前图被销毁时不再执行。
        QObject::connect(action, &QAction::triggered, owner, [guard, callback = std::move(callback)]()
        {
            if (guard && callback)
            {
                QTimer::singleShot(0, guard.data(), callback);
            }
        });
        return action;
    }

    // CopyText：把文字放进系统剪贴板；入参 text 为要复制的内容。
    void CopyText(const QString& text)
    {
        if (auto* clipboard = QApplication::clipboard())
        {
            clipboard->setText(text);
        }
    }

    // NodeDetailReason：
    // - 作用：判断节点能否打开详情，不能时返回下一步说明；
    // - 入参 node：关系图节点；
    // - 返回：空串表示可以打开；否则为禁用原因。
    QString NodeDetailReason(const PropagationNode& node)
    {
        const bool processKnown = node.pid && node.pid <= UINT32_MAX && node.processCreation; // 进程身份完整。
        if (!processKnown)
        {
            return sourceText(QStringLiteral("没有记录进程启动时间，无法确认是同一个进程。"));
        }
        if (node.tid && (node.tid > UINT32_MAX || !node.threadCreation))
        {
            return sourceText(QStringLiteral("没有记录线程启动时间，无法确认是同一个线程。"));
        }
        return {};
    }

    // OpenNodeDetails：
    // - 作用：按 PID + 启动时间直接打开进程或线程详情，历史采样同样可用；
    // - 入参 owner：关系图控件；node：右键时冻结的节点；
    // - 返回：无。进程已退出或 PID 被复用时由详情页自己说明。
    void OpenNodeDetails(QWidget* owner, const PropagationNode& node)
    {
        if (node.tid)
        {
            ThreadStackTarget target; // 线程详情窗口在后台再次核对两个启动时间。
            target.processId = static_cast<std::uint32_t>(node.pid);
            target.threadId = static_cast<std::uint32_t>(node.tid);
            target.processCreationTime100ns = node.processCreation;
            target.threadCreationTime100ns = node.threadCreation;
            target.processName = node.name;
            QWidget* graphWindow = owner ? owner->window() : nullptr; // 关系图所在的独立窗口。
            QWidget* parent = graphWindow && graphWindow->parentWidget()
                ? graphWindow->parentWidget() : owner; // 关系图窗口隐藏后详情窗仍保留。
            ShowThreadDetailWindow(parent, target);
            return;
        }
        if (!ks::ui::RequestOpenProcessDetail(static_cast<quint32>(node.pid), node.processCreation))
        {
            ks::ui::OpenThemedTextMessage(owner, QMessageBox::Information,
                sourceText(QStringLiteral("无法打开进程详情")),
                sourceText(QStringLiteral("没有找到主窗口。请在进程页按 PID %1 查找。")).arg(node.pid));
        }
    }

    // StartedLine：
    // - 作用：生成“启动于：本地时间（FILETIME 原值）”一行，供复制全部标识使用；
    // - 入参 process：true 为进程、false 为线程；fileTime：FILETIME 原值；
    // - 返回：一行文字，时间缺失时写“未记录”。
    QString StartedLine(bool process, quint64 fileTime)
    {
        const QString local = PropagationLocalTimeText(fileTime); // 本地时间文字。
        if (local.isEmpty())
        {
            return process ? sourceText(QStringLiteral("进程启动时间：未记录"))
                : sourceText(QStringLiteral("线程启动时间：未记录"));
        }
        return (process ? sourceText(QStringLiteral("进程启动于：%1（FILETIME %2）"))
            : sourceText(QStringLiteral("线程启动于：%1（FILETIME %2）"))).arg(local).arg(fileTime);
    }

    // AllIdentifiersText：
    // - 作用：生成“复制全部标识”的多行文字，FILETIME 原值只出现在这里；
    // - 入参 context：右键时冻结的节点与采样；
    // - 返回：逐行“名称：值”的文字。
    QString AllIdentifiersText(const PropagationObjectContext& context)
    {
        const auto& node = context.node; // 被复制的节点。
        QStringList lines; // 按进程、线程、采样顺序排列。
        lines.append(sourceText(QStringLiteral("进程名：%1")).arg(node.name.isEmpty()
            ? sourceText(QStringLiteral("名称未记录")) : node.name));
        lines.append(sourceText(QStringLiteral("进程 PID：%1")).arg(node.pid));
        lines.append(StartedLine(true, node.processCreation));
        if (node.tid)
        {
            lines.append(sourceText(QStringLiteral("线程 TID：%1")).arg(node.tid));
            lines.append(StartedLine(false, node.threadCreation));
        }
        // 项目与采样 ID 便于在项目页找回同一次监控。
        if (context.snapshot)
        {
            lines.append(sourceText(QStringLiteral("项目 ID：%1")).arg(context.snapshot->projectId));
            lines.append(sourceText(QStringLiteral("采样 ID：%1")).arg(context.snapshot->sampleId));
        }
        return lines.join(u'\n');
    }

    // 单目标操作的菜单文字、悬停说明和图标；顺序与 PropagationObjectAction 的 Suspend..ResumeTracking 一致。
    struct LiveActionText
    {
        PropagationObjectAction action; // 对应的监控会话动作。
        QString processLabel; // 进程节点上的菜单文字。
        QString threadLabel; // 线程节点上的菜单文字。
        QString hint; // 可用时的悬停说明：做什么 + 后果。
        const char* icon; // 现有资源库图标。
    };

    // LiveActionTexts：返回当前语言的六项单目标操作说明。
    std::array<LiveActionText, 6> LiveActionTexts()
    {
        return {{
            {PropagationObjectAction::Suspend, sourceText(QStringLiteral("挂起此进程")), sourceText(QStringLiteral("挂起此线程")),
                sourceText(QStringLiteral("挂起后目标停止运行，直到点“恢复”。")), ":/Icon/process_suspend.svg"},
            {PropagationObjectAction::Resume, sourceText(QStringLiteral("恢复此进程")), sourceText(QStringLiteral("恢复此线程")),
                sourceText(QStringLiteral("让已挂起的目标继续运行。")), ":/Icon/process_resume.svg"},
            {PropagationObjectAction::DumpR0, sourceText(QStringLiteral("导出内存（驱动）…")), sourceText(QStringLiteral("导出内存（驱动）…")),
                sourceText(QStringLiteral("通过驱动读取目标进程的一段内存并保存到文件。")), ":/Icon/behavior_analysis_memory_dump.svg"},
            {PropagationObjectAction::DumpR3, sourceText(QStringLiteral("导出内存…")), sourceText(QStringLiteral("导出内存…")),
                sourceText(QStringLiteral("读取目标进程的一段内存并保存到文件。")), ":/Icon/behavior_analysis_memory_dump.svg"},
            {PropagationObjectAction::StopTracking, sourceText(QStringLiteral("取消追踪此进程")), sourceText(QStringLiteral("取消追踪此线程")),
                sourceText(QStringLiteral("不再记录此对象的后续行为，已记录的内容保留。")), ":/Icon/behavior_analysis_untrack.svg"},
            {PropagationObjectAction::ResumeTracking, sourceText(QStringLiteral("继续追踪此进程")), sourceText(QStringLiteral("继续追踪此线程")),
                sourceText(QStringLiteral("重新开始记录此对象的行为。")), ":/Icon/behavior_analysis_track.svg"}
        }};
    }
}

    // 按固定顺序填充节点菜单：标题、定位、详情、复制、对象证据、单目标操作。
    void BuildPropagationNodeMenu(QMenu* menu, QWidget* owner, const PropagationNodeMenuRequest& request,
        const PropagationNodeMenuHandlers& handlers)
    {
        if (!menu)
        {
            return;
        }
        const auto& context = request.context; // 右键时冻结的节点与采样。
        const auto& node = context.node; // 菜单作用的唯一节点。
        menu->addAction(PropagationNodeLabel(node).replace(u'\n', QStringLiteral(" · ")))->setEnabled(false);
        menu->addSeparator();

        // 定位与详情：都只读取记录，不需要监控会话授权。
        if (request.canLocate && handlers.locate)
        {
            auto* locate = AddDeferredAction(menu, owner, sourceText(QStringLiteral("定位到事件")), handlers.locate);
            locate->setToolTip(sourceText(QStringLiteral("回到事件列表并选中这条记录。")));
        }
        const QString detailReason = NodeDetailReason(node); // 空串表示可以打开详情。
        auto* details = AddDeferredAction(menu, owner,
            node.tid ? sourceText(QStringLiteral("查看线程详情")) : sourceText(QStringLiteral("查看进程详情")),
            [owner, node]() { OpenNodeDetails(owner, node); }, ":/Icon/process_details.svg");
        details->setEnabled(detailReason.isEmpty());
        details->setToolTip(detailReason.isEmpty()
            ? sourceText(QStringLiteral("打开详情窗口；进程已退出时详情页会说明。")) : detailReason);
        menu->addSeparator();

        // 复制：拆成单项，便于直接粘贴到搜索框或报告里。
        AddDeferredAction(menu, owner, sourceText(QStringLiteral("复制 PID")),
            [pid = node.pid]() { CopyText(QString::number(pid)); })->setToolTip(QString::number(node.pid));
        if (node.tid)
        {
            AddDeferredAction(menu, owner, sourceText(QStringLiteral("复制 TID")),
                [tid = node.tid]() { CopyText(QString::number(tid)); })->setToolTip(QString::number(node.tid));
        }
        auto* copyName = AddDeferredAction(menu, owner, sourceText(QStringLiteral("复制进程名")),
            [name = node.name]() { CopyText(name); });
        copyName->setEnabled(!node.name.isEmpty());
        copyName->setToolTip(node.name.isEmpty() ? sourceText(QStringLiteral("采样里没有记录进程名。")) : node.name);
        AddDeferredAction(menu, owner, sourceText(QStringLiteral("复制全部标识")),
            [context]() { CopyText(AllIdentifiersText(context)); })
            ->setToolTip(sourceText(QStringLiteral("复制进程名、PID、启动时间及项目和采样 ID。")));

        // 对象证据：优先做成真正的子菜单，宿主未接线时保留单独弹出的旧入口。
        if (request.evidence && handlers.populateEvidence)
        {
            QMenu* evidence = menu->addMenu(sourceText(QStringLiteral("对象证据"))); // 子菜单归父菜单所有。
            evidence->setStyleSheet(KswordTheme::ContextMenuStyle());
            evidence->setToolTipsVisible(true);
            handlers.populateEvidence(evidence, *request.evidence);
            evidence->menuAction()->setEnabled(!evidence->isEmpty());
        }
        else if (request.evidence && handlers.popupEvidence)
        {
            const auto reference = *request.evidence; // 冻结同一采样对象。
            const auto popup = handlers.popupEvidence; // 菜单关闭后再弹出对象证据菜单。
            AddDeferredAction(menu, owner, sourceText(QStringLiteral("对象证据…")), [popup, reference]() { popup(reference); })
                ->setToolTip(sourceText(QStringLiteral("查看、筛选或导出此对象在采样里的证据。")));
        }
        menu->addSeparator();

        // 单目标操作：多选时全部禁用；否则按监控会话资格启用，禁用时写下一步。
        const QString multiReason = request.selectedObjects > 1
            ? sourceText(QStringLiteral("已选中 %1 个对象。此操作一次只作用于一个对象，请只选中这一个后再试。"))
                .arg(request.selectedObjects)
            : QString(); // 非空表示多选。
        for (const auto& entry : LiveActionTexts())
        {
            const auto slot = static_cast<std::size_t>(entry.action); // 资格数组下标。
            const auto& capability = request.capabilities.actions[slot]; // 该动作的资格与原因。
            const auto execute = handlers.execute; // 交回图再次核对后执行。
            const auto operation = entry.action; // 冻结本项动作。
            auto* action = AddDeferredAction(menu, owner, node.tid ? entry.threadLabel : entry.processLabel,
                [execute, operation]() { if (execute) { execute(operation); } }, entry.icon);
            const bool available = multiReason.isEmpty() && capability.available && bool(execute); // 本项最终可用性。
            action->setEnabled(available);
            action->setToolTip(available ? entry.hint : !multiReason.isEmpty() ? multiReason : capability.reason);
        }
    }

    // 填充落地文件菜单：标题、定位、两种导出、在文件页定位、复制路径。
    void BuildPropagationFileMenu(QMenu* menu, QWidget* owner, const Ksword::BehaviorAnalysis::FileArtifact& artifact,
        bool exportAvailable, const PropagationFileMenuHandlers& handlers)
    {
        if (!menu)
        {
            return;
        }
        const QString path = QString::fromStdString(artifact.observation.path); // 写入时记录的完整路径，可能为空。
        const QString name = artifact.fileName.empty() ? path
            : QString::fromUtf8(artifact.fileName.data(), static_cast<qsizetype>(artifact.fileName.size())); // 菜单标题。
        menu->addAction(name.isEmpty() ? sourceText(QStringLiteral("未记录文件名")) : name)->setEnabled(false);
        menu->addSeparator();
        if (handlers.locate)
        {
            AddDeferredAction(menu, owner, sourceText(QStringLiteral("定位到事件")), handlers.locate)
                ->setToolTip(sourceText(QStringLiteral("回到事件列表并选中写入这个文件的记录。")));
        }

        // 导出：只导出采样里完整保存的内容，失败时写明原因。
        const QString blocked = !artifact.complete
            ? sourceText(QStringLiteral("%1。只有已保存的文件才能导出。")).arg(PropagationFileStateText(artifact))
            : !exportAvailable ? sourceText(QStringLiteral("导出暂不可用，请重新打开采样后再试。")) : QString(); // 非空表示禁用。
        const auto exportFile = handlers.exportFile; // 宿主的异步导出入口。
        auto* plain = AddDeferredAction(menu, owner, sourceText(QStringLiteral("导出此文件")),
            [exportFile]() { if (exportFile) { exportFile(false); } }, ":/Icon/log_export.svg");
        plain->setEnabled(blocked.isEmpty());
        plain->setToolTip(blocked.isEmpty() ? sourceText(QStringLiteral("把采样里保存的文件内容另存到磁盘。")) : blocked);
        auto* encoded = AddDeferredAction(menu, owner, sourceText(QStringLiteral("导出（XOR 编码）")),
            [exportFile]() { if (exportFile) { exportFile(true); } });
        encoded->setEnabled(blocked.isEmpty());
        encoded->setToolTip(blocked.isEmpty()
            ? sourceText(QStringLiteral("用 ksword 逐字节异或后保存，防止杀毒软件删除。")) : blocked);
        menu->addSeparator();

        // 原路径：跳到文件页或复制；磁盘上的文件可能已经和采样时不同。
        const QString noPath = sourceText(QStringLiteral("采样里没有记录文件路径。")); // 路径缺失时的禁用原因。
        auto* locateFile = AddDeferredAction(menu, owner, sourceText(QStringLiteral("在文件页定位")),
            [path]() { ks::ui::RequestLocateFileInFileDock(path); }, ":/Icon/process_open_folder.svg");
        locateFile->setEnabled(!path.isEmpty());
        locateFile->setToolTip(path.isEmpty() ? noPath
            : sourceText(QStringLiteral("在文件页打开原路径所在目录；磁盘上的文件可能已变化。")));
        auto* copyPath = AddDeferredAction(menu, owner, sourceText(QStringLiteral("复制路径")),
            [path]() { CopyText(path); }, ":/Icon/log_copy.svg");
        copyPath->setEnabled(!path.isEmpty());
        copyPath->setToolTip(path.isEmpty() ? noPath : path);
    }
}
