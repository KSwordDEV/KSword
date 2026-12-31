#include "../Framework.h"
#include "DataWriteWatchActions.h"
#include "../../../KswordCLI/BehaviorAnalysis/Control/NativeDebugOwner.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/ShortcutRegistry.h"

#include <QKeySequence>
#include <QShortcut>
#include <QStringList>
#include <QWidget>

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    namespace
    {
        // ShortcutId：动作 → 快捷键登记 ID；ID 稳定，不随文字或控件变化。
        QString ShortcutId(WatchShortcut shortcut)
        {
            switch (shortcut)
            {
            case WatchShortcut::Continue:
                return QStringLiteral("behavior-analysis.debug.continue");
            case WatchShortcut::StepOver:
                return QStringLiteral("behavior-analysis.debug.step-over");
            case WatchShortcut::StepInto:
                return QStringLiteral("behavior-analysis.debug.step-into");
            case WatchShortcut::StepOut:
                return QStringLiteral("behavior-analysis.debug.step-out");
            }
            return QString();
        }

        // TargetText：确认框里的目标清单，进程身份与路径各占一行。
        QString TargetText(const QString& process, const QString& path)
        {
            QStringList lines; // 目标清单的各行。
            if (!process.isEmpty())
            {
                lines.push_back(process);
            }
            if (!path.isEmpty())
            {
                lines.push_back(path);
            }
            return lines.join(QLatin1Char('\n'));
        }
    }

    // 按监视方式选择动作名与后果说明；附加类方式写明命中时线程会暂停。
    bool ConfirmWatchStart(QWidget* parent, int siteKind, const QString& program,
        const QString& process, const QString& processPath)
    {
        if (siteKind == 8)
        {
            return ks::ui::confirmDestructiveAction(parent, QStringLiteral("behavior-analysis-start-at-entry"),
                sourceText(QStringLiteral("启动并停在入口")), program,
                sourceText(QStringLiteral("会以调试方式启动这个程序，并在入口处暂停，直到你继续运行或结束监控。程序启动后的操作无法撤销。")));
        }
        if (siteKind >= 0 && siteKind <= 2)
        {
            return ks::ui::confirmDestructiveAction(parent, QStringLiteral("behavior-analysis-start-cooperative"),
                sourceText(QStringLiteral("启动测试程序")), program,
                sourceText(QStringLiteral("会以调试方式启动这个测试程序，并在命中时暂停它的线程。程序启动后的操作无法撤销。")));
        }
        QString risk = sourceText(QStringLiteral("会以调试器身份附加到该进程；命中时进程的线程会暂停。结束监控后调试器脱离，进程继续运行。")); // 后果说明。
        if (siteKind == 5)
        {
            risk += QLatin1Char('\n') + sourceText(QStringLiteral("还会临时撤销所选页的执行权限，结束监控时恢复；收尾失败时这些页可能保持不可执行。"));
        }
        else if (siteKind == 9)
        {
            risk += QLatin1Char('\n') + sourceText(QStringLiteral("还会临时修改所选映像页的写保护，结束监控时恢复。"));
        }
        const auto target = siteKind == 6 || siteKind == 7
            ? TargetText(process, processPath) + QLatin1Char('\n') + sourceText(QStringLiteral("模块：%1")).arg(program)
            : TargetText(process, processPath); // 目标清单。
        return ks::ui::confirmDestructiveAction(parent, QStringLiteral("behavior-analysis-attach-debugger"),
            sourceText(QStringLiteral("附加调试")), target, risk);
    }

    bool ConfirmWatchPause(QWidget* parent, const QString& process)
    {
        return ks::ui::confirmDestructiveAction(parent, QStringLiteral("behavior-analysis-pause-target"),
            sourceText(QStringLiteral("暂停进程")), process,
            sourceText(QStringLiteral("目标进程的全部线程会暂停，直到你继续运行或结束监控。")));
    }

    bool ConfirmWatchClose(QWidget* parent, const QString& process)
    {
        return ks::ui::confirmDestructiveAction(parent, QStringLiteral("behavior-analysis-detach-debugger"),
            sourceText(QStringLiteral("结束并恢复")), process,
            sourceText(QStringLiteral("会撤销断点、恢复改过的页保护并脱离调试，目标进程继续运行。已记录的结果保留在页面上。")));
    }

    bool ConfirmWatchRebind(QWidget* parent, const QString& process, bool image)
    {
        return ks::ui::confirmDestructiveAction(parent, QStringLiteral("behavior-analysis-rebind-breakpoint"),
            sourceText(image ? QStringLiteral("切换执行入口") : QStringLiteral("改为监视执行")), process,
            sourceText(image
                ? QStringLiteral("当前断点会改为在填写的入口地址执行时停下。目标保持暂停，需要你再点继续。")
                : QStringLiteral("当前写入断点会改为在同一地址被执行时停下。目标保持暂停，需要你再点继续。")));
    }

    // 每种方式一句话：做什么 + 前提。
    QString WatchSiteHint(int siteKind)
    {
        switch (siteKind)
        {
        case 0:
            return sourceText(QStringLiteral("启动测试程序，在它导出的数据被写入时停下。"));
        case 1:
            return sourceText(QStringLiteral("启动测试程序，在指针导出指向的内存被写入时停下。"));
        case 2:
            return sourceText(QStringLiteral("启动测试程序，在指针导出指向的代码被执行时停下。"));
        case 3:
            return sourceText(QStringLiteral("附加到进程，在指定地址被写入时停下；地址需是可写的私有内存。"));
        case 4:
            return sourceText(QStringLiteral("附加到进程，在指定地址被执行时停下；地址需是可执行的私有内存。"));
        case 5:
            return sourceText(QStringLiteral("附加到进程，执行到所选页中的任意代码时停下；会临时撤销这些页的执行权限。"));
        case 6:
            return sourceText(QStringLiteral("附加到进程，在模块的导出函数被执行时停下；模块未加载时会等待加载。"));
        case 7:
            return sourceText(QStringLiteral("附加到进程，在模块内指定偏移被执行时停下；模块未加载时会等待加载。"));
        case 8:
            return sourceText(QStringLiteral("启动 64 位程序并在入口处停下，偏移留空时使用程序入口。"));
        case 9:
            return sourceText(QStringLiteral("附加到进程，在程序映像页被写入之前停下；只支持可写的映像页。"));
        default:
            return QString();
        }
    }

    // 说明按“结论在前、字段在后”组织；每句独立翻译，展开编辑器仍可查看完整字段目录。
    QString WatchConditionHelp(bool execution)
    {
        QStringList lines; // 说明各行。
        lines.push_back(sourceText(QStringLiteral("留空表示每次命中都停下；条件为假或无法判断时自动继续运行。")));
        lines.push_back(sourceText(QStringLiteral("常用字段：stop.address（命中地址）、stop.pid、stop.tid（线程 ID）、stop.exceptionCode、stop.firstChance。")));
        if (!execution)
        {
            lines.push_back(sourceText(QStringLiteral("写入监视另有：stop.data.changedByteMask（哪些字节变了）、stop.data.watchedBytes。")));
        }
        lines.push_back(sourceText(QStringLiteral("寄存器：stop.thread.rip、rax、rbx、rcx、rdx、rbp、rsi、rdi、rsp、r8–r15、eflags，取自命中线程。")));
        lines.push_back(sourceText(QStringLiteral("数值要带 u64 后缀，例如 0x10u64；位运算比较请加括号：(stop.thread.rax & 0xffu64) == 0u64。")));
        lines.push_back(sourceText(QStringLiteral("可用 &&、||、比较运算和“条件 ? 值1 : 值2”；除以零视为无法判断。")));
        lines.push_back(sourceText(QStringLiteral("调用栈：stack.Count、stack.Depth、Regex.IsMatch、Frames.Any 等；点右侧箭头展开编辑器可查看全部字段。")));
        return lines.join(QLatin1Char('\n'));
    }

    // 三个基础示例：按线程、按寄存器、按写入字节（只在写入监视时提供）。
    QList<QPair<QString, QString>> WatchConditionExamples(bool execution)
    {
        QList<QPair<QString, QString>> examples; // （标题, 条件）列表。
        examples.push_back({sourceText(QStringLiteral("按线程")), QStringLiteral("stop.tid == 1234u64")});
        examples.push_back({sourceText(QStringLiteral("按寄存器")), QStringLiteral("(stop.thread.rax & 0xffu64) == 0u64")});
        if (!execution)
        {
            examples.push_back({sourceText(QStringLiteral("按写入字节")), QStringLiteral("stop.data.changedByteMask == 1u64")});
        }
        return examples;
    }

    // 状态短词与原生控制状态一一对应。
    QString NativeStatusText(ks::cli::behavior_analysis::control::NativeControlStatus status)
    {
        using Status = ks::cli::behavior_analysis::control::NativeControlStatus;
        switch (status)
        {
        case Status::Idle:
            return sourceText(QStringLiteral("未开始"));
        case Status::Accepted:
            return sourceText(QStringLiteral("已受理"));
        case Status::Held:
            return sourceText(QStringLiteral("已停下"));
        case Status::Released:
            return sourceText(QStringLiteral("运行中"));
        case Status::Detached:
            return sourceText(QStringLiteral("已脱离"));
        case Status::Ended:
            return sourceText(QStringLiteral("目标已退出"));
        case Status::ClosePending:
            return sourceText(QStringLiteral("正在收尾"));
        case Status::Closed:
            return sourceText(QStringLiteral("已结束"));
        case Status::Rejected:
            return sourceText(QStringLiteral("被拒绝"));
        case Status::RecoveryRequired:
            return sourceText(QStringLiteral("需要恢复"));
        }
        return sourceText(QStringLiteral("未知"));
    }

    // 四个快捷键只在断点页内有效（WidgetWithChildrenShortcut），页内快捷键优先于全局 F5 刷新。
    void InstallWatchDebugShortcuts(QWidget* scope, const std::function<void(WatchShortcut)>& trigger)
    {
        struct Spec
        {
            WatchShortcut action; // 对应动作。
            QKeySequence keys; // 默认按键。
            QString title; // 快捷键管理里显示的标题（中文源文）。
        };
        const Spec specs[] = {
            {WatchShortcut::Continue, QKeySequence(Qt::Key_F5), QStringLiteral("断点：继续运行")},
            {WatchShortcut::StepOver, QKeySequence(Qt::Key_F10), QStringLiteral("断点：步过")},
            {WatchShortcut::StepInto, QKeySequence(Qt::Key_F11), QStringLiteral("断点：步入")},
            {WatchShortcut::StepOut, QKeySequence(Qt::SHIFT | Qt::Key_F11), QStringLiteral("断点：跳出")},
        };
        for (const auto& spec : specs)
        {
            auto* shortcut = new QShortcut(spec.keys, scope); // 由作用域控件拥有，页面销毁时一并释放。
            shortcut->setContext(Qt::WidgetWithChildrenShortcut);
            ks::ui::ShortcutRegistry::instance().bindShortcut(ShortcutId(spec.action), spec.title,
                QStringLiteral("behavior-analysis.breakpoints"), shortcut);
            const auto action = spec.action; // 回调捕获的动作值。
            QObject::connect(shortcut, &QShortcut::activated, scope, [trigger, action] {
                if (trigger)
                {
                    trigger(action);
                }
            });
        }
    }

    QString WatchShortcutText(WatchShortcut shortcut)
    {
        return ks::ui::ShortcutRegistry::instance().binding(ShortcutId(shortcut)).toString(QKeySequence::NativeText);
    }
}
