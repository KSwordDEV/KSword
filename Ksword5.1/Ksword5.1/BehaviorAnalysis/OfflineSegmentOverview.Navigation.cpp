#include "../Framework.h"
#include "OfflineSegmentOverview.h"
#include "BehaviorAnalysisPropagationGraph.h"
#include "SegmentEventPresentation.h"
#include "ApiTransferPresentation.h"
#include "BehaviorAnalysisWorkspaceNavigation.h"
#include "CallbackArchivePresentation.h"
#include "OfflineSegmentBehaviorPresentation.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/DetailLayoutHost.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/FlowLayout.h"
#include "../UI/MainWindowNavigation.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QAction>
#include <QDesktopServices>
#include <QFileInfo>
#include <QHBoxLayout>
#include <QMenu>
#include <QPushButton>
#include <QTableView>
#include <QUrl>

// ============================================================
// OfflineSegmentOverview.Navigation.cpp
// 作用：事件表“对象/路径”与所属进程的跳转入口——右键菜单、双击、记录详情搜索行左侧的“转到…”按钮。
// 调用方式：showEventContextMenu 调 addEventNavigationActions；构造函数接 doubleClicked；
//          createDetailsPane 调 createTargetActions；selectRecord/updateDetails 调 updateTargetActions。
// 所有跳转只使用记录里已采集的 PID、启动时间、路径和地址，不访问现场进程。
// ============================================================

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    namespace
    {
        // 把原生注册表路径（\REGISTRY\MACHINE\...）转成注册表页接受的写法；其它写法原样返回。
        // 入参 path：记录里的注册表路径；返回值：可交给 RequestFocusRegistryPath 的路径。
        QString RegistryPathForNavigation(const QString& path)
        {
            QString text = path.trimmed(); // 去掉首尾空白，保留大小写。
            const struct
            {
                const char* native; // 原生前缀。
                const char* hive; // 注册表页使用的根键名。
            } prefixes[] = {
                {"\\REGISTRY\\MACHINE", "HKEY_LOCAL_MACHINE"},
                {"\\REGISTRY\\USER", "HKEY_USERS"},
            };
            // 逐个比较原生前缀，命中后替换为根键名。
            for (const auto& prefix : prefixes)
            {
                const auto native = QString::fromLatin1(prefix.native); // 当前比较的原生前缀。
                if (text.startsWith(native, Qt::CaseInsensitive))
                {
                    return QString::fromLatin1(prefix.hive) + text.mid(native.size());
                }
            }
            return text;
        }

        // 返回进程的显示名：优先文件名，其次“PID n”。
        // 入参 path：映像路径（可空）；pid：进程 PID。
        QString ProcessLabel(const QString& path, quint32 pid)
        {
            const auto name = QFileInfo(path).fileName(); // 路径末段文件名。
            return name.isEmpty() ? QStringLiteral("PID %1").arg(pid)
                : QStringLiteral("%1 (PID %2)").arg(name).arg(pid);
        }
    }

    // 向菜单追加事件跳转动作；返回追加的动作数量，调用方据此决定是否补分隔线。
    // 入参 menu：已设置共享样式的菜单；row：右键或当前选中时冻结的原记录。
    int OfflineSegmentOverview::addEventNavigationActions(QMenu& menu, const SegmentRow& row)
    {
        int added = 0; // 追加的动作数。
        menu.setToolTipsVisible(true);

        // 1) 记录所属进程：按 PID + 启动时间打开进程详情；历史采样同样可用。
        //    API 与回调记录的进程入口由 AppendApiClueJumpActions / AppendCallbackJumpActions 提供，这里不重复。
        if (row.pid && *row.pid && !row.archivedApi && !row.archivedCallback)
        {
            const quint32 pid = *row.pid; // 记录头 PID。
            const quint64 creation = row.processCreationFileTime.value_or(0); // 与 PID 成对的启动时间。
            auto* action = menu.addAction(sourceText(QStringLiteral("打开进程详情")));
            action->setIcon(ks::ui::MakeThemeAccentIcon(QIcon(QStringLiteral(":/Icon/process_details.svg")))); // 与进程页详情入口同一图标。
            action->setToolTip(creation
                ? sourceText(QStringLiteral("打开 %1 的详情；进程已退出时详情页会说明。")).arg(ProcessLabel(row.processImagePath, pid))
                : sourceText(QStringLiteral("记录里没有启动时间，将按 PID %1 打开当前进程。")).arg(pid));
            connect(action, &QAction::triggered, this, [pid, creation]()
            {
                ks::ui::RequestOpenProcessDetail(pid, creation);
            });
            ++added;
        }
        // 2) 记录所属进程的映像文件：在文件页定位。
        if (!row.processImagePath.isEmpty() && QFileInfo(row.processImagePath).isAbsolute())
        {
            const auto path = row.processImagePath; // 已采映像路径。
            auto* action = menu.addAction(sourceText(QStringLiteral("定位进程文件")));
            action->setToolTip(sourceText(QStringLiteral("在文件页打开 %1 所在目录并选中它。")).arg(path));
            connect(action, &QAction::triggered, this, [path]()
            {
                ks::ui::RequestLocateFileInFileDock(path);
            });
            ++added;
        }

        // 3) “对象/路径”列里的对象：文件、注册表、服务、目标进程、内存地址。
        for (const auto& target : SegmentEventNavigationTargets(row))
        {
            switch (target.kind)
            {
            case SegmentEventTargetKind::File:
            {
                const auto path = target.text; // 文件完整路径。
                auto* locate = menu.addAction(sourceText(QStringLiteral("在文件页定位")));
                locate->setToolTip(sourceText(QStringLiteral("在文件页打开 %1 所在目录并选中它。")).arg(path));
                connect(locate, &QAction::triggered, this, [path]()
                {
                    ks::ui::RequestLocateFileInFileDock(path);
                });
                auto* scan = menu.addAction(sourceText(QStringLiteral("用扫描器打开")));
                scan->setToolTip(sourceText(QStringLiteral("把 %1 填进扫描器，点“扫描”后才开始分析。")).arg(path));
                connect(scan, &QAction::triggered, this, [path]()
                {
                    ks::ui::RequestOpenFileInScanner(path);
                });
                added += 2;
                break;
            }
            case SegmentEventTargetKind::Registry:
            {
                const auto path = RegistryPathForNavigation(target.text); // 注册表页可接受的键路径。
                auto* action = menu.addAction(sourceText(QStringLiteral("转到注册表")));
                action->setToolTip(sourceText(QStringLiteral("在注册表页定位 %1。")).arg(path));
                connect(action, &QAction::triggered, this, [path]()
                {
                    ks::ui::RequestFocusRegistryPath(path);
                });
                ++added;
                break;
            }
            case SegmentEventTargetKind::Service:
            {
                const auto name = target.text; // 服务短名。
                auto* action = menu.addAction(sourceText(QStringLiteral("转到服务")));
                action->setToolTip(sourceText(QStringLiteral("在服务页定位 %1。")).arg(name));
                connect(action, &QAction::triggered, this, [name]()
                {
                    ks::ui::RequestFocusServiceByName(name);
                });
                ++added;
                break;
            }
            case SegmentEventTargetKind::Process:
            {
                const quint32 pid = target.pid; // 目标进程 PID。
                const quint64 creation = target.processCreation; // 目标进程启动时间。
                auto* action = menu.addAction(sourceText(QStringLiteral("打开目标进程")));
                action->setToolTip(sourceText(QStringLiteral("打开 %1 的详情；进程已退出时详情页会说明。"))
                    .arg(ProcessLabel(target.text, pid)));
                connect(action, &QAction::triggered, this, [pid, creation]()
                {
                    ks::ui::RequestOpenProcessDetail(pid, creation);
                });
                ++added;
                break;
            }
            case SegmentEventTargetKind::Address:
            {
                const quint32 pid = target.pid; // 地址所属进程。
                const quint64 creation = target.processCreation; // 防止 PID 复用。
                const quint64 address = target.address; // 用户态地址。
                const auto hex = QStringLiteral("0x%1").arg(address, 0, 16); // 统一十六进制显示。
                auto* action = menu.addAction(sourceText(QStringLiteral("查看内存 %1")).arg(hex));
                action->setIcon(ks::ui::MakeThemeAccentIcon(QIcon(QStringLiteral(":/Icon/memwb_tab_hex.svg")))); // 与内存工作台十六进制页同一图标。
                action->setToolTip(sourceText(QStringLiteral("在内存工作台打开 PID %1 的地址 %2；进程已退出时无法打开。"))
                    .arg(pid).arg(hex));
                connect(action, &QAction::triggered, this, [pid, creation, address]()
                {
                    ks::ui::RequestOpenProcessAddressInWorkbench(pid, creation, address);
                });
                ++added;
                break;
            }
            case SegmentEventTargetKind::None:
                break;
            }
        }
        return added;
    }

    // 事件行的全部跳转动作：本组的进程/文件/注册表/服务，API 与回调记录的 PID/地址跳转，以及命中规则入口。
    // 入参 menu：已设置 ContextMenuStyle 的菜单；row：冻结的原记录。返回追加的动作数。
    int OfflineSegmentOverview::addEventRowActions(QMenu& menu, const SegmentRow& row)
    {
        int added = addEventNavigationActions(menu, row); // 进程、文件、注册表、服务、回调地址。
        added += AppendApiClueJumpActions(menu, row, added > 0); // API 记录：源/目标进程与写入地址等。
        added += AppendCallbackJumpActions(menu, row, added > 0); // 回调记录：按上下文 PID 打开进程。
        const int rules = addBehaviorRuleActions(menu, row); // 命中规则入口自带分隔线。
        return added + rules;
    }

    // 命中规则入口：“在规则管理中查看”切到行为规则页并选中规则；“查看原规则”打开来源规则链接（只在有链接时出现）。
    // 一条记录命中多条规则时，两个入口各是一个子菜单，按命中顺序列出规则名称。
    int OfflineSegmentOverview::addBehaviorRuleActions(QMenu& menu, const SegmentRow& row)
    {
        if (!m_snapshot)
        {
            return 0;
        }
        const auto rules = SegmentBehaviorRulesForRow(*m_snapshot, row); // 这条记录命中的规则。
        if (rules.isEmpty())
        {
            return 0;
        }
        menu.addSeparator();
        int added = 0; // 追加的动作数。
        QList<BehaviorRuleRef> linked; // 带原规则链接的命中。
        for (const auto& rule : rules)
        {
            if (!rule.url.isEmpty())
            {
                linked.append(rule);
            }
        }
        // “在规则管理中查看”：单条命中直接给动作，多条命中用子菜单。
        const auto showInManager = [this](const QString& ruleId)
        {
            RequestShowBehaviorRule(this, ruleId); // 切到行为规则页并选中规则，同时把主窗口提到前面。
        };
        if (rules.size() == 1)
        {
            const auto ruleId = rules.first().ruleId; // 唯一命中规则。
            auto* action = menu.addAction(sourceText(QStringLiteral("在规则管理中查看")));
            action->setToolTip(sourceText(QStringLiteral("切到“行为规则”页并选中规则：%1")).arg(rules.first().title));
            connect(action, &QAction::triggered, this, [showInManager, ruleId]() { showInManager(ruleId); });
            ++added;
        }
        else
        {
            auto* sub = menu.addMenu(sourceText(QStringLiteral("在规则管理中查看"))); // 多条命中的子菜单。
            sub->setStyleSheet(KswordTheme::ContextMenuStyle());
            for (const auto& rule : rules)
            {
                const auto ruleId = rule.ruleId; // 该行命中的规则。
                auto* action = sub->addAction(rule.title.isEmpty() ? ruleId : rule.title);
                connect(action, &QAction::triggered, this, [showInManager, ruleId]() { showInManager(ruleId); });
                ++added;
            }
        }
        // “查看原规则”：只列出有 http/https 链接的来源规则，用系统浏览器打开。
        if (linked.size() == 1)
        {
            const auto url = linked.first().url; // 原规则链接。
            auto* action = menu.addAction(sourceText(QStringLiteral("查看原规则")));
            action->setToolTip(sourceText(QStringLiteral("在浏览器中打开原规则：%1")).arg(url));
            connect(action, &QAction::triggered, this, [url]() { QDesktopServices::openUrl(QUrl(url)); });
            ++added;
        }
        else if (linked.size() > 1)
        {
            auto* sub = menu.addMenu(sourceText(QStringLiteral("查看原规则"))); // 多条来源规则的子菜单。
            sub->setStyleSheet(KswordTheme::ContextMenuStyle());
            sub->setToolTipsVisible(true);
            for (const auto& rule : linked)
            {
                const auto url = rule.url; // 原规则链接。
                auto* action = sub->addAction(rule.originalTitle.isEmpty() ? rule.title : rule.originalTitle);
                action->setToolTip(url);
                connect(action, &QAction::triggered, this, [url]() { QDesktopServices::openUrl(QUrl(url)); });
                ++added;
            }
        }
        return added;
    }

    // 双击事件行：有 PID 时打开进程详情，否则展开这条记录的字段详情。
    // 入参 row：双击时冻结的原记录；index：被双击的表格索引。
    void OfflineSegmentOverview::openEventRowProcess(const SegmentRow& row, const QModelIndex& index)
    {
        if (row.pid && *row.pid)
        {
            ks::ui::RequestOpenProcessDetail(*row.pid, row.processCreationFileTime.value_or(0));
            return;
        }
        // 没有进程身份（如部分 ETW 记录）：沿用共享详情宿主展开字段详情。
        selectRecord(RowAnchor(row), false);
        if (auto* host = ks::ui::DetailLayoutRegistry::hostFor(m_details))
        {
            host->showDetailsForIndex(index);
        }
    }

    // 创建“转到…”按钮行；它和网络记录导出同在记录详情搜索行左侧的动作组里，菜单在每次弹出前按当前记录重新生成。
    // 入参 parent：动作组控件；返回值：按钮行控件，默认隐藏。
    QWidget* OfflineSegmentOverview::createTargetActions(QWidget* parent)
    {
        m_targetActions = new QWidget(parent);
        m_targetActions->setObjectName(QStringLiteral("aa_event_target_actions"));
        auto* row = new QHBoxLayout(m_targetActions); // 单个按钮；四边留白由字段视图的工具行负责。
        row->setContentsMargins(0, 0, 0, 0);
        m_targetMenuButton = new QPushButton(sourceText(QStringLiteral("转到…")), m_targetActions);
        m_targetMenuButton->setObjectName(QStringLiteral("aa_event_target_menu"));
        ks::ui::SetThemeButtonIcon(m_targetMenuButton, QIcon(QStringLiteral(":/Icon/file_nav_forward.svg")));
        auto* menu = new QMenu(m_targetMenuButton); // 共享不透明菜单样式。
        menu->setStyleSheet(KswordTheme::ContextMenuStyle());
        menu->setToolTipsVisible(true);
        m_targetMenuButton->setMenu(menu);
        // 弹出前按当前选中记录重新生成动作，选择变化后不会沿用旧目标。
        connect(menu, &QMenu::aboutToShow, this, [this, menu]()
        {
            menu->clear();
            const auto* row = m_snapshot && m_selection ? retainedRecord(*m_selection) : nullptr; // 当前详情对应的原记录。
            if (!row || addEventRowActions(*menu, *row) == 0)
            {
                auto* empty = menu->addAction(sourceText(QStringLiteral("这条记录没有可跳转的对象")));
                empty->setEnabled(false);
            }
        });
        row->addWidget(m_targetMenuButton);
        ks::ui::NormalizeToolbarRow(row);
        m_targetActions->hide();
        return m_targetActions;
    }

    // 按当前选中记录决定“转到…”按钮是否显示，并刷新悬停说明。
    void OfflineSegmentOverview::updateTargetActions()
    {
        if (!m_targetActions)
        {
            return;
        }
        const auto* row = m_snapshot && m_selection && !m_nativeSelection && !m_nativeHistorySelection
            ? retainedRecord(*m_selection) : nullptr; // 原生历史详情没有事件行目标。
        const bool hasProcess = row && row->pid && *row->pid; // 记录带进程身份。
        const bool hasTargets = row && !SegmentEventNavigationTargets(*row).isEmpty(); // 记录带可跳转对象。
        const bool hasClue = row && (row->archivedApi || (row->archivedCallback && row->archivedCallback->contextPid)); // API/回调跳转。
        const bool hasRules = row && !SegmentBehaviorRulesForRow(*m_snapshot, *row).isEmpty(); // 命中规则入口。
        m_targetActions->setVisible(hasProcess || hasTargets || hasClue || hasRules);
        m_targetMenuButton->setText(sourceText(QStringLiteral("转到…")));
        m_targetMenuButton->setToolTip(sourceText(QStringLiteral("打开这条记录涉及的进程、文件、注册表、服务、内存地址或命中的规则。")));
        if (m_detailActions)
        {
            // 动作组只在“转到…”或网络导出至少一个可用时显示，否则搜索框前不留空位。
            // updateDetails 先刷新网络导出再调用本函数，这里读到的是两者的最新显隐。
            const bool networkShown = m_networkExportActions && !m_networkExportActions->isHidden(); // 网络导出动作是否显示。
            m_detailActions->setVisible(!m_targetActions->isHidden() || networkShown);
        }
    }

    // 把事件行的进程转成对象工具条的冻结目标；进程身份不完整时返回空。
    // 入参 row：事件表当前行；返回值：只含进程节点的上下文，snapshot 为当前已发布快照。
    std::shared_ptr<const PropagationObjectContext> OfflineSegmentOverview::rowObjectContext(const SegmentRow& row) const
    {
        if (!m_snapshot || !row.pid || !*row.pid || !row.processCreationFileTime || !*row.processCreationFileTime)
        {
            return {};
        }
        auto context = std::make_shared<PropagationObjectContext>(); // 新建冻结目标，不共享表格行内存。
        context->node.pid = *row.pid;
        context->node.processCreation = *row.processCreationFileTime;
        context->node.name = row.processName;
        context->node.key = PropagationStrongInstanceKey(context->node.pid, context->node.processCreation);
        context->snapshot = m_snapshot;
        context->packet = RowAnchor(row);
        return context;
    }
}
