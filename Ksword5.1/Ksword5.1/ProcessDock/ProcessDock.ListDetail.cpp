#include "ProcessDock.h"

// ============================================================
// ProcessDock.ListDetail.cpp
// 作用：进程›进程列表的页内详情。
// - 布局：页面自有的纵向分隔器，两个直接面板依次是进程表与共享字段详情（StructuredFieldView），
//   通过 DetailLayoutRegistry::registerStructuredHost 的显式入口登记，默认跟随全局详情方案（下方、折叠）；
// - 内容：只用当前行已缓存的 ProcessTableRow 生成字段（名称、PID、父进程、路径、命令行、用户、
//   签名与发布者、判定及原因 / 建议、启动时间等），不新增查询，界面线程不做耗时工作；
// - 刷新：表格重建末尾、选中变化与语言切换都经 refreshProcessActionFooter 调用 refreshProcessListDetail；
//   同一对象（PID + 创建时间）只更新字段值并保留滚动与展开，换对象才重置；多选时显示当前行；
// - 外观：详情视图安装共享卡片样式（UI/DetailCardPane）——顶部全宽对象摘要（图标、名称与 PID、映像路径、判定），
//   下面是无描边分组卡片；字段文档不变，搜索、复制、导出仍是完整内容；
// - 位置：选用自适应详情（DetailLayoutHost::setAdaptiveSidePanel，键 "process.list"）——全局方案为下方折叠、
//   主窗口未最大化且右侧屏幕放得下时，详情在主窗口右侧外伸出的面板里显示，否则保持下方折叠；
// - 快捷操作：右侧面板标题行下方有“详细信息”“打开目录”“结束进程”三个按钮和末尾“更多操作”（原右键菜单），
//   只作用于面板正在显示的那个对象，点击时冻结目标、调用右键菜单同一套处理函数；批量处置仍用右键菜单。
//   这些按钮只在右侧面板里出现，下方折叠详情与表格下方都不放动作按钮。
// ============================================================

#include "../Internationalization/LanguageManager.h"
#include "../UI/DetailCardPane.h"
#include "../UI/DetailLayoutHost.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/VerdictGuidanceStrip.h"
#include "../UI/VerdictPresentation.h"

#include <QFileInfo>
#include <QItemSelectionModel>
#include <QPoint>
#include <QPointer>
#include <QSet>
#include <QSplitter>
#include <QString>
#include <QTableView>
#include <QVBoxLayout>

#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace
{
    // ProcessListDetailIdentityOf 作用：求一行在页内详情里的稳定身份键，规则与 m_processListDetailIdentity 相同：
    // 真实进程 "p:" + PID 与创建时间（历史快照再加 ":s"）；独立检测行 "d:" + 展开键；应用聚合行 "a:" + 展开键；分类标题为空。
    // 写成模板：表格行是 ProcessDock 的私有嵌套类型，文件内普通函数无法点名，由成员函数里的调用推导出类型。
    // 调用方式：ProcessListDetailIdentityOf(*row)。入参 row：表格行。返回：身份键（分类标题为空串）。
    template <typename TableRow>
    std::string ProcessListDetailIdentityOf(const TableRow& row)
    {
        using RowKind = decltype(row.rowKind); // RowKind：行种类枚举（经 decltype 取得）。
        switch (row.rowKind)
        {
        case RowKind::Process:
            return std::string("p:") + row.identityKey
                + (row.activitySnapshotActive ? std::string(":s") : std::string());
        case RowKind::DetectionOnly:
            return std::string("d:") + row.expansionKey.toStdString();
        case RowKind::ApplicationAggregate:
            return std::string("a:") + row.expansionKey.toStdString();
        case RowKind::GroupHeader:
            break;
        }
        return std::string();
    }
}

void ProcessDock::initializeProcessListDetail()
{
    // 前置条件：进程页布局与进程表已经创建；缺任何一个都无法组装分隔器。
    if (m_processPageLayout == nullptr || m_processTable == nullptr || m_processListPage == nullptr)
    {
        return;
    }

    // 纵向分隔器占满页面剩余高度：上为进程表（表格操作条绘制在表格内部，不另包一层），下为字段详情。
    m_processListDetailSplitter = new QSplitter(Qt::Vertical, m_processListPage);
    m_processPageLayout->addWidget(m_processListDetailSplitter, 1);
    m_processListDetailSplitter->addWidget(m_processTable);

    // 字段详情：初始显示选择提示；之后由 refreshProcessListDetail 按当前行填充。
    m_processListDetailView = new ks::ui::StructuredFieldView(m_processListDetailSplitter);
    m_processListDetailView->setDocument(buildProcessListDetailDocument(nullptr, ProcessVerdictGuidance{}));
    m_processListDetailSplitter->addWidget(m_processListDetailView);
    m_processListDetailSplitter->setStretchFactor(0, 3);
    m_processListDetailSplitter->setStretchFactor(1, 1);

    // 显式登记：主面板就是进程表本身，详情面板就是字段详情；全局方案在登记时套用（默认下方、折叠）。
    ks::ui::DetailLayoutHost* const detailHost = ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_processTable,
        m_processListDetailView,
        m_processListPage,
        m_processListDetailSplitter,
        m_processTable,
        m_processListDetailView);
    // 进程表是最常点击的列表：下方折叠方案里单击行不自动展开详情，只由箭头栏展开，
    // 老用户不打开详情时表格高度与点击手感保持原样；展开后单击照常切换详情内容。
    if (detailHost != nullptr)
    {
        detailHost->setBottomExpandOnRowClick(false);

        // 卡片样式：详情视图原地改成“对象摘要 + 分组卡片”，与属性页同一套外观。
        // 必须在登记之后安装：安装只替换详情视图内部布局，不改变它在分隔器中的位置，宿主绑定保持有效。
        // 摘要头初始为空（没有选中对象时隐藏），由 refreshProcessListDetail 按当前行填写。
        ks::ui::InstallDetailCardPane(m_processListDetailView);

        // 自适应详情：放在卡片安装之后，右侧面板首次显示时据此创建卡片镜像。
        // 主窗口未最大化、右侧屏幕放得下且用户没有关闭面板时，详情在主窗口右侧外伸出的面板里显示（标题“详情 · 进程列表”）；
        // 最大化或放不下时仍是下方折叠。面板的收起 / 关闭状态是全部列表页共享的一份（设置组 DetailLayout 下）。
        // 单击行不自动展开的约定在右侧面板里同样成立：面板只显示当前行，单击不改变它的收起状态。
        ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
            m_processListDetailView,
            QStringLiteral("process.list"),
            QStringLiteral("进程列表"));

        // ---- 右侧面板快捷操作：详细信息、打开目录、结束进程，以及末尾“更多操作”（进程原有右键菜单） ----
        // 只作用于面板正在显示的那个对象（表格当前行，且身份等于页内详情身份）；点击时冻结目标（写右键菜单绑定的
        // 同一组成员），调用右键菜单同一套处理函数，处理完清除冻结。ProcessDock.h 不新增成员，全部写成这里的 lambda。
        const QPointer<ProcessDock> guard(this); // guard：回调里的页面弱指针（面板可能比页面晚释放）。

        // panelRow：表格当前行，且它就是详情正在显示的对象；否则为空（例如详情还没按新的当前行刷新）。
        const auto panelRow = [guard]() -> const ProcessTableRow*
        {
            if (guard.isNull() || guard->m_processTable == nullptr)
            {
                return nullptr;
            }
            QItemSelectionModel* const selectionModel = guard->m_processTable->selectionModel(); // selectionModel：进程表选择模型。
            if (selectionModel == nullptr)
            {
                return nullptr;
            }
            const ProcessTableRow* const row = guard->processTableRowForViewIndex(selectionModel->currentIndex()); // row：当前行。
            if (row == nullptr)
            {
                return nullptr;
            }
            const std::string rowIdentity = ProcessListDetailIdentityOf(*row); // rowIdentity：当前行的详情身份。
            if (rowIdentity.empty() || rowIdentity != guard->m_processListDetailIdentity)
            {
                return nullptr;
            }
            return row;
        };

        // actionableRow：面板对象能否处置（真实进程或应用聚合行）；检测行、分类标题没有处置动作，整排按钮隐藏。
        const auto actionableRow = [](const ProcessTableRow* candidateRow) -> bool
        {
            return candidateRow != nullptr
                && (candidateRow->rowKind == ProcessTableRowKind::Process
                    || candidateRow->rowKind == ProcessTableRowKind::ApplicationAggregate);
        };

        // freezePanelObject：把面板对象冻结为动作目标（与右键菜单绑定同一组成员；应用聚合行展开为全部成员）。
        // 返回：冻结到至少一个进程时为 true；否则清除冻结并返回 false。
        const auto freezePanelObject = [guard, panelRow]() -> bool
        {
            if (guard.isNull())
            {
                return false;
            }
            guard->clearContextActionBinding();
            const ProcessTableRow* const row = panelRow(); // row：面板对象所在行。
            if (row == nullptr)
            {
                return false;
            }
            if (row->rowKind == ProcessTableRowKind::ApplicationAggregate)
            {
                // 只供确认框说明“应用行已展开为多个进程”，不影响目标收集。
                guard->m_contextActionIncludesAggregateRow = true;
            }
            std::unordered_set<std::string> visitedIdentitySet; // visitedIdentitySet：成员去重用的身份集合。
            guard->appendProcessActionTargetsFromTableRow(*row, guard->m_contextActionRecords, visitedIdentitySet);
            if (guard->m_contextActionRecords.empty())
            {
                guard->clearContextActionBinding();
                return false;
            }
            guard->m_contextActionIdentityKey = guard->m_contextActionRecords.front().identityKey;
            guard->m_contextActionRecord = guard->m_contextActionRecords.front().record;
            guard->m_hasContextActionRecord = true;
            return true;
        };

        // runOnPanelObject：冻结面板对象后调用一个原处置函数，返回后清除冻结（函数可能弹确认框，期间页面可能销毁）。
        // 入参 handler：右键菜单调用的同一个 ProcessDock 处置成员函数。
        const auto runOnPanelObject = [guard, freezePanelObject](void (ProcessDock::*handler)())
        {
            if (!freezePanelObject())
            {
                return;
            }
            (guard.data()->*handler)();
            if (!guard.isNull())
            {
                guard->clearContextActionBinding();
            }
        };

        // openPanelObjectFolder：打开面板对象的所在目录。应用行的成员通常在同一目录：按目录去重，每个目录只打开一次，
        // 不会一次弹出多个资源管理器窗口；单个进程不做筛选。
        const auto openPanelObjectFolder = [guard, freezePanelObject]()
        {
            if (!freezePanelObject())
            {
                return;
            }
            if (guard->m_contextActionIncludesAggregateRow)
            {
                std::vector<ProcessActionTarget> folderTargets; // folderTargets：去重后的目标（每个目录一个）。
                QSet<QString> seenFolders;                      // seenFolders：已收录的目录（不区分大小写）。
                for (const ProcessActionTarget& memberTarget : guard->m_contextActionRecords)
                {
                    const QString imagePath = QString::fromStdString(memberTarget.record.imagePath).trimmed(); // imagePath：成员映像路径。
                    if (imagePath.isEmpty())
                    {
                        continue;
                    }
                    const QString folderKey = QFileInfo(imagePath).path().toCaseFolded(); // folderKey：所在目录的比较键。
                    if (seenFolders.contains(folderKey))
                    {
                        continue;
                    }
                    seenFolders.insert(folderKey);
                    folderTargets.push_back(memberTarget);
                }
                if (folderTargets.empty())
                {
                    // 成员都没有记录映像路径：只交给第一个成员，由打开目录动作报告结果。
                    folderTargets.push_back(guard->m_contextActionRecords.front());
                }
                guard->m_contextActionRecords = std::move(folderTargets);
                guard->m_contextActionIdentityKey = guard->m_contextActionRecords.front().identityKey;
                guard->m_contextActionRecord = guard->m_contextActionRecords.front().record;
            }
            guard->executeOpenFolderAction();
            if (!guard.isNull())
            {
                guard->clearContextActionBinding();
            }
        };

        // openPanelObjectMenu：“更多操作”——冻结面板对象后在按钮下方弹出进程原有的右键菜单（菜单返回时自行清除冻结）。
        // 入参 anchorGlobal：按钮左下角的全局坐标。
        const auto openPanelObjectMenu = [guard, freezePanelObject](const QPoint& anchorGlobal)
        {
            if (!freezePanelObject())
            {
                return;
            }
            guard->showBoundProcessContextMenu(anchorGlobal);
        };

        // quickActions：登记顺序即显示顺序；“结束进程”是危险语义色，按钮行把它排在最后。
        QList<ks::ui::DetailQuickAction> quickActions;

        // “详细信息”：打开进程详情窗口，只对单个进程显示（应用聚合行代表多个进程，隐藏）。
        ks::ui::DetailQuickAction detailsAction; // detailsAction：“详细信息”动作。
        detailsAction.id = QStringLiteral("process.list.details");
        detailsAction.iconPath = QStringLiteral(":/Icon/process_details.svg");
        detailsAction.text = []()
        {
            return ks::i18n::sourceText(QStringLiteral("详细信息"));
        };
        detailsAction.state = [panelRow]()
        {
            ks::ui::DetailQuickActionState actionState; // actionState：按钮状态。
            const ProcessTableRow* const row = panelRow(); // row：面板对象所在行。
            actionState.visible = row != nullptr && row->rowKind == ProcessTableRowKind::Process;
            actionState.toolTip = ks::i18n::sourceText(QStringLiteral("打开目标进程的详情窗口。"));
            return actionState;
        };
        detailsAction.trigger = [runOnPanelObject]()
        {
            runOnPanelObject(&ProcessDock::openProcessDetailsPlaceholder);
        };
        quickActions.append(detailsAction);

        // “打开目录”：用资源管理器打开映像所在目录；没有记录映像路径时不可用并写明原因。
        ks::ui::DetailQuickAction folderAction; // folderAction：“打开目录”动作。
        folderAction.id = QStringLiteral("process.list.open_folder");
        folderAction.iconPath = QStringLiteral(":/Icon/process_open_folder.svg");
        folderAction.text = []()
        {
            return ks::i18n::sourceText(QStringLiteral("打开目录"));
        };
        folderAction.state = [panelRow, actionableRow]()
        {
            ks::ui::DetailQuickActionState actionState; // actionState：按钮状态。
            const ProcessTableRow* const row = panelRow(); // row：面板对象所在行。
            actionState.visible = actionableRow(row);
            const bool hasImagePath = actionState.visible && !row->record.imagePath.empty(); // hasImagePath：是否记录了映像路径。
            actionState.enabled = hasImagePath;
            if (hasImagePath)
            {
                actionState.toolTip = ks::i18n::sourceText(QStringLiteral("用 Windows 资源管理器打开所在目录"));
            }
            else
            {
                actionState.toolTip = ks::i18n::sourceText(QStringLiteral("此行没有记录映像路径"));
            }
            return actionState;
        };
        folderAction.trigger = openPanelObjectFolder;
        quickActions.append(folderAction);

        // “结束进程”：与 Alt+E、右键“R3 结束进程”同一处理函数与确认框；PID 0（系统空闲进程）不可用。
        ks::ui::DetailQuickAction terminateAction; // terminateAction：“结束进程”动作。
        terminateAction.id = QStringLiteral("process.list.terminate");
        terminateAction.iconPath = QStringLiteral(":/Icon/process_terminate.svg");
        terminateAction.tone = ks::ui::FlatButtonTone::Danger;
        terminateAction.text = []()
        {
            return ks::i18n::sourceText(QStringLiteral("结束进程"));
        };
        terminateAction.state = [panelRow, actionableRow]()
        {
            ks::ui::DetailQuickActionState actionState; // actionState：按钮状态。
            const ProcessTableRow* const row = panelRow(); // row：面板对象所在行。
            actionState.visible = actionableRow(row);
            // idleProcess：面板对象是 PID 0 的系统空闲进程（不能结束）。
            const bool idleProcess = actionState.visible
                && row->rowKind == ProcessTableRowKind::Process
                && row->record.pid == 0U;
            actionState.enabled = actionState.visible && !idleProcess;
            if (idleProcess)
            {
                actionState.toolTip = ks::i18n::sourceText(QStringLiteral("PID 0 是系统空闲进程，不能结束"));
            }
            else if (actionState.visible && row->rowKind == ProcessTableRowKind::ApplicationAggregate)
            {
                actionState.toolTip = ks::i18n::sourceText(QStringLiteral(
                    "结束这个应用的全部进程，未保存的数据会丢失；执行前确认，除非已勾选“不再弹出”"));
            }
            else
            {
                actionState.toolTip = ks::i18n::sourceText(QStringLiteral(
                    "结束这个进程，未保存的数据会丢失；执行前确认，除非已勾选“不再弹出”"));
            }
            return actionState;
        };
        terminateAction.trigger = [runOnPanelObject]()
        {
            runOnPanelObject(&ProcessDock::executeTerminateProcessAction);
        };
        quickActions.append(terminateAction);

        detailHost->setQuickActions(std::move(quickActions), openPanelObjectMenu);
    }

    // 当前行变化（键盘上下移动、Ctrl 多选切换焦点行）：刷新说明条与详情；选区变化另由判定骨架连接。
    if (QItemSelectionModel* selectionModel = m_processTable->selectionModel())
    {
        connect(selectionModel, &QItemSelectionModel::currentChanged, this,
            [this](const QModelIndex&, const QModelIndex&) {
                refreshProcessActionFooter();
            });
    }
}

void ProcessDock::refreshProcessListDetail(const ProcessVerdictGuidance& guidance)
{
    // 详情尚未创建（初始化之前的调用）时不处理。
    if (m_processListDetailView == nullptr || m_processTable == nullptr)
    {
        return;
    }

    // currentRow：表格当前行；多选时只显示当前（焦点）行。
    const ProcessTableRow* currentRow = nullptr;
    if (QItemSelectionModel* selectionModel = m_processTable->selectionModel())
    {
        currentRow = processTableRowForViewIndex(selectionModel->currentIndex());
    }

    // identity：显示对象的稳定身份键；真实进程用 PID + 创建时间（历史快照加后缀区分），
    // 独立检测行与应用聚合行用各自的展开键，分类标题与未选中为空。
    // 规则写在 ProcessListDetailIdentityOf（右侧面板快捷操作点击时用同一规则核对当前行）。
    std::string identity;
    if (currentRow != nullptr)
    {
        identity = ProcessListDetailIdentityOf(*currentRow);
    }

    // summary：卡片顶部的对象摘要；没有身份的行（分类标题、未选中）标题留空，摘要头隐藏。
    // 摘要只是字段的醒目重排，名称、PID、路径与判定仍完整保留在字段文档里（复制、导出不变）。
    ks::ui::DetailCardSummary summary;
    summary.identityKey = QString::fromStdString(identity);
    if (!identity.empty() && currentRow != nullptr)
    {
        // record：行上保存的进程快照；pidText：标题里的 PID 文本。
        const ks::process::ProcessRecord& record = currentRow->record;
        const QString pidText = QString::number(record.pid);
        // titleFormat：与进程详情窗口标题同一格式“名称  ·  PID n”。
        const QString titleFormat = ks::i18n::sourceText(QStringLiteral("%1  ·  PID %2"));

        // 判定：与判定列、字段“判定”同一来源；没有判定（无映像、应用聚合行）时为空，摘要不显示判定。
        summary.verdictText = processVerdictDisplayText(currentRow->verdictKind);
        summary.verdictLevel = currentRow->verdictLevel;

        if (currentRow->rowKind == ProcessTableRowKind::Process)
        {
            // 真实进程：名称按表格同样的源串规则翻译，取不到名称时写“进程名未知”。
            const QString recordName = QString::fromStdString(record.processName).trimmed();
            const QString displayName = recordName.isEmpty()
                ? ks::i18n::sourceText(QStringLiteral("进程名未知"))
                : ks::i18n::sourceText(recordName);
            summary.title = titleFormat.arg(displayName, pidText);
            // 副标题是映像路径；路径为空（如 Idle）时不显示这一行。
            summary.subtitle = record.imagePath.empty()
                ? QString()
                : ks::i18n::sourceText(QString::fromStdString(record.imagePath));
            // 图标走进程表同一份缓存，不阻塞界面线程：未提取完时先用占位图，
            // 提取完成后 applyProcessIconExtractionResult 会再刷新一次摘要。
            summary.icon = resolveProcessIcon(record);
        }
        else if (currentRow->rowKind == ProcessTableRowKind::DetectionOnly)
        {
            // 独立检测行：不在进程缓存里，只有检测记录给出的名称与 PID，没有映像路径和图标。
            summary.title = titleFormat.arg(currentRow->syntheticTitle, pidText);
        }
        else
        {
            // 应用聚合行：标题沿用表格里的“应用名 (成员数)”，不写 PID（代表多个进程）；
            // 路径与图标取聚合记录（根进程的映像），与表格名称列一致。
            summary.title = currentRow->syntheticTitle;
            summary.subtitle = record.imagePath.empty()
                ? QString()
                : ks::i18n::sourceText(QString::fromStdString(record.imagePath));
            summary.icon = resolveProcessIcon(record);
        }
    }

    // document：本次应显示的完整字段文档；没有身份的行（分类标题、未选中）显示选择提示。
    const ks::ui::FieldDocument document =
        buildProcessListDetailDocument(identity.empty() ? nullptr : currentRow, guidance);
    const bool identityChanged = identity != m_processListDetailIdentity;

    // refreshPanelQuickActions：右侧面板快捷操作按钮按刚写入的详情身份重新求显隐与可用（面板未创建时不做任何事，
    // 值未变化时不改控件）。两条返回路径都要调用。
    const auto refreshPanelQuickActions = [this]()
    {
        if (ks::ui::DetailLayoutHost* const detailHost = ks::ui::DetailLayoutRegistry::hostFor(m_processListDetailView))
        {
            detailHost->refreshQuickActions();
        }
    };

    if (!identityChanged && m_processListDetailView->document() == document)
    {
        // 同一对象且字段没变：周期刷新不重设文档；摘要照常提交（图标可能刚提取完成），
        // 内容没有变化时卡片组件不重写控件。
        ks::ui::SetDetailCardSummary(m_processListDetailView, summary);
        refreshPanelQuickActions();
        return;
    }
    // 同一对象只更新字段值（保留滚动、展开与选中）；换对象时重置显示。
    m_processListDetailView->setDocument(document, identityChanged);
    m_processListDetailIdentity = identity;
    // 摘要在文档之后提交：换对象时卡片随摘要身份变化滚回顶部，显示新对象的第一组字段。
    ks::ui::SetDetailCardSummary(m_processListDetailView, summary);
    refreshPanelQuickActions();
}

ks::ui::FieldDocument ProcessDock::buildProcessListDetailDocument(
    const ProcessTableRow* row,
    const ProcessVerdictGuidance& guidance) const
{
    // document：输出的字段文档；字段名都是中文源串，由详情控件按当前语言显示。
    ks::ui::FieldDocument document;
    if (row == nullptr || row->rowKind == ProcessTableRowKind::GroupHeader)
    {
        document.note(ks::i18n::sourceText(QStringLiteral("选择一个进程查看详情。")));
        return document;
    }

    // 应用聚合行：只有聚合标题与成员数量，处置时右键菜单会展开到全部成员。
    if (row->rowKind == ProcessTableRowKind::ApplicationAggregate)
    {
        document.section(QStringLiteral("基本信息"));
        document.field(QStringLiteral("应用"), row->syntheticTitle);
        document.field(QStringLiteral("进程数"),
            QString::number(static_cast<qulonglong>(row->actionIdentityKeys.size())));
        return document;
    }

    // guidanceTargetsRow：说明是否就是这一行的（右键菜单冻结的目标可能与当前行不同，不混用）。
    const bool guidanceTargetsRow = row->rowKind == ProcessTableRowKind::DetectionOnly
        ? guidance.detectionRow
        : (!guidance.detectionRow && !row->identityKey.empty() && guidance.identityKey == row->identityKey);
    // guidanceForRow：说明属于这一行，且说明的判定等级与行上的判定一致。
    // 历史快照行的说明按实时缓存记录生成，等级可能与快照判定不同，此时不显示原因 / 建议，避免与判定矛盾。
    const bool guidanceForRow = guidanceTargetsRow && guidance.level == row->verdictLevel;

    // appendVerdictSection：判定放在最前（结论先行），原因 / 建议只在这一行被标出时出现。
    const auto appendVerdictSection = [&document, row, &guidance, guidanceForRow]() {
        if (row->verdictKind == ProcessVerdictKind::None)
        {
            return;
        }
        document.section(QStringLiteral("判定"));
        document.field(QStringLiteral("判定"), processVerdictDisplayText(row->verdictKind));
        if (guidanceForRow && !guidance.why.isEmpty())
        {
            document.field(QStringLiteral("原因"), guidance.why);
        }
        if (guidanceForRow && !guidance.advice.isEmpty())
        {
            document.field(QStringLiteral("建议"), guidance.advice);
        }
    };

    // appendDetectionSection：快速视图比对写在行上的检测结果与发现方式（已翻译）。
    const auto appendDetectionSection = [&document, row]() {
        if (row->detectionResult.isEmpty() && row->detectionMethods.isEmpty())
        {
            return;
        }
        document.section(QStringLiteral("检测结果"));
        if (!row->detectionResult.isEmpty())
        {
            document.field(QStringLiteral("检测结果"), row->detectionResult);
        }
        if (!row->detectionMethods.isEmpty())
        {
            document.field(QStringLiteral("发现方式"), row->detectionMethods);
        }
    };

    // record：行上保存的进程快照（重建表格时从缓存复制，不再读取实时缓存）。
    const ks::process::ProcessRecord& record = row->record;

    // 独立检测行：不在进程缓存中，只有检测记录提供的名称、PID 与启动时间。
    if (row->rowKind == ProcessTableRowKind::DetectionOnly)
    {
        appendVerdictSection();
        document.section(QStringLiteral("基本信息"));
        document.field(QStringLiteral("进程名"), row->syntheticTitle);
        document.field(QStringLiteral("PID"), QString::number(record.pid));
        if (!record.startTimeText.empty())
        {
            document.field(QStringLiteral("启动时间"), QString::fromStdString(record.startTimeText));
        }
        appendDetectionSection();
        return document;
    }

    // columnField：用表格同一格式函数取值，翻译方式与单元格一致（显示时再按源串翻译）。
    const auto columnField = [&document, &record](const QString& name, const TableColumn column) {
        document.field(name, formatColumnText(record, column, 0), true);
    };

    // 真实进程行：判定、基本信息、签名与检测结果四个分区，动态的 CPU / 内存、线程与句柄数不放进详情。
    appendVerdictSection();
    document.section(QStringLiteral("基本信息"));
    if (row->activitySnapshotActive)
    {
        // 历史快照行：标明来源，避免把采样时刻的数据当成当前状态。
        document.field(QStringLiteral("来源"), QStringLiteral("历史快照"), true);
    }
    columnField(QStringLiteral("进程名"), TableColumn::Name);
    columnField(QStringLiteral("PID"), TableColumn::Pid);
    columnField(QStringLiteral("父进程"), TableColumn::ParentPid);
    columnField(QStringLiteral("路径"), TableColumn::Path);
    columnField(QStringLiteral("命令行"), TableColumn::CommandLine);
    columnField(QStringLiteral("用户"), TableColumn::User);
    columnField(QStringLiteral("启动时间"), TableColumn::StartTime);
    columnField(QStringLiteral("会话 ID"), TableColumn::SessionId);
    // 线程数、句柄数每轮刷新都在变，放进详情会让详情每秒重设一次；这两项留在表格列里看。
    columnField(QStringLiteral("平台"), TableColumn::Platform);
    columnField(QStringLiteral("管理员"), TableColumn::IsAdmin);
    if (!record.fileDescription.empty())
    {
        columnField(QStringLiteral("描述"), TableColumn::Description);
    }
    if (record.packageNameKnown && !record.packageFullName.empty())
    {
        columnField(QStringLiteral("程序包名称"), TableColumn::PackageName);
    }

    // 签名分区：签名列文字与发布者（只在已采集到发布者时显示）。
    document.section(QStringLiteral("签名"));
    columnField(QStringLiteral("数字签名"), TableColumn::Signature);
    if (!record.signaturePublisher.empty())
    {
        document.field(QStringLiteral("发布者"), QString::fromStdString(record.signaturePublisher));
    }

    appendDetectionSection();
    return document;
}

void ProcessDock::noteProcessListDetailRebuild(const bool activitySnapshotActive)
{
    // 只在实时列表与历史快照互相切换时处理：两者行键相同，模型只发数据变化，
    // 行内详情不会自己收起，需要先清理；普通周期重建由模型的删除 / 重排信号驱动，不在这里清理。
    if (activitySnapshotActive == m_processListDetailSnapshotActive)
    {
        return;
    }
    m_processListDetailSnapshotActive = activitySnapshotActive;
    if (m_processListDetailView == nullptr)
    {
        return;
    }
    ks::ui::DetailLayoutRegistry::prepareDataRebuild(m_processListDetailView);
    // 清空身份：下一次刷新按换对象处理，重置详情的滚动与展开。
    m_processListDetailIdentity.clear();
}

bool ProcessDock::isProcessListDetailWidget(const QWidget* widget) const
{
    // 输入：被点击的控件。
    // 处理：分隔器本身（拖动条）及其全部子控件（进程表、展开箭头栏、字段详情）都算页内查看区域；
    //      进程表原本就不清空选择，这里一并放行结果不变。
    //      “原因 / 建议”说明条的文字可以选中复制，同样属于查看当前进程的区域。
    // 返回：true 表示点击不清空进程选择。
    if (widget == nullptr)
    {
        return false;
    }
    // insideSplitter：控件是否为分隔器本身或其子控件。
    const bool insideSplitter = m_processListDetailSplitter != nullptr
        && (widget == m_processListDetailSplitter || m_processListDetailSplitter->isAncestorOf(widget));
    // insideGuidanceStrip：控件是否为说明条本身或其中的文字标签。
    const bool insideGuidanceStrip = m_processGuidanceStrip != nullptr
        && (widget == m_processGuidanceStrip || m_processGuidanceStrip->isAncestorOf(widget));
    return insideSplitter || insideGuidanceStrip;
}
