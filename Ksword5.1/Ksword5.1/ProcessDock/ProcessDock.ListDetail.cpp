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
// - 处置动作仍只在右键菜单里，详情区不放动作按钮。
// ============================================================

#include "../Internationalization/LanguageManager.h"
#include "../UI/DetailLayoutHost.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/VerdictGuidanceStrip.h"
#include "../UI/VerdictPresentation.h"

#include <QItemSelectionModel>
#include <QSplitter>
#include <QString>
#include <QTableView>
#include <QVBoxLayout>

#include <string>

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
    std::string identity;
    if (currentRow != nullptr)
    {
        switch (currentRow->rowKind)
        {
        case ProcessTableRowKind::Process:
            identity = std::string("p:") + currentRow->identityKey
                + (currentRow->activitySnapshotActive ? std::string(":s") : std::string());
            break;
        case ProcessTableRowKind::DetectionOnly:
            identity = std::string("d:") + currentRow->expansionKey.toStdString();
            break;
        case ProcessTableRowKind::ApplicationAggregate:
            identity = std::string("a:") + currentRow->expansionKey.toStdString();
            break;
        case ProcessTableRowKind::GroupHeader:
            break;
        }
    }

    // document：本次应显示的完整字段文档；没有身份的行（分类标题、未选中）显示选择提示。
    const ks::ui::FieldDocument document =
        buildProcessListDetailDocument(identity.empty() ? nullptr : currentRow, guidance);
    const bool identityChanged = identity != m_processListDetailIdentity;
    if (!identityChanged && m_processListDetailView->document() == document)
    {
        // 同一对象且字段没变：周期刷新不重设文档。
        return;
    }
    // 同一对象只更新字段值（保留滚动、展开与选中）；换对象时重置显示。
    m_processListDetailView->setDocument(document, identityChanged);
    m_processListDetailIdentity = identity;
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
