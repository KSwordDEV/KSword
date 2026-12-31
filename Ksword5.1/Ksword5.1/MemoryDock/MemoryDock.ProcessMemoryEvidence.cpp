#include "MemoryDock.Internal.h"
#include "../UI/TableContextMenu.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ParameterForm.h" // ks::ui::ParameterForm：扫描范围分区的字段行表单。
#include "../UI/NumericValueEdit.h" // ks::ui::NumericValueEdit：采样起止地址输入。
#include "../UI/ToolbarMetrics.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/AdaptivePageScroll.h" // ks::ui::EnablePageInnerScroll：页内滚动壳。
#include "../UI/TableInteractionSupport.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/TableColumnAutoFit.h"
#include "../UI/InlineProgressStrip.h"     // 进程内存证据采集的页内进度行。
#include "../UI/InlineProgressStripHost.h" // 进度行登记在 MemoryDock 名下，不扩充 MemoryDock.h 成员。
#include "../UI/VerdictPresentation.h" // 判定等级与判定角色。
#include "../UI/VerdictTableSupport.h" // VerdictRowRoleData：自定义模型 data() 里的判定整行淡底色与判定角色。

#include <chrono>  // std::chrono::steady_clock：记录采集耗时，写进页底摘要行。
#include <memory>
#include "../UI/TableColumnAutoFit.h"
#include "../UI/TableRowFilterSupport.h"

using namespace ksword::memory_dock_internal;

namespace
{
    // 进程内存证据页列定义：用于稳定排序、过滤和详情定位。
    enum class ProcessMemoryEvidenceColumn : int
    {
        VirtualAddress = 0,
        RegionBase,
        RegionSize,
        Protect,
        State,
        Type,
        Valid,
        Shared,
        Locked,
        LargePage,
        Bad,
        ShareCount,
        Node,
        Win32Protection,
        MappedFile,
        Risk,
        Verdict, // 判定列：逻辑列追加在最后（保存的列号与列显隐不变），显示时移到虚拟地址右侧。
        Count
    };

    int evidenceColumnIndex(const ProcessMemoryEvidenceColumn column)
    {
        return static_cast<int>(column);
    }

    QString hex64(const std::uint64_t value)
    {
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(value), 16, 16, QChar('0'))
            .toUpper();
    }

    QString protectText(const std::uint32_t protect)
    {
        switch (protect & 0xFFU)
        {
        case PAGE_READONLY: return QStringLiteral("R--");
        case PAGE_READWRITE: return QStringLiteral("RW-");
        case PAGE_WRITECOPY: return QStringLiteral("RWC");
        case PAGE_EXECUTE: return QStringLiteral("--X");
        case PAGE_EXECUTE_READ: return QStringLiteral("R-X");
        case PAGE_EXECUTE_READWRITE: return QStringLiteral("RWX");
        case PAGE_EXECUTE_WRITECOPY: return QStringLiteral("RXC");
        default: return QStringLiteral("0x%1").arg(protect, 8, 16, QChar('0')).toUpper();
        }
    }

    QString stateText(const std::uint32_t state)
    {
        switch (state)
        {
        case MEM_COMMIT: return QStringLiteral("COMMIT");
        case MEM_RESERVE: return QStringLiteral("RESERVE");
        case MEM_FREE: return QStringLiteral("FREE");
        default: return QStringLiteral("0x%1").arg(state, 8, 16, QChar('0')).toUpper();
        }
    }

    QString typeText(const std::uint32_t type)
    {
        switch (type)
        {
        case MEM_IMAGE: return QStringLiteral("IMAGE");
        case MEM_MAPPED: return QStringLiteral("MAPPED");
        case MEM_PRIVATE: return QStringLiteral("PRIVATE");
        default: return QStringLiteral("0x%1").arg(type, 8, 16, QChar('0')).toUpper();
        }
    }

    QString buildRiskText(
        const std::uint32_t protect,
        const std::uint32_t state,
        const std::uint32_t type,
        const bool valid,
        const bool largePage,
        const bool bad)
    {
        QStringList parts;
        if (!valid)
        {
            parts << QStringLiteral("无效页");
        }
        if (state != MEM_COMMIT)
        {
            parts << QStringLiteral("非提交");
        }
        if ((protect & PAGE_EXECUTE_READWRITE) == PAGE_EXECUTE_READWRITE ||
            (protect & PAGE_EXECUTE_WRITECOPY) == PAGE_EXECUTE_WRITECOPY)
        {
            parts << QStringLiteral("可写可执行");
        }
        // 私有执行：四种可执行保护都算（仅执行、读执行、读写执行、写时复制执行）。
        // 旧写法 (protect & PAGE_EXECUTE) 只认 PAGE_EXECUTE(0x10)，私有 RX/RWX 页从来没有标出“私有执行”。
        constexpr std::uint32_t executableProtectMask =
            PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
        if (type == MEM_PRIVATE && ((protect & 0xFFU) & executableProtectMask) != 0U)
        {
            parts << QStringLiteral("私有执行");
        }
        if (largePage)
        {
            parts << QStringLiteral("大页");
        }
        if (bad)
        {
            parts << QStringLiteral("坏页");
        }
        return parts.isEmpty() ? QStringLiteral("正常") : parts.join(QStringLiteral(" | "));
    }

    ks::ui::FieldDocument buildDetailDocument(const MemoryDock::ProcessMemoryEvidenceEntry& entry)
    {
        ks::ui::FieldDocument document;
        document.section(QStringLiteral("进程内存证据详情"));
        document.field(QStringLiteral("VA"), QStringLiteral("%1").arg(hex64(entry.virtualAddress)));
        document.field(QStringLiteral("RegionBase"), QStringLiteral("%1").arg(hex64(entry.regionBaseAddress)));
        document.field(QStringLiteral("RegionSize"), QStringLiteral("%1").arg(hex64(entry.regionSize)));
        document.field(QStringLiteral("Protect"), QStringLiteral("%1").arg(protectText(entry.protect)), true);
        document.field(QStringLiteral("State"), QStringLiteral("%1").arg(stateText(entry.state)), true);
        document.field(QStringLiteral("Type"), QStringLiteral("%1").arg(typeText(entry.type)), true);
        document.field(QStringLiteral("Win32Protection"), QStringLiteral("0x%1").arg(entry.win32Protection, 8, 16, QChar('0')));
        document.field(QStringLiteral("ShareCount"), QStringLiteral("%1").arg(entry.shareCount));
        document.field(QStringLiteral("Node"), QStringLiteral("%1").arg(entry.node));
        document.field(QStringLiteral("Valid"), QStringLiteral("%1").arg(entry.valid ? QStringLiteral("true") : QStringLiteral("false")), true);
        document.field(QStringLiteral("Shared"), QStringLiteral("%1").arg(entry.shared ? QStringLiteral("true") : QStringLiteral("false")), true);
        document.field(QStringLiteral("Locked"), QStringLiteral("%1").arg(entry.locked ? QStringLiteral("true") : QStringLiteral("false")), true);
        document.field(QStringLiteral("LargePage"), QStringLiteral("%1").arg(entry.largePage ? QStringLiteral("true") : QStringLiteral("false")), true);
        document.field(QStringLiteral("Bad"), QStringLiteral("%1").arg(entry.bad ? QStringLiteral("true") : QStringLiteral("false")), true);
        document.field(QStringLiteral("MappedFile"), QStringLiteral("%1").arg(entry.mappedFilePath.isEmpty() ? QStringLiteral("—") : entry.mappedFilePath));
        document.field(QStringLiteral("Risk"), QStringLiteral("%1").arg(entry.riskText), true);
        document.field(QStringLiteral("Detail"), QStringLiteral("%1").arg(entry.detailText.isEmpty() ? QStringLiteral("—") : entry.detailText));
        return document;
    }

    QTableWidgetItem* makeItem(const QString& text)
    {
        auto* item = new QTableWidgetItem(text);
        item->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled);
        return item;
    }

    QTableWidgetItem* makeNumericItem(const QString& text, const std::uint64_t value)
    {
        // makeNumericItem：
        // - 输入：单元格显示文本 text（十六进制地址或十进制计数）与参与排序的真实数值 value；
        // - 处理：构造全局统一的 NumericTableItem，排序读 NumericSortRole，同时把原值写进
        //   Qt::UserRole，供详情面板按虚拟地址反查缓存记录；
        // - 返回：只读数值单元格，所有权随 setItem 交给表格。
        auto* item = new ks::ui::NumericTableItem(text, static_cast<qulonglong>(value));
        item->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(static_cast<qulonglong>(value)));
        item->setFlags(Qt::ItemIsSelectable | Qt::ItemIsEnabled);
        return item;
    }

    QString evidenceMenuStyle()
    {
        // evidenceMenuStyle：
        // - 输入：无；
        // - 处理：使用主题色生成不透明 QMenu 样式；
        // - 返回：右键菜单样式，避免透明菜单导致不可读。
        // 右键菜单一律走全局主题实现，避免每个页面各拼一份互相漂移的 QSS。
        return KswordTheme::ContextMenuStyle();
    }

    void copyEvidenceCurrentRow(MemoryTableView* table)
    {
        // copyEvidenceCurrentRow：
        // - 输入：当前内存证据表；
        // - 处理：把当前行按 TSV 写入剪贴板；
        // - 返回：无，剪贴板不可用或无当前行时直接返回。
        if (table == nullptr || QApplication::clipboard() == nullptr)
        {
            return;
        }

        const int rowIndex = table->currentRow();
        if (rowIndex < 0 || rowIndex >= table->rowCount())
        {
            return;
        }

        QStringList fields;
        fields.reserve(table->columnCount());
        for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
        {
            const QModelIndex item = table->model()->index(rowIndex, columnIndex);
            fields.push_back(item.isValid() ? item.data(Qt::DisplayRole).toString() : QString());
        }
        QApplication::clipboard()->setText(fields.join('\t'));
    }

    void installEvidenceCopyMenu(MemoryTableView* table)
    {
        // installEvidenceCopyMenu：
        // - 输入：进程内存证据表；
        // - 处理：安装只读复制菜单；
        // - 返回：无，不改变目标进程内存。
        if (table == nullptr)
        {
            return;
        }

        table->setContextMenuPolicy(Qt::CustomContextMenu);
        QObject::connect(table, &QTableView::customContextMenuRequested, table, [table](const QPoint& localPosition) {
            const QModelIndex clickedIndex = table->indexAt(localPosition);
            if (clickedIndex.isValid())
            {
                table->setCurrentCell(clickedIndex.row(), clickedIndex.column());
            }

            QMenu menu(table);
            menu.setStyleSheet(evidenceMenuStyle());
            QAction* copyRowAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_copy_row.svg")), QStringLiteral("复制当前行"));
            // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
            ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
            copyRowAction->setEnabled(table->currentRow() >= 0);
            // 进程内存证据的虚拟地址属于 Dock 附加的进程：提供"在内存工作台打开"。
            (void)addOpenInWorkbenchAction(
                menu, table, table->currentRow(),
                evidenceColumnIndex(ProcessMemoryEvidenceColumn::VirtualAddress), false);
            if (menu.exec(table->viewport()->mapToGlobal(localPosition)) == copyRowAction)
            {
                copyEvidenceCurrentRow(table);
            }
        });
    }

    int visibleEvidenceColumnCount(const MemoryTableView* table)
    {
        // visibleEvidenceColumnCount：
        // - 输入：进程内存证据表；
        // - 处理：统计当前未被隐藏的列数；
        // - 返回：可见列数量，供选列菜单守住“至少留一列”的底线。
        if (table == nullptr)
        {
            return 0;
        }

        int visibleCount = 0;
        for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
        {
            if (!table->isColumnHidden(columnIndex))
            {
                ++visibleCount;
            }
        }
        return visibleCount;
    }

    void installEvidenceColumnMenu(MemoryTableView* table)
    {
        // installEvidenceColumnMenu：
        // - 输入：进程内存证据表；
        // - 处理：给表头装右键选列菜单，每列一个 checkable 动作并与 setColumnHidden 双向联动；
        // - 返回：无。菜单在回调里就地构建再销毁，不引入任何成员变量。
        // 十六列的证据表不给收列入口，用户只能横向拖滚动条找“风险”列。
        if (table == nullptr || table->horizontalHeader() == nullptr)
        {
            return;
        }

        QHeaderView* header = table->horizontalHeader();
        header->setContextMenuPolicy(Qt::CustomContextMenu);
        QObject::connect(header, &QHeaderView::customContextMenuRequested, header,
            [table, header](const QPoint& localPosition) {
                QMenu columnMenu(table);
                columnMenu.setStyleSheet(evidenceMenuStyle());

                // 首项是禁用的标题项，说明这份菜单管的是列可见性而不是行操作。
                QAction* titleAction = columnMenu.addAction(QStringLiteral("显示的列"));
                titleAction->setEnabled(false);
                columnMenu.addSeparator();

                for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
                {
                    const QVariant headerValue = table->model() != nullptr
                        ? table->model()->headerData(columnIndex, Qt::Horizontal, Qt::DisplayRole) : QVariant();
                    const QString headerText = headerValue.isValid()
                        ? headerValue.toString() : QString::number(columnIndex);
                    QAction* columnAction = columnMenu.addAction(headerText);
                    columnAction->setCheckable(true);
                    columnAction->setChecked(!table->isColumnHidden(columnIndex));
                    QObject::connect(columnAction, &QAction::toggled, table,
                        [table, columnIndex](const bool columnVisible) {
                            // 最后一列不允许再关：表格全隐藏后连表头都点不到，无法自救。
                            if (!columnVisible && visibleEvidenceColumnCount(table) <= 1)
                            {
                                return;
                            }
                            table->setColumnHidden(columnIndex, !columnVisible);
                            ks::ui::RequestTableColumnAutoFit(table);
                        });
                }

                columnMenu.addSeparator();
                QAction* showAllAction = columnMenu.addAction(
                    QIcon(QStringLiteral(":/Icon/filter_funnel.svg")),
                    QStringLiteral("显示全部列"));
                showAllAction->setToolTip(QStringLiteral("取消所有列隐藏，恢复完整证据视图"));
                QObject::connect(showAllAction, &QAction::triggered, table, [table]() {
                    for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
                    {
                        table->setColumnHidden(columnIndex, false);
                    }
                    ks::ui::RequestTableColumnAutoFit(table);
                });

                columnMenu.exec(header->mapToGlobal(localPosition));
            });
    }

    ksword::memory_dock::ProcessEvidenceFacts evidenceFactsOf(const MemoryDock::ProcessMemoryEvidenceEntry& entry)
    {
        // evidenceFactsOf：
        // - 输入：一页进程内存证据；
        // - 处理：取出判定与筛选用到的字段；“风险项”沿用旧勾选的条件（风险列不是“正常”）；
        // - 返回：纯数据，采集线程、后台投影线程与界面线程都可以使用。
        ksword::memory_dock::ProcessEvidenceFacts facts;
        facts.protect = entry.protect;
        facts.state = entry.state;
        facts.type = entry.type;
        facts.workingSetOk = entry.workingSetOk;
        facts.bad = entry.bad;
        facts.riskFlagged = entry.riskText != QStringLiteral("正常");
        return facts;
    }
}

QString ksword::memory_dock::ProcessEvidenceGuidanceReason(
    const MemoryDock::ProcessMemoryEvidenceEntry& entry,
    const ProcessEvidenceVerdictKind kind)
{
    // 输入：说明条当前行对应的证据记录与判定类别（界面线程）。
    // 处理：第一行写风险列标出的项（工作集查询失败的页写查询失败），第二行写保护、类型、状态与区域基址。
    // 返回：已翻译的两行原因文字。
    // fieldText：“名称：值”统一写法，复用同一个词条。
    const QString fieldText = ks::i18n::sourceText(QStringLiteral("%1：%2"));
    QString firstLine;
    if (kind == ProcessEvidenceVerdictKind::WorkingSetUnreadable)
    {
        firstLine = ks::i18n::sourceText(QStringLiteral("工作集查询失败，页状态没有读到"));
    }
    else
    {
        // riskParts：风险列是竖线拼接的组合文字，逐项翻译后再拼回。
        QStringList riskParts;
        const QStringList riskSources = entry.riskText.split(QStringLiteral(" | "), Qt::SkipEmptyParts);
        for (const QString& riskSource : riskSources)
        {
            riskParts << ks::i18n::sourceText(riskSource);
        }
        firstLine = fieldText.arg(ks::i18n::sourceText(QStringLiteral("风险")), riskParts.join(QStringLiteral(" | ")));
    }
    // secondLine：保护、类型、状态与区域基址，与表格对应列的写法一致。
    const QStringList scopeParts{
        fieldText.arg(ks::i18n::sourceText(QStringLiteral("保护")), protectText(entry.protect)),
        fieldText.arg(ks::i18n::sourceText(QStringLiteral("类型")), typeText(entry.type)),
        fieldText.arg(ks::i18n::sourceText(QStringLiteral("状态")), stateText(entry.state)),
        fieldText.arg(ks::i18n::sourceText(QStringLiteral("区域基址")), hex64(entry.regionBaseAddress))
    };
    return firstLine + QLatin1Char('\n') + scopeParts.join(QStringLiteral(" · "));
}

void MemoryDock::initializeProcessMemoryEvidenceTab()
{
    // 输入：无，由 initializeTabs 调用。
    // 处理：构建只读进程内存证据页，围绕 VirtualQueryEx / QueryWorkingSetEx 做风险投影。
    // 返回：无。
    kLogEvent initEvent;
    info << initEvent
        << "[MemoryDock] initializeProcessMemoryEvidenceTab: 构建进程内存证据页面。"
        << eol;

    m_tabProcessMemoryEvidence = new QWidget(m_tabWidget);
    // 参数独立滚动，刷新固定在参数栏底部，表格和详情持续保留结果区高度。
    QWidget* const tabContent = m_tabProcessMemoryEvidence; // 工作区已管理内部滚动，固定动作与结果不再随整页滚动。
    QVBoxLayout* tabLayout = new QVBoxLayout(tabContent);
    tabLayout->setContentsMargins(6, 6, 6, 6);
    tabLayout->setSpacing(6);
    auto* workspace = new ks::ui::ParameterWorkspace(m_tabProcessMemoryEvidence, 420);
    tabLayout->addWidget(workspace);

    // 执行动作由工作区固定承载，本地筛选仍只改变当前结果视图。
    m_processMemoryEvidenceRefreshButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_refresh.svg")), QStringLiteral("刷新"), m_tabProcessMemoryEvidence);
    // 逐页引导目标：“进程内存证据”页的采集按钮。
    m_processMemoryEvidenceRefreshButton->setProperty("ks_tour_target", QStringLiteral("ks_memory_process_evidence_refresh"));
    m_processMemoryEvidenceRefreshButton->setToolTip(QStringLiteral("按当前附加进程采集内存证据"));
    m_processMemoryEvidenceRefreshButton->setStyleSheet(buildBlueButtonStyle());

    // 旧“仅显示风险项”勾选已换成结果区顶部的判定筛选标签（默认“风险项”，同一批行）；
    // “仅映像区域”是采集范围参数，继续留在扫描范围分组里。
    m_processMemoryEvidenceImageOnlyCheck = new QCheckBox(QStringLiteral("仅映像区域"), m_tabProcessMemoryEvidence);
    m_processMemoryEvidenceImageOnlyCheck->setToolTip(QStringLiteral("只采集 MEM_IMAGE 映像区域，跳过私有与映射区域"));

    workspace->actions()->addWidget(m_processMemoryEvidenceRefreshButton);
    workspace->actions()->addStretch();
    // verdictFilterRow：结果区顶部的判定筛选行（原状态文字的位置）：判定筛选标签由 EvidenceVerdictPanel 插在最前，
    // 文本过滤框在下方创建后加入并占据剩余宽度；采集状态统一写在表格下方的摘要行。
    QHBoxLayout* const verdictFilterRow = new QHBoxLayout();
    verdictFilterRow->setContentsMargins(0, 0, 0, 0);
    workspace->results()->addLayout(verdictFilterRow);
    // 采集进度行：紧跟筛选行，登记在 MemoryDock 名下，分离进程时由 ProcessRegion 一并收起。
    // 遍历结束位置取决于地址空间与行数上限，没有可靠总量，显示忙碌滑块与用时；
    // 采集线程不检查停止标记，不提供取消按钮。
    ks::ui::InstallInlineProgressStrip(this, processMemoryEvidenceProgressKey(), workspace->results());

    // 扫描范围分区：起止地址、单次页数上限与区域类型，只影响下一次采集。
    QGroupBox* scopeGroup = new QGroupBox(QStringLiteral("扫描范围"), m_tabProcessMemoryEvidence);
    // 逐页引导目标：“进程内存证据”页的扫描范围分区。
    scopeGroup->setProperty("ks_tour_target", QStringLiteral("ks_memory_process_evidence_scope"));
    // scopeLayout：分区布局，只承载字段表单；标题、分隔线和留白由共享分区入口管理。
    QVBoxLayout* scopeLayout = new QVBoxLayout(scopeGroup);
    ks::ui::StyleParameterSection(scopeGroup);
    ks::ui::SetParameterSectionDescription(scopeGroup,
        QStringLiteral("限定采样的地址区间、页数和区域类型"));
    // scopeForm：字段行表单，标签在左、字段在右，每行带一句说明。
    ks::ui::ParameterForm* scopeForm = new ks::ui::ParameterForm(scopeGroup);
    scopeLayout->addWidget(scopeForm);

    // 起止地址：地址输入默认十六进制，0x 前缀同样按十六进制；留空表示进程地址空间的边界。
    // 成员按 QLineEdit 保存，采集时转换回 NumericValueEdit 读取数值。
    auto* scopeStartEdit = new ks::ui::NumericValueEdit(scopeForm, 16);
    scopeStartEdit->setAllowEmpty(true, 0);
    scopeStartEdit->setClearButtonEnabled(true);
    scopeStartEdit->setPlaceholderText(QStringLiteral("留空从进程最低地址开始"));
    scopeStartEdit->setToolTip(QStringLiteral("采样起始虚拟地址。无前缀按十六进制解释，也可显式写 0x 前缀。"));
    m_processMemoryEvidenceStartEdit = scopeStartEdit;
    scopeForm->addField(QStringLiteral("起始地址"), scopeStartEdit,
        QStringLiteral("采样起点，无前缀按十六进制，留空从最低地址开始"));

    // scopeEndEdit：采样结束地址输入框，默认十六进制，留空表示到最高地址。
    auto* scopeEndEdit = new ks::ui::NumericValueEdit(scopeForm, 16);
    scopeEndEdit->setAllowEmpty(true, 0);
    scopeEndEdit->setClearButtonEnabled(true);
    scopeEndEdit->setPlaceholderText(QStringLiteral("留空到进程最高地址结束"));
    scopeEndEdit->setToolTip(QStringLiteral("采样结束虚拟地址。无前缀按十六进制解释，也可显式写 0x 前缀。"));
    m_processMemoryEvidenceEndEdit = scopeEndEdit;
    scopeForm->addField(QStringLiteral("结束地址"), scopeEndEdit,
        QStringLiteral("采样终点，无前缀按十六进制，留空到最高地址结束"));

    // 最大行数：取值范围与默认值保持原样。
    m_processMemoryEvidenceMaxRowsSpin = new QSpinBox(scopeForm);
    m_processMemoryEvidenceMaxRowsSpin->setRange(32, 8192);
    m_processMemoryEvidenceMaxRowsSpin->setValue(512);
    m_processMemoryEvidenceMaxRowsSpin->setToolTip(QStringLiteral("最多检查多少页，每页占一行；到上限就停止，未分配的区域不计入"));
    scopeForm->addField(QStringLiteral("最大行数"), m_processMemoryEvidenceMaxRowsSpin,
        QStringLiteral("单次最多采样的页数，达到后停止"));

    // 仅映像区域：采集阶段就跳过私有与映射区域；addWideField 会把复选框移入表单。
    scopeForm->addWideField(m_processMemoryEvidenceImageOnlyCheck,
        QStringLiteral("只采集 exe/dll 映像区域，跳过私有与映射区域"));
    workspace->parameters()->addWidget(scopeGroup);

    // 结果文本过滤：与判定筛选标签一样只改变当前表格显示，不重新采集。
    m_processMemoryEvidenceFilterEdit = new QLineEdit(m_tabProcessMemoryEvidence);
    m_processMemoryEvidenceFilterEdit->setClearButtonEnabled(true);
    m_processMemoryEvidenceFilterEdit->setPlaceholderText(QStringLiteral("过滤映射文件 / 风险文本"));
    m_processMemoryEvidenceFilterEdit->setToolTip(QStringLiteral("按映射文件路径、风险描述或证据说明实时过滤已采样的行"));
    m_processMemoryEvidenceFilterEdit->setStyleSheet(buildBlueInputStyle());
    ks::ui::StyleSearchField(m_processMemoryEvidenceFilterEdit);
    // 文本过滤框加入结果区顶部的判定筛选行并占据剩余宽度（判定筛选标签稍后插在它前面）。
    verdictFilterRow->addWidget(m_processMemoryEvidenceFilterEdit, 1);
    ks::ui::NormalizeToolbarRow(verdictFilterRow);

    QSplitter* splitter = new QSplitter(Qt::Vertical, m_tabProcessMemoryEvidence);
    workspace->results()->addWidget(splitter, 1);

    m_processMemoryEvidenceTable = new MemoryTableView(splitter);
    // 逐页引导目标：“进程内存证据”页的证据表。
    m_processMemoryEvidenceTable->setProperty("ks_tour_target", QStringLiteral("ks_memory_process_evidence_table"));
    // 进程页级证据可重复采样，保留独立现场对比。
    ks::ui::SetTableActionBarMode(m_processMemoryEvidenceTable, ks::ui::TableActionBarMode::Full);
    m_processMemoryEvidenceTable->setHorizontalHeaderLabels(QStringList{
        QStringLiteral("虚拟地址"),
        QStringLiteral("区域基址"),
        QStringLiteral("区域大小"),
        QStringLiteral("保护"),
        QStringLiteral("状态"),
        QStringLiteral("类型"),
        QStringLiteral("有效"),
        QStringLiteral("共享"),
        QStringLiteral("锁定"),
        QStringLiteral("大页"),
        QStringLiteral("坏页"),
        QStringLiteral("共享计数"),
        QStringLiteral("NUMA 节点"),
        QStringLiteral("Win32Prot"),
        QStringLiteral("映射文件"),
        QStringLiteral("风险"),
        QStringLiteral("判定")
    });
    m_processMemoryEvidenceTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_processMemoryEvidenceTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_processMemoryEvidenceTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_processMemoryEvidenceTable->setAlternatingRowColors(true);
    m_processMemoryEvidenceTable->setSortingEnabled(true);
    m_processMemoryEvidenceTable->verticalHeader()->setVisible(false);
    m_processMemoryEvidenceTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_processMemoryEvidenceTable->horizontalHeader()->setSectionResizeMode(evidenceColumnIndex(ProcessMemoryEvidenceColumn::MappedFile), QHeaderView::Stretch);
    installEvidenceCopyMenu(m_processMemoryEvidenceTable);
    // 十六列表格必须给收列入口，否则用户只能靠横向滚动条找自己关心的列。
    installEvidenceColumnMenu(m_processMemoryEvidenceTable);
    splitter->addWidget(m_processMemoryEvidenceTable);
    ks::ui::SetTableColumnAutoFitEnabled(m_processMemoryEvidenceTable, false);
    ks::ui::SetTableRowFilterBusinessOwnership(m_processMemoryEvidenceTable, ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
    initializeCoreProjection(CoreKind::ProcessEvidence);

    m_processMemoryEvidenceDetailEditor = new ks::ui::StructuredFieldView(splitter);
    m_processMemoryEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("请选择一条进程内存证据记录查看详情。")));
    splitter->addWidget(m_processMemoryEvidenceDetailEditor);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_processMemoryEvidenceTable,
        m_processMemoryEvidenceDetailEditor,
        m_tabProcessMemoryEvidence);
    // 自适应详情：条件满足时证据详情显示在主窗口右侧面板（标题“详情 · 进程内存证据”），否则仍在下方折叠。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_processMemoryEvidenceDetailEditor,
        QStringLiteral("memory.process_evidence"),
        QStringLiteral("进程内存证据"));
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    // 判定骨架：判定列移到虚拟地址右侧，筛选标签放在结果区顶部，说明条与摘要行追加在结果区底部。
    ksword::memory_dock::EvidenceVerdictPanel::initialize(
        *this,
        ksword::memory_dock::EvidencePage::ProcessEvidence,
        m_tabProcessMemoryEvidence,
        m_processMemoryEvidenceTable,
        evidenceColumnIndex(ProcessMemoryEvidenceColumn::Verdict),
        verdictFilterRow,
        0,
        workspace->results());

    workspace->finish();
    m_tabWidget->addTab(m_tabProcessMemoryEvidence, QStringLiteral("进程内存证据"));
}

void MemoryDock::refreshProcessMemoryEvidenceAsync()
{
    // 输入：无，由刷新按钮或 tab 路由触发。
    // 处理：基于当前附加进程的地址范围采集 VirtualQueryEx / QueryWorkingSetEx 证据。
    // 返回：无。
    if (m_processMemoryEvidenceRefreshInProgress.exchange(true))
    {
        return;
    }

    // 抢到采集权后立刻锁住刷新按钮并让摘要行进入“采集中”：采集要遍历整个用户态地址空间，
    // 没有反馈时用户会以为界面卡死并连点，重复排队后续刷新。
    if (m_processMemoryEvidenceRefreshButton != nullptr)
    {
        m_processMemoryEvidenceRefreshButton->setEnabled(false);
    }
    ksword::memory_dock::EvidenceVerdictPanel::beginCollecting(*this, ksword::memory_dock::EvidencePage::ProcessEvidence);

    if (m_attachedProcessHandle == nullptr || m_attachedPid == 0U)
    {
        m_processMemoryEvidenceRefreshInProgress.store(false);
        // 提前失败也要把按钮解锁，否则未附加进程时刷新按钮会永久灰掉。
        if (m_processMemoryEvidenceRefreshButton != nullptr)
        {
            m_processMemoryEvidenceRefreshButton->setEnabled(true);
        }
        // 未附加进程不算失败：摘要行回到“请先附加进程”。
        ksword::memory_dock::EvidenceVerdictPanel::reset(*this, ksword::memory_dock::EvidencePage::ProcessEvidence);
        return;
    }

    std::uint32_t duplicateError = ERROR_SUCCESS;
    const std::shared_ptr<void> processHandleLease =
        duplicateAttachedProcessHandleForWorker(&duplicateError);
    if (!processHandleLease)
    {
        m_processMemoryEvidenceRefreshInProgress.store(false);
        if (m_processMemoryEvidenceRefreshButton != nullptr)
        {
            m_processMemoryEvidenceRefreshButton->setEnabled(true);
        }
        // 没有发起采集：表格仍是上一次的结果（计数保留），摘要行写明句柄复制失败与错误码。
        ksword::memory_dock::EvidenceVerdictPanel::commitFailure(
            *this,
            ksword::memory_dock::EvidencePage::ProcessEvidence,
            QStringLiteral("复制进程句柄失败（Win32=%1）。"),
            QStringList{ QString::number(duplicateError) },
            true);
        return;
    }

    // 起止地址由共享数值输入框解析：留空或内容无效时 value() 返回 0，
    // 与原来“解析失败保持 0”一致，0 表示使用进程地址空间的最低/最高边界。
    std::uint64_t startAddress = 0ULL; // startAddress：采样起点，0 表示从最低地址开始。
    std::uint64_t endAddress = 0ULL;   // endAddress：采样终点，0 表示到最高地址结束。
    // scopeStartEdit / scopeEndEdit：成员按 QLineEdit 保存，这里转换回实际的数值输入框。
    const auto* scopeStartEdit = qobject_cast<const ks::ui::NumericValueEdit*>(m_processMemoryEvidenceStartEdit);
    const auto* scopeEndEdit = qobject_cast<const ks::ui::NumericValueEdit*>(m_processMemoryEvidenceEndEdit);
    if (scopeStartEdit != nullptr)
    {
        startAddress = scopeStartEdit->value();
    }
    if (scopeEndEdit != nullptr)
    {
        endAddress = scopeEndEdit->value();
    }

    const std::uint32_t maxRows = m_processMemoryEvidenceMaxRowsSpin != nullptr
        ? static_cast<std::uint32_t>(m_processMemoryEvidenceMaxRowsSpin->value())
        : 512U;
    const bool imageOnly = m_processMemoryEvidenceImageOnlyCheck != nullptr && m_processMemoryEvidenceImageOnlyCheck->isChecked();

    // 页内进度行：校验与句柄复制都已通过、即将启动采集线程，显示忙碌滑块与用时。
    if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(this, processMemoryEvidenceProgressKey()))
    {
        strip->start(QStringLiteral("正在采集进程内存证据"));
    }

    const std::uint64_t ticket = m_processMemoryEvidenceRefreshTicket.fetch_add(1U) + 1U;
    const std::uint64_t attachmentGeneration = m_processAttachmentGeneration.load();
    const QPointer<MemoryDock> guardThis(this);

    std::thread([guardThis,
                 processHandleLease,
                 ticket,
                 attachmentGeneration,
                 startAddress,
                 endAddress,
                 maxRows,
                 imageOnly]() {
        const HANDLE workerProcessHandle = static_cast<HANDLE>(processHandleLease.get());
        // walkStart：采集开始时刻，用于摘要行的“用时”。
        const auto walkStart = std::chrono::steady_clock::now();
        // partialFacts：采集范围与中途停止的事实（行数上限、VirtualQueryEx 失败、工作集查询失败）。
        ksword::memory_dock::EvidencePartialFacts partialFacts;
        partialFacts.maxRows = maxRows;
        partialFacts.imageOnly = imageOnly;
        std::vector<ProcessMemoryEvidenceEntry> entries;
        SYSTEM_INFO systemInfo{};
        ::GetSystemInfo(&systemInfo);
        const std::uint64_t pageSize = static_cast<std::uint64_t>(systemInfo.dwPageSize);
        const std::uint64_t minAddress = reinterpret_cast<std::uintptr_t>(systemInfo.lpMinimumApplicationAddress);
        const std::uint64_t maxAddress = reinterpret_cast<std::uintptr_t>(systemInfo.lpMaximumApplicationAddress);
        std::uint64_t currentAddress = startAddress != 0ULL ? startAddress : minAddress;
        const std::uint64_t stopAddress = endAddress != 0ULL ? endAddress : maxAddress;
        if (pageSize != 0ULL)
        {
            currentAddress = (currentAddress / pageSize) * pageSize;
        }

        // limitReached：行数到达上限时，范围内是否还有没检查的已占用页。
        bool limitReached = false;
        // firstUncheckedAddress：因上限停止时，第一个没有检查的地址，供用户续扫。
        std::uint64_t firstUncheckedAddress = 0ULL;

        while (currentAddress < stopAddress && !limitReached)
        {
            MEMORY_BASIC_INFORMATION mbi{};
            if (::VirtualQueryEx(
                    workerProcessHandle,
                    reinterpret_cast<LPCVOID>(static_cast<std::uintptr_t>(currentAddress)),
                    &mbi,
                    sizeof(mbi)) != sizeof(mbi))
            {
                // 范围中途查询失败：记下地址与错误码，摘要行写明之后的地址没有采样。
                partialFacts.walkStoppedEarly = true;
                partialFacts.walkStopAddress = currentAddress;
                partialFacts.walkStopError = static_cast<std::uint32_t>(::GetLastError());
                break;
            }

            const std::uint64_t regionBase = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
            const std::uint64_t regionSize = static_cast<std::uint64_t>(mbi.RegionSize);
            const bool regionIsImage = mbi.Type == MEM_IMAGE;
            // 未分配区域没有可供检查的页，整段跳过，把行数上限留给进程实际占用的地址。
            const bool regionIsFree = mbi.State == MEM_FREE;
            if (regionIsFree || (imageOnly && !regionIsImage))
            {
                const std::uint64_t nextAddress = regionBase + regionSize;
                if (nextAddress <= currentAddress)
                {
                    break;
                }
                currentAddress = nextAddress;
                continue;
            }

            const std::uint64_t pageCount = pageSize == 0ULL ? 1ULL : std::max<std::uint64_t>(1ULL, regionSize / pageSize);
            for (std::uint64_t pageIndex = 0; pageIndex < pageCount; ++pageIndex)
            {
                const std::uint64_t va = regionBase + (pageIndex * pageSize);
                if (va >= stopAddress)
                {
                    break;
                }
                // 还有页要检查但行数已满：记下停止位置，由页底摘要行告诉用户后面没有检查。
                if (entries.size() >= maxRows)
                {
                    limitReached = true;
                    firstUncheckedAddress = va;
                    break;
                }

                PSAPI_WORKING_SET_EX_INFORMATION wsInfo{};
                wsInfo.VirtualAddress = reinterpret_cast<PVOID>(static_cast<std::uintptr_t>(va));
                const BOOL queryOk = ::QueryWorkingSetEx(
                    workerProcessHandle,
                    &wsInfo,
                    static_cast<DWORD>(sizeof(wsInfo)));

                ProcessMemoryEvidenceEntry entry{};
                entry.virtualAddress = va;
                entry.regionBaseAddress = regionBase;
                entry.regionSize = regionSize;
                entry.protect = static_cast<std::uint32_t>(mbi.Protect);
                entry.state = static_cast<std::uint32_t>(mbi.State);
                entry.type = static_cast<std::uint32_t>(mbi.Type);
                entry.mappedFilePath = (mbi.Type == MEM_IMAGE || mbi.Type == MEM_MAPPED) ? QStringLiteral("") : QString();

                // workingSetOk：区分“页未驻留”与“工作集查询失败”，后者判为无法检查并计入不完整原因。
                entry.workingSetOk = queryOk != FALSE;
                if (queryOk == FALSE)
                {
                    ++partialFacts.workingSetFailures;
                }
                if (queryOk != FALSE)
                {
                    entry.valid = wsInfo.VirtualAttributes.Valid != 0;
                    entry.shared = wsInfo.VirtualAttributes.Shared != 0;
                    entry.locked = wsInfo.VirtualAttributes.Locked != 0;
                    entry.largePage = wsInfo.VirtualAttributes.LargePage != 0;
                    entry.bad = wsInfo.VirtualAttributes.Bad != 0;
                    entry.shareCount = static_cast<std::uint32_t>(wsInfo.VirtualAttributes.ShareCount);
                    entry.win32Protection = static_cast<std::uint32_t>(wsInfo.VirtualAttributes.Win32Protection);
                    entry.node = static_cast<std::uint32_t>(wsInfo.VirtualAttributes.Node);
                }

                entry.riskText = buildRiskText(entry.protect, entry.state, entry.type, entry.valid, entry.largePage, entry.bad);
                entry.detailText = QStringLiteral("VirtualQueryEx + QueryWorkingSetEx 只读证据");
                entries.push_back(std::move(entry));
            }

            const std::uint64_t nextAddress = regionBase + regionSize;
            if (nextAddress <= currentAddress)
            {
                break;
            }
            currentAddress = nextAddress;
        }

        // rowCapReached：行数到上限时，范围内还有已占用的页没有采样；后面只剩未分配区域时不算。
        partialFacts.rowCapReached = limitReached;
        partialFacts.rowCapAddress = firstUncheckedAddress;
        partialFacts.entryCount = entries.size();
        // walkElapsedMs：本次地址空间遍历耗时（毫秒），写进摘要行的用时。
        const qint64 walkElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - walkStart).count();

        // verdictTally：判定计数在采集线程按整份结果算好（纯函数），与文字搜索无关。
        ksword::memory_dock::EvidenceVerdictTally verdictTally =
            ksword::memory_dock::MakeEvidenceVerdictTally(ksword::memory_dock::EvidencePage::ProcessEvidence);
        for (const ProcessMemoryEvidenceEntry& sampledEntry : entries)
        {
            ksword::memory_dock::AccumulateProcessEvidenceTally(verdictTally, evidenceFactsOf(sampledEntry));
        }

        const auto entriesSnapshot = ks::memory_detail::ValueStorage<std::vector<ProcessMemoryEvidenceEntry>>(std::move(entries));
        QMetaObject::invokeMethod(
            qApp,
            [guardThis, ticket, attachmentGeneration, entriesSnapshot, verdictTally, partialFacts, walkElapsedMs]() {
                if (guardThis == nullptr || ticket != guardThis->m_processMemoryEvidenceRefreshTicket.load() || attachmentGeneration != guardThis->m_processAttachmentGeneration.load()) return;
                auto commitSnapshot = [guardThis, ticket, attachmentGeneration, entriesSnapshot, verdictTally, partialFacts, walkElapsedMs]() mutable
                {
                    if (guardThis == nullptr ||
                        ticket != guardThis->m_processMemoryEvidenceRefreshTicket.load() ||
                        attachmentGeneration != guardThis->m_processAttachmentGeneration.load())
                    {
                        return;
                    }

                    guardThis->m_processMemoryEvidenceRefreshInProgress.store(false);
                    if (guardThis->m_processMemoryEvidenceRefreshButton != nullptr)
                    {
                        guardThis->m_processMemoryEvidenceRefreshButton->setEnabled(true);
                    }
                    // 本轮票据仍有效时才走到这里：收起本轮进度行（过期结果在上方已被丢弃，
                    // 那种情况下分离进程时已经收起过）。
                    if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(
                            guardThis.data(), processMemoryEvidenceProgressKey()))
                    {
                        strip->finish();
                    }

                    guardThis->m_processMemoryEvidenceCache = entriesSnapshot;
                    // 第一次 VirtualQueryEx 就失败、一页都没采到：摘要行写失败原因；其余写本次结果与不完整原因。
                    if (entriesSnapshot->empty() && partialFacts.walkStoppedEarly)
                    {
                        ksword::memory_dock::EvidenceVerdictPanel::commitFailure(
                            *guardThis,
                            ksword::memory_dock::EvidencePage::ProcessEvidence,
                            QStringLiteral("VirtualQueryEx 未返回有效区域。"),
                            QStringList(),
                            false);
                    }
                    else
                    {
                        ksword::memory_dock::EvidenceVerdictPanel::commitResult(
                            *guardThis,
                            ksword::memory_dock::EvidencePage::ProcessEvidence,
                            verdictTally,
                            walkElapsedMs,
                            partialFacts);
                    }
                    guardThis->rebuildProcessMemoryEvidenceTable();
                    guardThis->showProcessMemoryEvidenceDetailByCurrentRow();
                };

                if (ks::ui::DeferItemViewUiCommitIfContextMenuOpen(
                    guardThis.data(),
                    QStringLiteral("memory-process-evidence-snapshot"),
                    { guardThis->m_processMemoryEvidenceTable },
                    commitSnapshot))
                {
                    return;
                }
                commitSnapshot();
            },
            Qt::QueuedConnection);
    }).detach();
}

void MemoryDock::rebuildProcessMemoryEvidenceTable()
{
    requestCoreProjection(CoreKind::ProcessEvidence, true);
}

void MemoryDock::showProcessMemoryEvidenceDetailByCurrentRow()
{
    if (!m_processMemoryEvidenceTable || !m_processMemoryEvidenceTable->isVisible() || !coreProjectionIsCurrent(CoreKind::ProcessEvidence)) { return; }
    // 输入：无，读取当前表格选中行。
    // 处理：从缓存中展开当前证据记录到详情编辑器。
    // 返回：无。
    if (m_processMemoryEvidenceDetailEditor == nullptr || m_processMemoryEvidenceTable == nullptr)
    {
        return;
    }

    const int row = m_processMemoryEvidenceTable->currentRow();
    if (row < 0 || row >= m_processMemoryEvidenceTable->rowCount())
    {
        m_processMemoryEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("请选择一条进程内存证据记录查看详情。")));
        return;
    }

    const QModelIndex addressItem = m_processMemoryEvidenceTable->model()->index(row, evidenceColumnIndex(ProcessMemoryEvidenceColumn::VirtualAddress));
    if (!addressItem.isValid())
    {
        m_processMemoryEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("当前记录的缓存已失效，请刷新后重试。")));
        return;
    }
    const QString diagnosticText = addressItem.data(Qt::UserRole + 2).toString();
    if (!diagnosticText.isEmpty())
    {
        m_processMemoryEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("进程内存证据诊断\n%1").arg(diagnosticText)));
        return;
    }

    bool ok = false;
    const qulonglong addressValue = addressItem.data(Qt::UserRole).toULongLong(&ok);
    if (!ok)
    {
        m_processMemoryEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("当前记录的缓存已失效，请刷新后重试。")));
        return;
    }

    const auto sourceIndex = addressItem.data(ks::memory_detail::CoreSourceIndexRole).toULongLong();
    if (sourceIndex < m_processMemoryEvidenceCache->size()) {
        const auto& entry = (*m_processMemoryEvidenceCache)[static_cast<std::size_t>(sourceIndex)];
        if (entry.virtualAddress == static_cast<std::uint64_t>(addressValue)) {
            m_processMemoryEvidenceDetailEditor->setDocument(buildDetailDocument(entry));
            return;
        }
    }
    m_processMemoryEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("当前记录的缓存已失效，请刷新后重试。")));
}

void MemoryDock::captureProcessEvidenceProjection(CoreProjectionData& data) const
{
    const auto source = m_processMemoryEvidenceCache;
    data.extraSource = source; data.extraCount = source->size();
    data.filter = m_processMemoryEvidenceFilterEdit ? m_processMemoryEvidenceFilterEdit->text().trimmed() : QString();
    // verdictFilter：判定筛选 id（默认“风险项”，与旧勾选同一批行）；后台投影按它叠加筛选，换标签会重新投影。
    data.verdictFilter = ksword::memory_dock::EvidenceVerdictPanel::currentFilterId(*this, ksword::memory_dock::EvidencePage::ProcessEvidence);
    data.extraDiagnostic = source->empty() ? QStringLiteral("进程内存证据当前没有缓存行；请先附加进程并刷新，或检查采样范围。") : ksword::memory_dock::EvidenceFilterHidAllSourceText().arg(source->size());
    data.extraMatches = [source, filter = data.filter, verdictFilter = data.verdictFilter](std::size_t row) {
        // 后台投影线程：先用纯函数判断判定筛选，再叠加文本过滤（说明、映射文件、风险文字）。
        const auto& entry = (*source)[row];
        if (!ksword::memory_dock::ProcessEvidenceMatchesFilter(evidenceFactsOf(entry), verdictFilter))
        {
            return false;
        }
        return filter.isEmpty()
            || entry.detailText.contains(filter, Qt::CaseInsensitive)
            || entry.mappedFilePath.contains(filter, Qt::CaseInsensitive)
            || entry.riskText.contains(filter, Qt::CaseInsensitive);
    };
    data.extraKey = [source](std::size_t row) { const auto& entry = (*source)[row]; return QString::number(entry.virtualAddress); };
    data.extraCell = [source, language = data.language, diagnostic = data.extraDiagnostic](std::size_t row, int column, int role) -> QVariant {
        if (row == SIZE_MAX) {
            if (role == Qt::UserRole + 2) { return diagnostic; }
            if (role != Qt::DisplayRole && role != Qt::ToolTipRole) { return {}; }
            const auto columns = QStringList{QStringLiteral("<无进程内存证据>"),QStringLiteral("N/A"),QStringLiteral("N/A"),QStringLiteral("N/A"),QStringLiteral("N/A"),QStringLiteral("诊断"),QStringLiteral("-"),QStringLiteral("-"),QStringLiteral("-"),QStringLiteral("-"),QStringLiteral("-"),QStringLiteral("0"),QStringLiteral("-"),QStringLiteral("N/A"),QStringLiteral("N/A"),diagnostic,QStringLiteral("N/A")};
            return column >= 0 && column < columns.size() ? QVariant(language.sourceText(columns[column])) : QVariant();
        }
        const auto& entry = (*source)[row];
        if (role == Qt::UserRole + 1 && column == 0) { return QVariant::fromValue<qulonglong>(row); }
        if (role == Qt::UserRole && column == 0) { return QVariant::fromValue<qulonglong>(entry.virtualAddress); }
        // verdictKind/verdictLevel：按保护、状态、类型与工作集结果即时算出的判定（纯函数）；后台投影线程只会取 NumericSortRole。
        const auto verdictKind = ksword::memory_dock::ClassifyProcessEvidencePage(evidenceFactsOf(entry));
        const ks::ui::VerdictLevel verdictLevel = ksword::memory_dock::ProcessEvidenceVerdictLevel(verdictKind);
        // 整行淡底色：绘制时按当前主题取色，换主题后重绘即跟随。
        if (role == Qt::BackgroundRole)
        {
            return ks::ui::VerdictRowRoleData(verdictLevel, Qt::BackgroundRole);
        }
        if (column == evidenceColumnIndex(ProcessMemoryEvidenceColumn::Verdict))
        {
            // 判定列：等级角色给着色委托，排序键给后台投影，文字按投影时的语言快照翻译。
            if (role == ks::ui::kVerdictLevelRole || role == ks::ui::kVerdictSortRole)
            {
                return ks::ui::VerdictRowRoleData(verdictLevel, role);
            }
            if (role == ks::ui::NumericSortRole)
            {
                return QVariant::fromValue<qulonglong>(ksword::memory_dock::ProcessEvidenceVerdictSortKey(verdictKind));
            }
            if (role == Qt::DisplayRole || role == Qt::ToolTipRole)
            {
                return QVariant(language.sourceText(ksword::memory_dock::ProcessEvidenceVerdictSourceText(verdictKind)));
            }
            return {};
        }
        const bool numeric = role == ks::ui::NumericSortRole;
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole && !numeric) { return {}; }
        switch (column) {
        case 0: return numeric ? QVariant::fromValue<qulonglong>(entry.virtualAddress) : QVariant(language.sourceText(hex64(entry.virtualAddress)));
        case 1: return numeric ? QVariant::fromValue<qulonglong>(entry.regionBaseAddress) : QVariant(language.sourceText(hex64(entry.regionBaseAddress)));
        case 2: return numeric ? QVariant::fromValue<qulonglong>(entry.regionSize) : QVariant(language.sourceText(hex64(entry.regionSize)));
        case 3: return QVariant(language.sourceText(protectText(entry.protect)));
        case 4: return QVariant(language.sourceText(stateText(entry.state)));
        case 5: return QVariant(language.sourceText(typeText(entry.type)));
        case 6: return QVariant(language.sourceText(entry.valid ? QStringLiteral("Yes") : QStringLiteral("No")));
        case 7: return QVariant(language.sourceText(entry.shared ? QStringLiteral("Yes") : QStringLiteral("No")));
        case 8: return QVariant(language.sourceText(entry.locked ? QStringLiteral("Yes") : QStringLiteral("No")));
        case 9: return QVariant(language.sourceText(entry.largePage ? QStringLiteral("Yes") : QStringLiteral("No")));
        case 10: return QVariant(language.sourceText(entry.bad ? QStringLiteral("Yes") : QStringLiteral("No")));
        case 11: return numeric ? QVariant::fromValue<qulonglong>(entry.shareCount) : QVariant(language.sourceText(QString::number(entry.shareCount)));
        case 12: return numeric ? QVariant::fromValue<qulonglong>(entry.node) : QVariant(language.sourceText(QString::number(entry.node)));
        case 13: return numeric ? QVariant::fromValue<qulonglong>(entry.win32Protection) : QVariant(language.sourceText(QStringLiteral("0x%1").arg(entry.win32Protection, 8, 16, QChar('0')).toUpper()));
        case 14: return QVariant(language.sourceText(entry.mappedFilePath.isEmpty() ? QStringLiteral("—") : entry.mappedFilePath));
        case 15: return QVariant(language.sourceText(entry.riskText));
        default: return {};
        }
    };
}
