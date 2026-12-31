#include "../UI/AsyncOperation.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/TableContextMenu.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/PrimaryPageStyle.h"
#include "DriverDock.Internal.h"
#include "DriverDock.ProgressStrip.h"
#include "../UI/IntegrityRiskPresentation.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/TableColumnAutoFit.h"
#include "../UI/DetailLayoutRegistry.h"

#include <system_error>
#include <QPointer>
#include <QRunnable>

using namespace ksword::driver_dock_internal;

namespace
{
    bool samePiDdbIdentity(const ksword::ark::PiDdbEntry& first,
        const ksword::ark::PiDdbEntry& second)
    {
        return first.entryAddress == second.entryAddress &&
            first.timeDateStamp == second.timeDateStamp &&
            first.loadStatus == second.loadStatus && first.driverName == second.driverName;
    }


    enum class IntegrityColumn : int
    {
        Class = 0,
        Object,
        Target,
        Owner,
        Cpu,
        Risk,
        Confidence,
        Detail,
        Count
    };

    int integrityColumnIndex(const IntegrityColumn column)
    {
        // 输入：完整性表列枚举。
        // 处理：转换为 QTableWidget 列号。
        // 返回：列索引。
        return static_cast<int>(column);
    }

    QString hex64(const std::uint64_t value)
    {
        // 输入：64 位地址或掩码。
        // 处理：格式化为固定宽度十六进制。
        // 返回：0x 前缀大写文本。
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(value), 16, 16, QChar('0'))
            .toUpper();
    }

    // classText / riskText 已收口到 UI/IntegrityRiskPresentation：本页不再自带一份，
    // 否则新增风险位（IDT 四位、HIDDEN_HOOK 等）没补进这里时，风险单元格会显示为空。
    using ks::ui::integrity::classText;
    using ks::ui::integrity::riskText;

    QString entryStatusText(const std::uint32_t statusValue)
    {
        // 输入：单条完整性证据的 entryStatus。
        // 处理：把常见协议状态映射为人可读文字，未知值保留数字。
        // 返回：表格摘要使用的短状态。
        switch (statusValue)
        {
        case KSWORD_ARK_DRIVER_INTEGRITY_STATUS_OK: return QStringLiteral("OK");
        case KSWORD_ARK_DRIVER_INTEGRITY_STATUS_PARTIAL: return QStringLiteral("Partial");
        case KSWORD_ARK_DRIVER_INTEGRITY_STATUS_NOT_FOUND: return QStringLiteral("NotFound");
        case KSWORD_ARK_DRIVER_INTEGRITY_STATUS_BUFFER_TOO_SMALL: return QStringLiteral("BufferTooSmall");
        case KSWORD_ARK_DRIVER_INTEGRITY_STATUS_QUERY_FAILED: return QStringLiteral("QueryFailed");
        case KSWORD_ARK_DRIVER_INTEGRITY_STATUS_UNAVAILABLE: return QStringLiteral("Unavailable");
        default: return QStringLiteral("Status(%1)").arg(statusValue);
        }
    }

    QString integritySourceText(const std::uint32_t sourceMask)
    {
        // 输入：KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_* 位集合。
        // 处理：转换为来源摘要，帮助阅读最后一列而不是只看十六进制掩码。
        // 返回：来源文本。
        if (sourceMask == 0U)
        {
            return driverText("driver.integrity.source.none", QStringLiteral("无来源"));
        }

        QStringList parts;
        if (sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_SYSTEM_MODULE) parts << QStringLiteral("SystemModule");
        if (sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_AUXKLIB) parts << QStringLiteral("AuxKlib");
        if (sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_PS_LOADED_MODULES) parts << QStringLiteral("PsLoadedModules");
        if (sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_DRIVER_OBJECT) parts << QStringLiteral("DriverObject");
        if (sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_DRIVER_SECTION) parts << QStringLiteral("DriverSection");
        if (sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_SERVICE_REGISTRY) parts << QStringLiteral("ServiceRegistry");
        if (sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_CPU_REGISTER) parts << QStringLiteral("CPU");
        if (sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_IDT) parts << QStringLiteral("IDT");
        if (sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_GDT) parts << QStringLiteral("GDT");
        if (sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_MSR) parts << QStringLiteral("MSR");
        if (sourceMask & KSWORD_ARK_DRIVER_INTEGRITY_SOURCE_DYNDATA) parts << QStringLiteral("DynData");
        return parts.join(QStringLiteral(" | "));
    }

    class NumericItem final : public QTableWidgetItem
    {
    public:
        NumericItem(const QString& text, const qulonglong value)
            : QTableWidgetItem(text)
        {
            // 输入：显示文本和排序数值。
            // 处理：UserRole 保存数值。
            // 返回：构造函数无返回。
            setData(Qt::UserRole, QVariant::fromValue<qulonglong>(value));
            setTextAlignment(Qt::AlignVCenter | Qt::AlignLeft);
        }

        bool operator<(const QTableWidgetItem& other) const override
        {
            // 输入：另一 item。
            // 处理：优先按 UserRole 数值排序。
            // 返回：排序比较结果。
            bool leftOk = false;
            bool rightOk = false;
            const qulonglong leftValue = data(Qt::UserRole).toULongLong(&leftOk);
            const qulonglong rightValue = other.data(Qt::UserRole).toULongLong(&rightOk);
            if (leftOk && rightOk)
            {
                return leftValue < rightValue;
            }
            return QTableWidgetItem::operator<(other);
        }
    };

    QTableWidgetItem* textItem(const QString& value)
    {
        // 输入：展示文本。
        // 处理：创建只读 item。
        // 返回：交给表格接管生命周期。
        QTableWidgetItem* item = new QTableWidgetItem(value);
        item->setTextAlignment(Qt::AlignVCenter | Qt::AlignLeft);
        return item;
    }

    QString tableCellText(QTableWidget* table, const int rowIndex, const int columnIndex)
    {
        // 输入：目标表格、行号和列号。
        // 处理：安全读取单元格文本，空 item 归一化为空字符串。
        // 返回：可用于 TSV 或详情展示的文本。
        if (table == nullptr)
        {
            return QString();
        }
        QTableWidgetItem* item = table->item(rowIndex, columnIndex);
        return item != nullptr ? item->text() : QString();
    }

    QString escapeTsvCell(QString value)
    {
        // 输入：单元格原始文本。
        // 处理：把换行和 Tab 规整为空格，避免复制后破坏列结构。
        // 返回：TSV 安全文本。
        value.replace(QLatin1Char('\t'), QLatin1Char(' '));
        value.replace(QLatin1Char('\r'), QLatin1Char(' '));
        value.replace(QLatin1Char('\n'), QLatin1Char(' '));
        return value.trimmed();
    }

    void copyIntegrityTableCurrentRow(QTableWidget* table)
    {
        // copyIntegrityTableCurrentRow：
        // - 输入：完整性证据表；
        // - 处理：复制当前行 TSV；
        // - 返回：无，不执行修复、卸载或清理动作。
        if (table == nullptr || QGuiApplication::clipboard() == nullptr)
        {
            return;
        }

        const int currentRow = table->currentRow();
        if (currentRow < 0)
        {
            return;
        }

        QStringList cells;
        for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
        {
            cells << escapeTsvCell(tableCellText(table, currentRow, columnIndex));
        }
        QGuiApplication::clipboard()->setText(cells.join(QLatin1Char('\t')));
    }

    void installIntegrityTableCopyMenu(QTableWidget* table)
    {
        // installIntegrityTableCopyMenu：
        // - 输入：完整性证据表；
        // - 处理：安装复制当前行菜单；
        // - 返回：无，仅做 UI/剪贴板操作。
        if (table == nullptr)
        {
            return;
        }

        table->setContextMenuPolicy(Qt::CustomContextMenu);
        QObject::connect(table, &QTableWidget::customContextMenuRequested, table, [table](const QPoint& localPosition) {
            const QModelIndex clickedIndex = table->indexAt(localPosition);
            if (clickedIndex.isValid())
            {
                table->setCurrentCell(clickedIndex.row(), clickedIndex.column());
            }

            QMenu contextMenu(table);
            contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());
            QAction* copyRowAction = contextMenu.addAction(
                QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
                driverText("driver.menu.copy_row", QStringLiteral("复制当前行")));
            // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
            ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
            copyRowAction->setEnabled(table->currentRow() >= 0);
            if (contextMenu.exec(table->viewport()->mapToGlobal(localPosition)) == copyRowAction)
            {
                copyIntegrityTableCurrentRow(table);
            }
        });
    }

    QTableWidgetItem* numericItem(const QString& text, const qulonglong value)
    {
        // 输入：展示文本和排序数值。
        // 处理：创建 NumericItem。
        // 返回：交给表格接管生命周期。
        return new NumericItem(text, value);
    }

    ks::ui::FieldDocument detailText(const ksword::ark::DriverIntegrityEvidenceEntry& row)
    {
        // 输入：完整性证据行。
        // 处理：展开所有关键字段。
        // 返回：详情文本。
        ks::ui::FieldDocument text;
        text.note(QStringLiteral("驱动完整性证据详情"));
        text.field(QStringLiteral("Class"), QStringLiteral("%1 (%2)").arg(QStringLiteral("%1").arg(classText(row.evidenceClass))).arg(QStringLiteral("%1").arg(row.evidenceClass)));
        text.field(QStringLiteral("RiskFlags"), QStringLiteral("%1 (0x%2)").arg(QStringLiteral("%1").arg(riskText(row.riskFlags))).arg(QStringLiteral("%1").arg(row.riskFlags, 8, 16, QChar('0'))));
        text.field(QStringLiteral("SourceMask"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(row.sourceMask, 8, 16, QChar('0'))));
        text.field(QStringLiteral("EntryStatus"), QStringLiteral("%1").arg(row.entryStatus));
        text.field(QStringLiteral("StatusFlags"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(row.statusFlags, 8, 16, QChar('0'))));
        text.field(QStringLiteral("FieldMask"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(row.fieldMask, 8, 16, QChar('0'))));
        text.field(QStringLiteral("RiskScore"), QStringLiteral("%1").arg(row.riskScore));
        text.field(QStringLiteral("Confidence"), QStringLiteral("%1").arg(row.confidence));
        text.field(QStringLiteral("ObjectAddress"), QStringLiteral("%1").arg(hex64(row.objectAddress)));
        text.field(QStringLiteral("TargetAddress"), QStringLiteral("%1").arg(hex64(row.targetAddress)));
        text.field(QStringLiteral("OwnerModule"), QStringLiteral("%1").arg(QString::fromStdWString(row.ownerModule)));
        text.field(QStringLiteral("OwnerModuleBase"), QStringLiteral("%1").arg(hex64(row.ownerModuleBase)));
        text.field(QStringLiteral("OwnerModuleSize"), QStringLiteral("%1").arg(row.ownerModuleSize));
        text.field(QStringLiteral("DriverObject"), QStringLiteral("%1 DriverStart: %2 DriverSize: %3").arg(QStringLiteral("%1").arg(hex64(row.driverObjectAddress))).arg(QStringLiteral("%1").arg(hex64(row.driverStart))).arg(QStringLiteral("%1").arg(hex64(row.driverSize))));
        text.field(QStringLiteral("KLDR"), QStringLiteral("entry=%1 listHead=%2 dllBase=%3 size=0x%4").arg(QStringLiteral("%1").arg(hex64(row.kldrEntryAddress))).arg(QStringLiteral("%1").arg(hex64(row.kldrListHeadAddress))).arg(QStringLiteral("%1").arg(hex64(row.kldrDllBase))).arg(QStringLiteral("%1").arg(row.kldrSizeOfImage, 8, 16, QChar('0'))));
        text.field(QStringLiteral("CPU"), QStringLiteral("group=%1 cpu=%2 vector=%3").arg(QStringLiteral("%1").arg(row.processorGroup)).arg(QStringLiteral("%1").arg(row.processorNumber)).arg(QStringLiteral("%1").arg(row.vector)));
        text.field(QStringLiteral("Detail"), QStringLiteral("%1").arg(QString::fromStdWString(row.detail)));
        return text;
    }

    QString integritySummaryText(const ksword::ark::DriverIntegrityEvidenceEntry& row)
    {
        // 输入：完整性证据行。
        // 处理：生成表格末列摘要，避免把 R0 原始 detail 直接塞入表格。
        // 返回：一行中文说明；完整原始 detail 保留在详情编辑器/弹窗。
        const QString rawDetailText = QString::fromStdWString(row.detail).trimmed();
        const QString detailSummaryText = rawDetailText.isEmpty()
            ? driverText("driver.integrity.detail.no_extra_detail", QStringLiteral("驱动未返回额外说明"))
            : rawDetailText.left(160);
        return driverText("driver.integrity.detail.summary", QStringLiteral("%1；状态=%2；来源=%3；%4"))
            .arg(riskText(row.riskFlags))
            .arg(entryStatusText(row.entryStatus))
            .arg(integritySourceText(row.sourceMask))
            .arg(detailSummaryText);
    }

    // appendEvidenceRow：
    // - 输入：证据表和单元格文本；
    // - 处理：一次性写入一行只读证据；
    // - 返回：无。
    void appendEvidenceRow(
        QTableWidget* table,
        const int rowIndex,
        const QString& evidenceText,
        const QString& objectText,
        const QString& targetText,
        const QString& riskText,
        const QString& confidenceText,
        const QString& detailTextValue)
    {
        if (table == nullptr)
        {
            return;
        }
        table->setItem(rowIndex, 0, textItem(evidenceText));
        table->setItem(rowIndex, 1, textItem(objectText));
        table->setItem(rowIndex, 2, textItem(targetText));
        table->setItem(rowIndex, 3, textItem(riskText));
        table->setItem(rowIndex, 4, textItem(confidenceText));
        table->setItem(rowIndex, 5, textItem(detailTextValue));
    }
}

void DriverDock::initializeIntegrityTab()
{
    // 输入：无，由 initializeUi 调用。
    // 处理：创建只读驱动完整性页。
    // 返回：无。
    m_integrityPage = new QWidget(m_tabWidget);
    m_integrityLayout = new QVBoxLayout(m_integrityPage);
    m_integrityLayout->setContentsMargins(4, 4, 4, 4);
    m_integrityLayout->setSpacing(6);

    QHBoxLayout* toolLayout = new QHBoxLayout();
    toolLayout->setContentsMargins(0, 0, 0, 0);
    toolLayout->setSpacing(6);

    m_integrityDriverNameEdit = new QLineEdit(m_integrityPage);
    // 逐页引导目标：完整性检查范围（驱动名）输入框。
    m_integrityDriverNameEdit->setProperty("ks_tour_target", QStringLiteral("ks_driver_integrity_target"));
    m_integrityDriverNameEdit->setPlaceholderText(
        driverText("driver.integrity.form.driver_name.placeholder", QStringLiteral("\\Driver\\Name（可选）")));
    // 模块基址用共享数值输入框：默认十六进制（0x 可省略），留空为 0 表示不限定模块；
    // 无法识别时输入框底边显示错误细线，查询时仍在状态栏给出原有提示。
    m_integrityModuleBaseEdit = new ks::ui::NumericValueEdit(m_integrityPage, 16);
    m_integrityModuleBaseEdit->setAllowEmpty(true, 0);
    m_integrityModuleBaseEdit->setPlaceholderText(
        driverText("driver.integrity.form.module_base.placeholder", QStringLiteral("十六进制基址（可选）")));
    // 基址按十六进制解析；占位文字较短，完整规则放在悬停说明里。
    m_integrityModuleBaseEdit->setToolTip(
        driverText(
            "driver.integrity.form.module_base.tooltip",
            QStringLiteral("模块基址，按十六进制解析，可以不写 0x。")));
    m_integrityModuleBaseEdit->setMaximumWidth(150);
    // 名称与基址是独立参数输入，不能继承透明工具带而失去边界。
    ks::ui::StyleStandaloneInput(m_integrityDriverNameEdit);
    ks::ui::StyleStandaloneInput(m_integrityModuleBaseEdit);

    m_integrityFillFromSelectionButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_details.svg")), QString(), m_integrityPage);
    KswordTheme::ApplyCompactIconButtonMetrics(m_integrityFillFromSelectionButton);
    // 三个独立查询动作保留实底，与同排输入区形成连续的工具栏轮廓。
    ks::ui::ApplyFlatButtonTheme(m_integrityFillFromSelectionButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    m_integrityFillFromSelectionButton->setToolTip(
        driverText(
            "driver.integrity.form.fill.tooltip",
            QStringLiteral("按最近选中的驱动服务或内核模块填入名称和基址")));

    m_integrityRefreshButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_refresh.svg")), QString(), m_integrityPage);
    // 逐页引导目标：开始完整性检查按钮。
    m_integrityRefreshButton->setProperty("ks_tour_target", QStringLiteral("ks_driver_integrity_refresh"));
    KswordTheme::ApplyCompactIconButtonMetrics(m_integrityRefreshButton);
    ks::ui::ApplyFlatButtonTheme(m_integrityRefreshButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    m_integrityRefreshButton->setToolTip(
        driverText(
            "driver.integrity.form.refresh.tooltip",
            QStringLiteral("查询 DriverObject/LDR/FastIo/CPU 完整性证据")));

    m_integrityCpuOnlyButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_threads.svg")), QString(), m_integrityPage);
    KswordTheme::ApplyCompactIconButtonMetrics(m_integrityCpuOnlyButton);
    ks::ui::ApplyFlatButtonTheme(m_integrityCpuOnlyButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    m_integrityCpuOnlyButton->setToolTip(
        driverText("driver.integrity.form.cpu_only.tooltip", QStringLiteral("仅查询 CPU entry / IDT / MSR 证据")));

    m_integrityRiskOnlyCheck = new QCheckBox(
        driverText("driver.integrity.form.risk_only", QStringLiteral("仅风险项")),
        m_integrityPage);
    m_integrityRiskOnlyCheck->setChecked(false);

    m_integrityMaxRowsSpin = new QSpinBox(m_integrityPage);
    m_integrityMaxRowsSpin->setRange(64, static_cast<int>(KSWORD_ARK_DRIVER_INTEGRITY_DEFAULT_MAX_ROWS));
    m_integrityMaxRowsSpin->setValue(1024);
    m_integrityMaxRowsSpin->setToolTip(
        driverText("driver.integrity.form.max_rows.tooltip", QStringLiteral("最大返回证据行数")));

    m_integrityStatusLabel = new QLabel(
        driverText("driver.integrity.status.waiting", QStringLiteral("状态：等待查询")),
        m_integrityPage);
    m_integrityStatusLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);

    toolLayout->addWidget(new QLabel(QStringLiteral("DriverObject:"), m_integrityPage));
    toolLayout->addWidget(m_integrityDriverNameEdit, 1);
    toolLayout->addWidget(m_integrityModuleBaseEdit);
    toolLayout->addWidget(m_integrityFillFromSelectionButton);
    toolLayout->addWidget(m_integrityRefreshButton);
    toolLayout->addWidget(m_integrityCpuOnlyButton);
    toolLayout->addWidget(m_integrityRiskOnlyCheck);
    toolLayout->addWidget(new QLabel(
        driverText("driver.integrity.form.rows_label", QStringLiteral("行数:")),
        m_integrityPage));
    toolLayout->addWidget(m_integrityMaxRowsSpin);
    toolLayout->addWidget(m_integrityStatusLabel, 1);
    ks::ui::NormalizeToolbarRow(toolLayout);
    m_integrityLayout->addLayout(toolLayout);

    QSplitter* splitter = new QSplitter(Qt::Vertical, m_integrityPage);
    m_integrityLayout->addWidget(splitter, 1);

    m_integrityTable = new ks::ui::VisibleTableWidget(splitter);
    // 完整性证据需要保存前后状态以追踪入口变化。
    ks::ui::SetTableActionBarMode(m_integrityTable, ks::ui::TableActionBarMode::Full);
    m_integrityTable->setColumnCount(integrityColumnIndex(IntegrityColumn::Count));
    m_integrityTable->setHorizontalHeaderLabels(driverIntegrityTableHeaders());
    m_integrityTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_integrityTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_integrityTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_integrityTable->setAlternatingRowColors(true);
    m_integrityTable->setSortingEnabled(true);
    m_integrityTable->verticalHeader()->setVisible(false);
    m_integrityTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_integrityTable->horizontalHeader()->setSectionResizeMode(integrityColumnIndex(IntegrityColumn::Detail), QHeaderView::Stretch);
    installIntegrityTableCopyMenu(m_integrityTable);
    splitter->addWidget(m_integrityTable);

    // 完整性详情区使用项目统一 CodeEditorWidget，方便复制、查找和查看多行 R0 证据。
    m_integrityDetailEdit = new ks::ui::StructuredFieldView(splitter);
    // 逐页引导目标：完整性证据详情。
    m_integrityDetailEdit->setProperty("ks_tour_target", QStringLiteral("ks_driver_integrity_detail"));

    m_integrityDetailEdit->setDocument(ks::ui::FieldDocument{}.note(driverText(
        "driver.integrity.detail.initial",
        QStringLiteral("选择一条完整性证据查看 DriverObject / MajorFunction / FastIo / LDR / CPU entry 详情。"))));
    splitter->addWidget(m_integrityDetailEdit);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_integrityTable, m_integrityDetailEdit, m_integrityPage);

    addNavigationPage(m_tabWidget,m_integrityPage,"integrity",QIcon(QStringLiteral(":/Icon/process_critical.svg")));

    rebuildModuleCrossViewTable();
}

void DriverDock::setModuleCrossViewStatus(const QString& text, const bool problem)
{
    // 输入：状态文字；problem 为 true 表示输入或查询出了问题，用错误色标出。
    // 处理：写入模块 Cross-View 页状态栏并记录是否在显示问题；颜色没有变化时不重写样式表。
    // 返回：无。
    m_moduleCrossViewStatusHoldsProblem = problem;
    if (m_moduleCrossViewStatusLabel == nullptr)
    {
        return;
    }
    m_moduleCrossViewStatusLabel->setText(text);

    // statusStyle：出问题时用错误色加粗，与完整性页查询失败的写法一致；正常状态不带样式。
    const QString statusStyle = problem
        ? QStringLiteral("color:%1; font-weight:700;")
            .arg(KswordTheme::ErrorColor().name(QColor::HexRgb))
        : QString();
    if (m_moduleCrossViewStatusLabel->styleSheet() != statusStyle)
    {
        m_moduleCrossViewStatusLabel->setStyleSheet(statusStyle);
    }
}

void DriverDock::refreshDriverIntegrityAsync(const bool cpuOnly, const bool fromModuleCrossView)
{
    // 输入：cpuOnly 控制查询范围；fromModuleCrossView 为 true 时读取模块 Cross-View 页自己的输入框，
    //       输入问题写在该页状态栏；为 false 时读取完整性页输入框。
    // 处理：后台调用 ArkDriverClient，主线程回填完整性证据；两页共用同一份结果缓存。
    // 返回：无。
    if (m_integrityQuerying)
    {
        return;
    }

    // targetNameEdit / targetBaseEdit：本次请求实际读取的名称框与基址框，由发起页决定。
    QLineEdit* const targetNameEdit =
        fromModuleCrossView ? m_moduleCrossViewDriverNameEdit : m_integrityDriverNameEdit;
    ks::ui::NumericValueEdit* const targetBaseEdit =
        fromModuleCrossView ? m_moduleCrossViewModuleBaseEdit : m_integrityModuleBaseEdit;
    // driverNameText：去掉首尾空白后的名称输入。
    const QString driverNameText = targetNameEdit != nullptr ? targetNameEdit->text().trimmed() : QString();

    // moduleBase / moduleBaseValid：基址框的值及其合法性；基址框按十六进制解析（0x 可省略），
    // 留空为 0 表示不限定模块，规则与原来相同，由共享数值输入框统一解析。
    std::uint64_t moduleBase = 0;
    bool moduleBaseValid = true;
    if (targetBaseEdit != nullptr)
    {
        moduleBase = targetBaseEdit->value(&moduleBaseValid);
    }
    if (!moduleBaseValid)
    {
        // 基址无法识别时提示写在发起查询的那一页。
        if (fromModuleCrossView)
        {
            setModuleCrossViewStatus(
                driverText(
                    "driver.cross_view.status.module_base_invalid",
                    QStringLiteral("状态：模块基址无法识别。请填写十六进制地址，例如 FFFFF80012340000。")),
                true);
        }
        else if (m_integrityStatusLabel != nullptr)
        {
            m_integrityStatusLabel->setText(
                driverText("driver.integrity.status.module_base_invalid", QStringLiteral("状态：模块基址解析失败")));
        }
        return;
    }

    // 模块 Cross-View 对比的是单个驱动在各来源中的记录；名称为空且基址为空或为 0 时没有可对比的目标。
    // 完整性页保持原行为：两项都不填也可以查询（仍会返回 CPU 等证据）。
    if (fromModuleCrossView && driverNameText.isEmpty() && moduleBase == 0U)
    {
        setModuleCrossViewStatus(
            driverText(
                "driver.cross_view.status.target_missing",
                QStringLiteral("状态：还没有要对比的驱动。请填写驱动名或模块基址，或在驱动列表选中一行后点填入按钮。")),
            true);
        return;
    }

    const std::wstring driverName = driverNameText.toStdWString();
    const unsigned long maxRows = static_cast<unsigned long>(
        m_integrityMaxRowsSpin != nullptr ? m_integrityMaxRowsSpin->value() : 1024);

    // requestTargetText：本次查询目标的显示文字（名称与基址），结果回填后写进状态栏，
    // 说明表格对应哪个驱动；只查 CPU 时没有驱动目标，保持为空。
    QStringList requestTargetParts;
    if (!driverNameText.isEmpty())
    {
        requestTargetParts << driverNameText;
    }
    if (moduleBase != 0U)
    {
        requestTargetParts << formatAddress(moduleBase);
    }
    const QString requestTargetText = cpuOnly ? QString() : requestTargetParts.join(QLatin1Char(' '));

    m_integrityQuerying = true;
    const std::uint64_t ticket = ++m_integrityQueryTicket;
    if (m_integrityRefreshButton != nullptr) m_integrityRefreshButton->setEnabled(false);
    if (m_integrityCpuOnlyButton != nullptr) m_integrityCpuOnlyButton->setEnabled(false);
    // 两页共用一次查询，查询期间 Cross-View 页刷新按钮同样不可用。
    if (m_moduleCrossViewRefreshButton != nullptr) m_moduleCrossViewRefreshButton->setEnabled(false);
    if (m_integrityStatusLabel != nullptr)
    {
        m_integrityStatusLabel->setText(
            driverText("driver.integrity.status.querying", QStringLiteral("状态：查询中...")));
    }
    // Cross-View 表会随本次结果重建，状态栏同步显示查询中。
    setModuleCrossViewStatus(
        driverText("driver.integrity.status.querying", QStringLiteral("状态：查询中...")),
        false);

    // 发起页的操作进度行：单次 R0 批量查询（驱动多时需数秒），总数未知，只显示忙碌状态与用时；
    // 结果提交时结束，表格右键菜单打开导致延期提交时进度行保持到真正提交。
    const DriverPageTask integrityProgress = fromModuleCrossView
        ? beginDriverPageTask(
            this,
            kDriverCrossViewTaskProgressKey,
            m_moduleCrossViewRefreshButton,
            QStringLiteral("driver_cross_view_query"),
            QStringLiteral("正在比对模块记录"))
        : beginDriverPageTask(
            this,
            kDriverIntegrityTaskProgressKey,
            m_integrityRefreshButton,
            QStringLiteral("driver_integrity_query"),
            cpuOnly ? QStringLiteral("正在读取 CPU 完整性") : QStringLiteral("正在查询驱动完整性"));

    QPointer<DriverDock> guardThis(this);
    QRunnable* task = QRunnable::create([guardThis, ticket, driverName, moduleBase, maxRows, cpuOnly,
                                            fromModuleCrossView, requestTargetText, integrityProgress]() {
        const ksword::ark::DriverClient client;
        ksword::ark::DriverIntegrityResult result = cpuOnly
            ? client.queryKernelCpuIntegrity(
                KSWORD_ARK_DRIVER_INTEGRITY_FLAG_CPU | KSWORD_ARK_DRIVER_INTEGRITY_FLAG_IDT_ENTRIES,
                maxRows,
                KSWORD_ARK_DRIVER_INTEGRITY_DEFAULT_IDT_VECTORS)
            : client.queryDriverIntegrity(
                driverName,
                moduleBase,
                KSWORD_ARK_DRIVER_INTEGRITY_FLAG_DEFAULT | KSWORD_ARK_DRIVER_INTEGRITY_FLAG_OPTIONAL_GLOBALS,
                maxRows,
                KSWORD_ARK_DRIVER_INTEGRITY_DEFAULT_IDT_VECTORS);

        QMetaObject::invokeMethod(guardThis.data(), [guardThis, ticket, fromModuleCrossView, requestTargetText,
                                                        integrityProgress, result = std::move(result)]() mutable {
            const auto deferredResult =
                std::make_shared<ksword::ark::DriverIntegrityResult>(std::move(result));
            const auto commitIntegrity = [guardThis, ticket, fromModuleCrossView, requestTargetText, deferredResult,
                                             integrityProgress]()
            {
            const ksword::ark::DriverIntegrityResult& result = *deferredResult;
            // 本轮结果到达提交点：结束发起页的进度行（票据过期时同样结束，避免进度行残留）。
            finishDriverPageTask(integrityProgress);
            if (guardThis == nullptr || guardThis->m_integrityQueryTicket != ticket)
            {
                return;
            }
            guardThis->m_integrityQuerying = false;
            if (guardThis->m_integrityRefreshButton != nullptr) guardThis->m_integrityRefreshButton->setEnabled(true);
            if (guardThis->m_integrityCpuOnlyButton != nullptr) guardThis->m_integrityCpuOnlyButton->setEnabled(true);
            if (guardThis->m_moduleCrossViewRefreshButton != nullptr) guardThis->m_moduleCrossViewRefreshButton->setEnabled(true);

            guardThis->m_lastDriverIntegrityResult = result;
            guardThis->m_driverIntegrityCache = result.entries;
            // 记录本次结果对应的目标，Cross-View 状态栏据此写明表格属于哪个驱动；查询失败时没有可用结果。
            guardThis->m_driverIntegrityResultTarget = result.io.ok ? requestTargetText : QString();
            ++guardThis->m_driverIntegrityEvidenceRevision;
            guardThis->rebuildDriverObjectEvidenceViews();
            guardThis->rebuildDriverIntegrityTable();
            guardThis->rebuildModuleCrossViewTable();
            guardThis->showSelectedDriverIntegrityDetail();

            if (guardThis->m_integrityStatusLabel != nullptr)
            {
                if (!result.io.ok)
                {
                    guardThis->m_integrityStatusLabel->setText(result.unsupported
                        ? driverText(
                            "driver.integrity.status.not_integrated",
                            QStringLiteral("状态：未集成/驱动过旧，等待 R0 支持"))
                        : driverText(
                            "driver.integrity.status.query_failed",
                            QStringLiteral("状态：查询失败 %1"))
                            .arg(describeDriverCollection(result.io)));
                    guardThis->m_integrityStatusLabel->setStyleSheet(
                        QStringLiteral("color:%1; font-weight:700;")
                            .arg(KswordTheme::ErrorColor().name(QColor::HexRgb)));
                }
                else
                {
                    const bool degraded =
                        (result.statusFlags &
                            (KSWORD_ARK_DRIVER_INTEGRITY_STATUS_FLAG_PARTIAL |
                                KSWORD_ARK_DRIVER_INTEGRITY_STATUS_FLAG_UNSUPPORTED |
                                KSWORD_ARK_DRIVER_INTEGRITY_STATUS_FLAG_TRUNCATED |
                                KSWORD_ARK_DRIVER_INTEGRITY_STATUS_FLAG_PDB_REQUIRED)) != 0U;
                    if (fromModuleCrossView)
                    {
                        // 由 Cross-View 页发起时，完整性页输入框里可能是另一个驱动；
                        // 状态栏写明表格结果对应的目标，避免把结果当成输入框里那个驱动的。
                        guardThis->m_integrityStatusLabel->setText(
                            driverText(
                                "driver.integrity.status.cross_view_target",
                                QStringLiteral("状态：%1，结果对应模块 Cross-View 页的目标 %2，返回 %3/%4 条。"))
                            .arg(degraded ? QStringLiteral("Partial/Degraded") : QStringLiteral("OK"),
                                requestTargetText,
                                QString::number(result.entries.size()),
                                QString::number(result.totalCount)));
                    }
                    else
                    {
                        guardThis->m_integrityStatusLabel->setText(
                            driverText(
                                "driver.integrity.status.summary",
                                QStringLiteral("状态：%1，返回 %2/%3，CPU %4，模块 %5，FieldFlags=0x%6，StatusFlags=0x%7"))
                            .arg(degraded ? QStringLiteral("Partial/Degraded") : QStringLiteral("OK"))
                            .arg(result.entries.size())
                            .arg(result.totalCount)
                            .arg(result.cpuCount)
                            .arg(result.moduleCount)
                            .arg(result.fieldFlags, 8, 16, QChar('0'))
                            .arg(result.statusFlags, 8, 16, QChar('0')));
                    }
                    guardThis->m_integrityStatusLabel->setStyleSheet(
                        QStringLiteral("color:%1; font-weight:700;")
                            .arg((degraded ? KswordTheme::WarningColor() : KswordTheme::SuccessColor())
                                .name(QColor::HexRgb)));
                }
            }

            // 查询失败时 Cross-View 页同样说明原因和下一步，不只留一行“没有证据”的占位。
            if (!result.io.ok)
            {
                guardThis->setModuleCrossViewStatus(
                    result.unsupported
                        ? driverText(
                            "driver.cross_view.status.unsupported",
                            QStringLiteral("状态：当前 KswordARK 驱动版本不支持这项查询。请更新并重新加载驱动后再刷新。"))
                        : driverText(
                            "driver.cross_view.status.query_failed",
                            QStringLiteral("状态：刷新失败。请确认 KswordARK 驱动已启用，再点刷新重试。原因：%1"))
                            .arg(describeDriverCollection(result.io)),
                    true);
            }
            };

            if (guardThis == nullptr || guardThis->m_integrityQueryTicket != ticket)
            {
                // 过期结果不再提交：同样结束本轮进度行。
                finishDriverPageTask(integrityProgress);
                return;
            }
            if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
                guardThis.data(),
                QStringLiteral("driver-integrity-cross-view-apply"),
                { guardThis->m_integrityTable, guardThis->m_moduleCrossViewTable, guardThis->m_fastIoEvidenceTable },
                commitIntegrity))
            {
                return;
            }
            commitIntegrity();
        }, Qt::QueuedConnection);
    });
    task->setAutoDelete(true);
    QThreadPool::globalInstance()->start(task);
}

void DriverDock::rebuildDriverIntegrityTable()
{
    // 输入：无，读取 m_driverIntegrityCache 和过滤控件。
    // 处理：只重绘表格，不访问驱动。
    // 返回：无。
    if (m_integrityTable == nullptr)
    {
        return;
    }

    ks::ui::DetailLayoutRegistry::prepareDataRebuild(m_integrityDetailEdit);
    const bool riskOnly = m_integrityRiskOnlyCheck != nullptr && m_integrityRiskOnlyCheck->isChecked();
    std::vector<std::size_t> visibleIndexes;
    for (std::size_t index = 0; index < m_driverIntegrityCache.size(); ++index)
    {
        if (riskOnly && m_driverIntegrityCache[index].riskFlags == 0U)
        {
            continue;
        }
        visibleIndexes.push_back(index);
    }

    const QSignalBlocker blocker(m_integrityTable);
    m_integrityTable->setSortingEnabled(false);
    m_integrityTable->setRowCount(static_cast<int>(visibleIndexes.size()));
    for (int rowIndex = 0; rowIndex < static_cast<int>(visibleIndexes.size()); ++rowIndex)
    {
        const std::size_t cacheIndex = visibleIndexes[static_cast<std::size_t>(rowIndex)];
        const auto& row = m_driverIntegrityCache[cacheIndex];
        QTableWidgetItem* classItem = textItem(classText(row.evidenceClass));
        classItem->setData(Qt::UserRole + 1, QVariant::fromValue<qulonglong>(static_cast<qulonglong>(cacheIndex)));
        m_integrityTable->setItem(rowIndex, integrityColumnIndex(IntegrityColumn::Class), classItem);
        m_integrityTable->setItem(rowIndex, integrityColumnIndex(IntegrityColumn::Object), numericItem(hex64(row.objectAddress), row.objectAddress));
        m_integrityTable->setItem(rowIndex, integrityColumnIndex(IntegrityColumn::Target), numericItem(hex64(row.targetAddress), row.targetAddress));
        m_integrityTable->setItem(rowIndex, integrityColumnIndex(IntegrityColumn::Owner),
            textItem(QStringLiteral("%1 %2").arg(QString::fromStdWString(row.ownerModule), hex64(row.ownerModuleBase))));
        m_integrityTable->setItem(rowIndex, integrityColumnIndex(IntegrityColumn::Cpu),
            textItem(QStringLiteral("G%1 CPU%2 V%3").arg(row.processorGroup).arg(row.processorNumber).arg(row.vector)));
        m_integrityTable->setItem(rowIndex, integrityColumnIndex(IntegrityColumn::Risk), textItem(riskText(row.riskFlags)));
        m_integrityTable->setItem(rowIndex, integrityColumnIndex(IntegrityColumn::Confidence), numericItem(QString::number(row.confidence), row.confidence));
        m_integrityTable->setItem(rowIndex, integrityColumnIndex(IntegrityColumn::Detail), textItem(integritySummaryText(row)));

        // 整行高亮：带 HIDDEN_HOOK 的行整行标红并在 tooltip 里说明成因；此时排序已关闭，改颜色不会触发重排。
        ks::ui::integrity::applyRiskRowHighlight(m_integrityTable, rowIndex, row.riskFlags);
    }
    if (m_integrityTable->rowCount() > 0 && m_integrityTable->currentRow() < 0)
    {
        m_integrityTable->setCurrentCell(0, integrityColumnIndex(IntegrityColumn::Class));
    }
    m_integrityTable->setSortingEnabled(true);
    ks::ui::RequestTableColumnAutoFit(m_integrityTable);
}

void DriverDock::rebuildModuleCrossViewTable()
{
    // 输入：当前完整性缓存。
    // 处理：从 DriverObject / DriverSection / DeviceChain / Service 等证据中投影可读行。
    // 返回：无。
    if (m_moduleCrossViewTable == nullptr)
    {
        return;
    }

    const QSignalBlocker blocker(m_moduleCrossViewTable);
    m_moduleCrossViewTable->setSortingEnabled(false);
    m_moduleCrossViewTable->setRowCount(0);

    int visibleRows = 0;
    for (const auto& row : m_driverIntegrityCache)
    {
        if (row.evidenceClass != KSWORD_ARK_DRIVER_INTEGRITY_CLASS_MODULE_VIEW &&
            row.evidenceClass != KSWORD_ARK_DRIVER_INTEGRITY_CLASS_PS_LOADED_MODULES &&
            row.evidenceClass != KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DRIVER_OBJECT &&
            row.evidenceClass != KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DRIVER_SECTION &&
            row.evidenceClass != KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DEVICE_CHAIN &&
            row.evidenceClass != KSWORD_ARK_DRIVER_INTEGRITY_CLASS_SERVICE)
        {
            continue;
        }

        const int rowIndex = m_moduleCrossViewTable->rowCount();
        m_moduleCrossViewTable->insertRow(rowIndex);
        appendEvidenceRow(
            m_moduleCrossViewTable,
            rowIndex,
            classText(row.evidenceClass),
            hex64(row.objectAddress),
            hex64(row.targetAddress),
            riskText(row.riskFlags),
            QString::number(row.confidence),
            integritySummaryText(row));
        // 交叉视图同样整行高亮；此时排序已关闭，改颜色不会触发重排。
        ks::ui::integrity::applyRiskRowHighlight(m_moduleCrossViewTable, rowIndex, row.riskFlags);
        ++visibleRows;
    }

    if (visibleRows == 0)
    {
        m_moduleCrossViewTable->setRowCount(1);
        appendEvidenceRow(
            m_moduleCrossViewTable,
            0,
            QStringLiteral("ModuleView"),
            QStringLiteral("Unavailable"),
            QStringLiteral("-"),
            driverText("driver.integrity.risk.normal", QStringLiteral("正常")),
            QStringLiteral("0"),
            driverText(
                "driver.integrity.cross_view.empty",
                QStringLiteral("当前完整性缓存没有可投影的模块交叉视图证据。")));
    }

    // 有查询目标时写明表格对应哪个驱动；初始化或只查 CPU 时沿用原提示。
    // crossViewStatusText：重建后写入本页状态栏的文字。
    const QString crossViewStatusText = m_driverIntegrityResultTarget.isEmpty()
        ? driverText(
            "driver.integrity.cross_view.updated",
            QStringLiteral("状态：模块 Cross-View 已更新，显示 %1 条。"))
            .arg(m_moduleCrossViewTable->rowCount())
        : driverText(
            "driver.integrity.cross_view.updated_target",
            QStringLiteral("状态：已更新 %1 的模块 Cross-View，显示 %2 条。"))
            .arg(m_driverIntegrityResultTarget, QString::number(m_moduleCrossViewTable->rowCount()));
    setModuleCrossViewStatus(crossViewStatusText, false);
    m_moduleCrossViewTable->setSortingEnabled(true);
}

bool DriverDock::selectedPiDdbEntryIdentity(
    ksword::ark::PiDdbEntry* identity) const
{
    // DriverDock.Unloaded.cpp 把源缓存索引写入名称列的专用角色。
    constexpr int unloadedCacheIndexRole = Qt::UserRole + 57;
    constexpr std::uint32_t requiredIdentityFlags =
        KSWORD_ARK_UNLOADED_DRIVER_ROW_FLAG_HAS_NAME |
        KSWORD_ARK_UNLOADED_DRIVER_ROW_FLAG_HAS_TIMESTAMP |
        KSWORD_ARK_UNLOADED_DRIVER_ROW_FLAG_HAS_LOAD_STATUS;

    if (m_unloadedDriverQuerying ||
        m_unloadedPiddbTable == nullptr ||
        m_unloadedPiddbSourceGroup == nullptr ||
        m_unloadedPiddbSourceGroup->checkedId() !=
            KSWORD_ARK_UNLOADED_DRIVER_SOURCE_PIDDB_CACHE_TABLE ||
        !m_lastUnloadedDriverResult.io.ok ||
        m_lastUnloadedDriverResult.source !=
            KSWORD_ARK_UNLOADED_DRIVER_SOURCE_PIDDB_CACHE_TABLE)
    {
        return false;
    }

    const int currentRow = m_unloadedPiddbTable->currentRow();
    const QTableWidgetItem* nameItem = currentRow >= 0
        ? m_unloadedPiddbTable->item(currentRow, 0)
        : nullptr;
    bool indexOk = false;
    const qulonglong cacheIndex = nameItem != nullptr
        ? nameItem->data(unloadedCacheIndexRole).toULongLong(&indexOk)
        : 0ULL;
    if (!indexOk ||
        cacheIndex >= static_cast<qulonglong>(m_unloadedDriverCache.size()))
    {
        return false;
    }

    const ksword::ark::UnloadedDriverEntry& row =
        m_unloadedDriverCache[static_cast<std::size_t>(cacheIndex)];
    if (row.source != KSWORD_ARK_UNLOADED_DRIVER_SOURCE_PIDDB_CACHE_TABLE ||
        (row.flags & requiredIdentityFlags) != requiredIdentityFlags ||
        row.entryAddress == 0ULL ||
        row.driverName.empty())
    {
        return false;
    }

    if (identity != nullptr)
    {
        identity->entryAddress = row.entryAddress;
        identity->timeDateStamp = row.timeDateStamp;
        identity->loadStatus = row.loadStatus;
        identity->driverName = row.driverName;
    }
    return true;
}

ksword::ark::PiDdbDeleteResult DriverDock::executePiDdbRequest(
    const ksword::ark::PiDdbEntry& expected, bool commit)
{
    const ksword::ark::DriverClient client;
    return client.deletePiDdbEntry(expected, commit, commit);
}

void DriverDock::updatePiDdbDeleteButtonState()
{
    const bool busy = (m_piDdbPreflightOperation && m_piDdbPreflightOperation->isBusy()) ||
        (m_piDdbCommitOperation && m_piDdbCommitOperation->isBusy());
    if (!busy && m_piDdbDeletePhase != PiDdbDeletePhase::WaitingConfirmation)
        m_piDdbDeletePhase = PiDdbDeletePhase::Idle;
    if (m_unloadedPiddbDeleteButton != nullptr)
        m_unloadedPiddbDeleteButton->setEnabled(!busy &&
            m_piDdbDeletePhase == PiDdbDeletePhase::Idle && selectedPiDdbEntryIdentity(nullptr));
    refreshUnloadedDeleteHint();
}

void DriverDock::showPiDdbDeleteException(
    const ksword::ark::PiDdbEntry& expected, std::exception_ptr failure)
{
    QString detail = QString::number(ERROR_UNHANDLED_EXCEPTION);
    try { if (failure) std::rethrow_exception(failure); }
    catch (const std::exception& error) { detail = QString::fromUtf8(error.what()); }
    catch (...) {}
    m_piDdbDeletePhase = PiDdbDeletePhase::Idle;
    const QPointer<DriverDock> guardThis(this);
    QMessageBox::critical(this,
        driverText("driver.piddb.delete.title", QStringLiteral("删除 PiDDB 表项")),
        driverText("driver.piddb.delete.exception", QStringLiteral("PiDDB 操作未能取得完整回执：%1"))
            .arg(QString::fromStdWString(expected.driverName) + QLatin1Char('\n') + detail));
    if (guardThis == nullptr) return;
    updatePiDdbDeleteButtonState();
}

void DriverDock::deleteSelectedPiDdbEntry()
{
    if (m_piDdbDeletePhase != PiDdbDeletePhase::Idle) return;
    ksword::ark::PiDdbEntry expected{};
    if (!selectedPiDdbEntryIdentity(&expected)) return;
    if (!m_piDdbPreflightOperation)
    {
        m_piDdbPreflightOperation = std::make_unique<ks::ui::AsyncOperation>(this);
        m_piDdbCommitOperation = std::make_unique<ks::ui::AsyncOperation>(this);
        m_piDdbPreflightOperation->setStateChangedCallback([this]() { updatePiDdbDeleteButtonState(); });
        m_piDdbCommitOperation->setStateChangedCallback([this]() { updatePiDdbDeleteButtonState(); });
    }
    m_piDdbDeletePhase = PiDdbDeletePhase::Preflighting;
    m_unloadedPiddbDeleteButton->setEnabled(false);
    refreshUnloadedDeleteHint();
    // 已卸载驱动页操作进度行：只读预检是单次 R0 请求，只显示忙碌状态与用时；弹出确认框前结束。
    const DriverPageTask preflightProgress = beginDriverPageTask(
        this,
        kDriverUnloadedTaskProgressKey,
        m_unloadedPiddbCountLabel,
        QStringLiteral("driver_piddb_preflight"),
        QStringLiteral("正在预检 PiDDB 表项"));
    const std::uint64_t preflightTicket = m_piDdbPreflightOperation->submit<ksword::ark::PiDdbEntry, ksword::ark::PiDdbDeleteResult>(
        expected,
        [](const ksword::ark::PiDdbEntry& identity, const ks::ui::AsyncOperationToken& token)
        {
            if (token.isCanceled()) return ksword::ark::PiDdbDeleteResult{};
            return executePiDdbRequest(identity, false);
        },
        [this, expected, preflightProgress](const ksword::ark::PiDdbDeleteResult& preflight, std::uint64_t)
        {
            finishDriverPageTask(preflightProgress);
            confirmPiDdbDelete(expected, preflight);
            return true;
        },
        [this, expected, preflightProgress](std::exception_ptr failure)
        {
            finishDriverPageTask(preflightProgress);
            showPiDdbDeleteException(expected, failure);
        });
    if (preflightTicket == 0)
    {
        // 控制器拒绝提交（忙或已关闭）：结束进度行，原有阶段状态保持不变。
        finishDriverPageTask(preflightProgress);
    }
}

void DriverDock::confirmPiDdbDelete(const ksword::ark::PiDdbEntry& expected,
    const ksword::ark::PiDdbDeleteResult& preflight)
{
    const QPointer<DriverDock> guardThis(this);
    if (!preflight.io.ok ||
        preflight.status != KSWORD_ARK_PIDDB_DELETE_STATUS_FORCE_REQUIRED)
    {
        QMessageBox::critical(
            this,
            driverText(
                "driver.piddb.delete.title",
                QStringLiteral("删除 PiDDB 表项")),
            driverText(
                "driver.piddb.delete.preflight_failed",
                QStringLiteral(
                    "R0 精确身份预检失败。状态 %1，NTSTATUS %2。\n%3"))
                .arg(preflight.status)
                .arg(formatNtStatusText(preflight.lastStatus))
                .arg(describeDriverCollection(preflight.io)));
        if (guardThis == nullptr) return;
        m_piDdbDeletePhase = PiDdbDeletePhase::Idle;
        updatePiDdbDeleteButtonState();
        return;
    }


    ksword::ark::PiDdbEntry current{};
    if (!selectedPiDdbEntryIdentity(&current) || !samePiDdbIdentity(current, expected))
    {
        // The readonly preflight may have completed after selection/source refresh.
        m_piDdbDeletePhase = PiDdbDeletePhase::Idle;
        updatePiDdbDeleteButtonState();
        return;
    }
    m_piDdbDeletePhase = PiDdbDeletePhase::WaitingConfirmation;
    refreshUnloadedDeleteHint();
    QMessageBox::warning(
        this,
        driverText(
            "driver.piddb.delete.warning_title",
            QStringLiteral("高风险：修改内核驱动历史缓存")),
        driverText(
            "driver.piddb.delete.warning",
            QStringLiteral(
                "将从活动 PiDDB AVL 表删除“%1”（时间戳 0x%2，地址 %3）。"
                "这会改变内核驱动加载历史，可能影响诊断、安全产品或系统稳定性；"
                "操作不可由本程序自动撤销。"))
            .arg(QString::fromStdWString(expected.driverName))
            .arg(expected.timeDateStamp, 8, 16, QLatin1Char('0'))
            .arg(hex64(expected.entryAddress)));
    if (guardThis == nullptr) return;

    bool accepted = false;
    const QString confirmation = QInputDialog::getText(
        this,
        driverText(
            "driver.piddb.delete.confirm_title",
            QStringLiteral("确认删除 PiDDB 表项")),
        driverText(
            "driver.piddb.delete.confirm_prompt",
            QStringLiteral("输入 DELETE PIDDB 继续：")),
        QLineEdit::Normal,
        QString(),
        &accepted);
    if (guardThis == nullptr) return;
    if (!accepted || confirmation != QStringLiteral("DELETE PIDDB"))
    {
        m_piDdbDeletePhase = PiDdbDeletePhase::Idle;
        updatePiDdbDeleteButtonState();
        return;
    }


    m_piDdbDeletePhase = PiDdbDeletePhase::Committing;
    refreshUnloadedDeleteHint();
    // 已卸载驱动页操作进度行：删除是已接受的内核写入，不可取消，只显示忙碌状态与用时；结果框弹出前结束。
    const DriverPageTask commitProgress = beginDriverPageTask(
        this,
        kDriverUnloadedTaskProgressKey,
        m_unloadedPiddbCountLabel,
        QStringLiteral("driver_piddb_commit"),
        QStringLiteral("正在删除 PiDDB 表项"));
    const auto ticket = m_piDdbCommitOperation->submitTransaction<ksword::ark::PiDdbEntry, ksword::ark::PiDdbDeleteResult>(
        expected,
        [](const ksword::ark::PiDdbEntry& identity) { return executePiDdbRequest(identity, true); },
        [this, commitProgress](const ksword::ark::PiDdbDeleteResult& deleted, std::uint64_t)
        {
            finishDriverPageTask(commitProgress);
            const QPointer<DriverDock> commitOwner(this);
            if (!deleted.io.ok ||
                deleted.status != KSWORD_ARK_PIDDB_DELETE_STATUS_OK)
            {
                QMessageBox::critical(
                    this,
                    driverText(
                        "driver.piddb.delete.title",
                        QStringLiteral("删除 PiDDB 表项")),
                    driverText(
                        "driver.piddb.delete.failed",
                        QStringLiteral("删除失败。状态 %1，NTSTATUS %2。\n%3"))
                        .arg(deleted.status)
                        .arg(formatNtStatusText(deleted.lastStatus))
                        .arg(describeDriverCollection(deleted.io)));
                if (commitOwner == nullptr) return true;
                m_piDdbDeletePhase = PiDdbDeletePhase::Idle;
                updatePiDdbDeleteButtonState();
                return true;
            }

            QMessageBox::information(
                this,
                driverText(
                    "driver.piddb.delete.title",
                    QStringLiteral("删除 PiDDB 表项")),
                driverText(
                    "driver.piddb.delete.completed",
                    QStringLiteral(
                        "精确表项已删除，并在同一内核锁保护下复核为不存在。剩余 %1 项。"))
                    .arg(deleted.remainingRows));
            if (commitOwner == nullptr) return true;
            m_piDdbDeletePhase = PiDdbDeletePhase::Idle;
            updatePiDdbDeleteButtonState();
            refreshUnloadedDriversAsync();
            return true;
        },
        [this, expected, commitProgress](std::exception_ptr failure)
        {
            finishDriverPageTask(commitProgress);
            showPiDdbDeleteException(expected, failure);
        });
    if (ticket == 0)
    {
        // 控制器拒绝提交：结束进度行后按原流程提示未取得回执。
        finishDriverPageTask(commitProgress);
        showPiDdbDeleteException(expected, std::make_exception_ptr(
            std::system_error(std::error_code(ERROR_OPERATION_ABORTED, std::system_category()))));
    }
}

void DriverDock::showSelectedDriverIntegrityDetail()
{
    // 输入：无，读取当前完整性表选中行。
    // 处理：通过缓存索引展开详情。
    // 返回：无。
    if (m_integrityDetailEdit == nullptr || m_integrityTable == nullptr)
    {
        return;
    }
    const int currentRow = m_integrityTable->currentRow();
    if (currentRow < 0)
    {
        m_integrityDetailEdit->setDocument(ks::ui::FieldDocument{}.note(driverText("driver.integrity.detail.select_row", QStringLiteral("请选择一条驱动完整性证据。"))));
        return;
    }
    const QTableWidgetItem* classItem = m_integrityTable->item(currentRow, integrityColumnIndex(IntegrityColumn::Class));
    bool ok = false;
    const qulonglong cacheIndex = classItem != nullptr ? classItem->data(Qt::UserRole + 1).toULongLong(&ok) : 0ULL;
    if (!ok || cacheIndex >= static_cast<qulonglong>(m_driverIntegrityCache.size()))
    {
        return;
    }
    m_integrityDetailEdit->setDocument(detailText(m_driverIntegrityCache[static_cast<std::size_t>(cacheIndex)]));
}
