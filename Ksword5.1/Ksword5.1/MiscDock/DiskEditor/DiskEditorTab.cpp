#include "../../UI/KeyboardItemActivation.h"
#include "DiskEditorTab.h"
#include "../../UI/TableContextMenu.h"
#include "../../UI/AsyncOperation.h"
#include "../../UI/InlineProgressRun.h"
#include "../../UI/InlineProgressStrip.h"
#include <QList>
#include "../../UI/PageControlStyle.h"
#include "../../UI/PrimaryPageStyle.h"
#include "../../UI/ParameterWorkspace.h"
#include "../../UI/FlatButtonTheme.h"
#include "../../UI/ToolbarMetrics.h"
#include "DiskEditorFormat.h"
#include "../../UI/CodeEditorWidget.h"
#include "../../UI/NumericValueEdit.h"
#include "../../SettingsDock/AppearanceSettings.h"
#include "../../Framework/PrivilegeElevationPrompt.h"
#include "../../UI/TableInteractionSupport.h"
#include "../../UI/VisibleTableWidget.h"
#include "../../UI/FlatTableModel.h"
#include <QSortFilterProxyModel>
#include <QAbstractProxyModel>
#include "../../UI/TablePresentation.h"

// ============================================================
// DiskEditorTab.cpp
// 作用：
// 1) 实现杂项 Dock 内的磁盘编辑器页面；
// 2) 组合磁盘枚举、横向柱形图、分区表和 HEX 扇区编辑；
// 3) 通过只读默认值、显式确认和扇区对齐限制控制写盘风险。
// ============================================================

#include "DiskEditorBackend.h"
#include "DiskEditorTableMenu.h"
#include "DiskFileSystemForensicsPanel.h"
#include "DiskRangeToolsPanel.h"
#include "DiskMapWidget.h"
#include "DiskStructureParser.h"

#include "../../theme.h"
#include "../../UI/MemoryWorkbench/HexView.h"
#include "../../../../shared/driver/KswordArkStorageForensicsIoctl.h"

#include <QAbstractItemView>
#include <QAction>
#include <QBrush>
#include <QClipboard>
#include <QCheckBox>
#include <QComboBox>
#include <QCryptographicHash>
#include <QDateTime>
#include <QFileDialog>
#include <QGridLayout>
#include <QGroupBox>
#include <QGuiApplication>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QIcon>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QModelIndex>
#include <QSignalBlocker>
#include <QMetaObject>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QSpinBox>
#include <QSplitter>
#include <QStringList>
#include <QTabWidget>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <algorithm>
#include <thread>

namespace {
const ks::ui::PageNavigationTabDefinition kDiskEditorTabNavigation[] = {
    {"structure", "", "", "结构解析", true},
    {"volume", "", "", "卷映射", false},
    {"health", "", "", "健康/能力", false},
    {"filesystem", "", "", "文件系统取证", false},
    {"tools", "", "", "搜索/镜像/扫描", false}
};
}

namespace
{
    // 分区表列索引：
    // - 统一列顺序；
    // - 避免后续维护时出现魔法数字。
    constexpr int kPartitionColumnNumber = 0;
    constexpr int kPartitionColumnName = 1;
    constexpr int kPartitionColumnType = 2;
    constexpr int kPartitionColumnVolume = 3;
    constexpr int kPartitionColumnOffset = 4;
    constexpr int kPartitionColumnLength = 5;
    constexpr int kPartitionColumnFlags = 6;

    // 结构字段表列索引：
    // - 保存 MBR/GPT/BootSector 解析字段；
    // - 偏移列携带 Qt::UserRole 跳转地址。
    constexpr int kStructureColumnGroup = 0;
    constexpr int kStructureColumnName = 1;
    constexpr int kStructureColumnValue = 2;
    constexpr int kStructureColumnOffset = 3;
    constexpr int kStructureColumnSize = 4;
    constexpr int kStructureColumnSeverity = 5;
    constexpr int kStructureColumnDetail = 6;

    // buildToolButtonStyle：
    // - 返回页面通用按钮样式；
    // - 与项目蓝色主题保持一致。
    QString buildToolButtonStyle()
    {
        return ks::ui::BuildFlatButtonStyle(ks::ui::FlatButtonTone::Neutral,
            ks::ui::FlatButtonAppearance::Solid);
    }

    // buildTableStyle：
    // - 返回分区表样式；
    // - 使用主题色绘制选中和表头。
    QString buildTableStyle()
    {
        return QStringLiteral(
            "QTableWidget{"
            "  border:1px solid %1;"
            "  border-radius:6px;"
            "  background:%2;"
            "  alternate-background-color:%3;"
            "  color:%4;"
            "  gridline-color:%1;"
            "}"
            "QHeaderView::section{"
            "  border:none;"
            "  border-bottom:1px solid %1;"
            "  background:transparent; /* %3 */"
            "  color:%5;"
            "  padding:5px;"
            "  font-weight:700;"
            "}")
            .arg(KswordTheme::BorderHex())
            .arg(KswordTheme::SurfaceHex())
            .arg(KswordTheme::SurfaceAltHex())
            .arg(KswordTheme::TextPrimaryHex())
            .arg(KswordTheme::PrimaryBlueHex);
    }



    // setReadOnlyItem：
    // - 创建不可编辑表格单元格；
    // - text 为展示文本；
    // - 返回 QTableWidgetItem 指针，所有权交给表格。
    QTableWidgetItem* makeReadOnlyItem(const QString& text)
    {
        QTableWidgetItem* item = new QTableWidgetItem(text);
        item->setFlags(item->flags() & ~Qt::ItemIsEditable);
        return item;
    }

    // hexOffsetText：
    // - 把偏移格式化为 16 位 HEX；
    // - value 为字节偏移；
    // - 返回 0x0000... 文本。
    using ks::misc::diskeditor_detail::HexOffsetText;

    // installDiskEditorTableCopyMenu：分区/结构/卷/健康表共用的“复制当前行”菜单，
    // 实现移到 DiskEditorTableMenu 模块，与“搜索/镜像/扫描”子页的命中表共用一份。
    using ks::misc::diskeditor_detail::installDiskEditorTableCopyMenu;

    // createReadOnlyTable：
    // - 创建统一样式的只读表格；
    // - parent 为 Qt 父控件，headers 为表头；
    // - 返回 QTableWidget 指针，所有权交给 parent。
    QTableWidget* createReadOnlyTable(QWidget* parent, const QStringList& headers)
    {
        QTableWidget* table = new ks::ui::VisibleTableWidget(parent);
        table->setColumnCount(headers.size());
        table->setHorizontalHeaderLabels(headers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setAlternatingRowColors(true);
        table->verticalHeader()->setVisible(false);
        table->horizontalHeader()->setStretchLastSection(true);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        table->setStyleSheet(buildTableStyle());
        installDiskEditorTableCopyMenu(table);
        return table;
    }

    // applySeverityToItem：
    // - 根据严重度设置表格文本颜色；
    // - item 为待修改单元格；
    // - severity 为结构/健康项严重度；
    // - 无返回值。
    void applySeverityToItem(QTableWidgetItem* item, const ks::misc::DiskStructureSeverity severity)
    {
        if (item == nullptr)
        {
            return;
        }
        if (severity == ks::misc::DiskStructureSeverity::Error)
        {
            item->setForeground(QBrush(KswordTheme::ErrorColor()));
        }
        else if (severity == ks::misc::DiskStructureSeverity::Warning)
        {
            item->setForeground(QBrush(KswordTheme::WarningColor()));
        }
    }

    // findVolumeHintForPartition：
    // - 按区间重叠查找分区对应的卷/盘符提示；
    // - partition 为分区；
    // - volumes 为卷 extent 列表；
    // - 返回合并后的提示文本。
    QString findVolumeHintForPartition(
        const ks::misc::DiskPartitionInfo& partition,
        const std::vector<ks::misc::DiskVolumeInfo>& volumes)
    {
        QStringList hints;
        const std::uint64_t partitionEnd = partition.offsetBytes + partition.lengthBytes;
        for (const ks::misc::DiskVolumeInfo& volume : volumes)
        {
            const std::uint64_t volumeEnd = volume.offsetBytes + volume.lengthBytes;
            const bool overlap = partition.offsetBytes < volumeEnd && volume.offsetBytes < partitionEnd;
            if (!overlap)
            {
                continue;
            }
            QString hint = volume.mountPoints.isEmpty() ? volume.volumeName : volume.mountPoints;
            if (!volume.label.isEmpty())
            {
                hint += QStringLiteral(" [%1]").arg(volume.label);
            }
            if (!volume.fileSystem.isEmpty())
            {
                hint += QStringLiteral(" %1").arg(volume.fileSystem);
            }
            hints << hint;
        }
        return hints.join(QStringLiteral("; "));
    }
}

namespace ks::misc
{
    DiskEditorTab::DiskEditorTab(QWidget* parent)
        : QWidget(parent)
    {
        m_writeOperation = new ks::ui::AsyncOperation(this);
        initializeUi();
        initializeConnections();
        m_writeOperation->setStateChangedCallback([this]() {
            if (m_writeTransactionPending && !m_writeOperation->isInFlight())
            {
                finishWriteTransactionUi();
                // 事务未经结果回调就结束：同样收起写回进度。
                finishPageProgress(PageProgressKind::Write);
                invalidateCapturedRange();
                setControlsEnabledForBusy(false);
                appendLog(QStringLiteral("写回未通过完整验证，请重新读取磁盘。"));
            }
        });
        refreshDiskListAsync(false);
    }

    DiskEditorTab::~DiskEditorTab()
    {
        m_writeOperation->close();
        // 页面关闭：结束进度行的计时器，后台迟到的回投由 QPointer 丢弃。
        if (m_progressStrip != nullptr)
        {
            m_progressStrip->finish();
        }
    }

    QString DiskEditorTab::pageProgressOwner(const PageProgressKind kind)
    {
        // 所有者标签只用于进度行的轮次协商，不显示给用户。
        switch (kind)
        {
        case PageProgressKind::Enumerate:
            return QStringLiteral("disk_editor_enumerate");
        case PageProgressKind::Read:
            return QStringLiteral("disk_editor_read");
        case PageProgressKind::Write:
            return QStringLiteral("disk_editor_write");
        case PageProgressKind::Structure:
            return QStringLiteral("disk_editor_structure");
        }
        return QStringLiteral("disk_editor_structure");
    }

    void DiskEditorTab::beginPageProgress(const PageProgressKind kind)
    {
        if (m_progressStrip == nullptr)
        {
            return;
        }

        // stageSource：本轮阶段文字（中文源文，进度行显示前统一翻译）。
        QString stageSource;
        switch (kind)
        {
        case PageProgressKind::Enumerate:
            stageSource = QStringLiteral("正在枚举磁盘");
            break;
        case PageProgressKind::Read:
            stageSource = QStringLiteral("正在读取磁盘数据");
            break;
        case PageProgressKind::Write:
            stageSource = QStringLiteral("正在写入并校验磁盘");
            break;
        case PageProgressKind::Structure:
            stageSource = QStringLiteral("正在解析磁盘结构");
            break;
        }

        // 后台接口都不报告总量且不支持中途停止：忙碌滑块 + 用时，不提供取消。
        (void)ks::ui::BeginInlineProgressRun(m_progressStrip, pageProgressOwner(kind), stageSource, 0);
    }

    void DiskEditorTab::finishPageProgress(const PageProgressKind kind)
    {
        // 只结束本种类自己的轮次：枚举或写回之后接着开始的结构解析不会被提前隐藏。
        (void)ks::ui::FinishInlineProgressOwner(m_progressStrip, pageProgressOwner(kind));
    }

    void DiskEditorTab::initializeUi()
    {
        // 根布局：顶部工具栏 + 主分割区 + 底部状态。
        m_rootLayout = new QVBoxLayout(this);
        ks::ui::StyleWorkspacePage(this);

        initializeToolbar();

        // 工具栏下方的共用进度行：默认隐藏不占位，耗时超过约 400ms 才出现，
        // 说明枚举/读取/写回/结构解析进行中时工具栏为何暂不可用。
        m_progressStrip = new ks::ui::InlineProgressStrip(this);
        m_rootLayout->addWidget(m_progressStrip, 0);

        initializeLayoutPanels();

        m_statusLabel = new QLabel(QStringLiteral("状态：正在枚举磁盘..."), this);
        m_statusLabel->setWordWrap(true);
        m_statusLabel->setStyleSheet(QStringLiteral("color:%1;").arg(KswordTheme::TextSecondaryHex()));
        m_rootLayout->addWidget(m_statusLabel, 0);
        // 专业 HEX 自绘保持自己的数据面，只有实际文本日志登记共享阅读主题。
        ks::ui::StyleWorkspaceTextViews(this);
    }

    void DiskEditorTab::initializeToolbar()
    {
        // 顶部工具栏聚合磁盘选择、读取范围和写入保护。
        m_toolbarWidget = new QWidget(this);
        auto* toolbarStack = new QVBoxLayout(m_toolbarWidget); // 设备、范围和保护按用途分行。
        toolbarStack->setContentsMargins(16, 12, 16, 12);
        toolbarStack->setSpacing(8);
        ks::ui::StylePrimaryToolbar(m_toolbarWidget);
        m_toolbarLayout = new QHBoxLayout();
        m_toolbarLayout->setContentsMargins(0, 0, 0, 0);
        m_toolbarLayout->setSpacing(8);
        auto* rangeLayout = new QHBoxLayout(); // 读取范围和对应动作保持同一行。
        auto* protectionLayout = new QHBoxLayout(); // 两个保护条件独立保持可读。
        toolbarStack->addLayout(m_toolbarLayout);
        toolbarStack->addLayout(rangeLayout);
        toolbarStack->addLayout(protectionLayout);
        m_rootLayout->addWidget(m_toolbarWidget, 0);

        m_diskCombo = new QComboBox(m_toolbarWidget);
        // 逐页引导目标：磁盘选择框（“结构解析”页引导的选择磁盘步骤）。
        m_diskCombo->setProperty("ks_tour_target", QStringLiteral("ks_misc_disk_select"));
        m_diskCombo->setMinimumWidth(300);
        // 设备与后端都是当前任务的输入条件，独立底面避免和导航标签混淆。
        ks::ui::StylePrimaryCombo(m_diskCombo);
        m_diskCombo->setToolTip(QStringLiteral("选择要查看的物理磁盘"));

        m_backendCombo = new QComboBox(m_toolbarWidget);
        m_backendCombo->setMinimumWidth(170);
        ks::ui::StylePrimaryCombo(m_backendCombo);
        m_backendCombo->setToolTip(QStringLiteral("选择实际磁盘访问层；端口直达绕过上层磁盘对象，控制器直达仅允许离线磁盘"));

        m_refreshButton = new QPushButton(QStringLiteral("刷新磁盘"), m_toolbarWidget);
        m_readButton = new QPushButton(QStringLiteral("读取"), m_toolbarWidget);
        m_writeButton = new QPushButton(QStringLiteral("写回"), m_toolbarWidget);
        m_partitionStartButton = new QPushButton(QStringLiteral("跳到分区起点"), m_toolbarWidget);
        // 逐页引导目标：读取按钮（“结构解析”页引导）与写回按钮（“卷映射”页引导的写回风险提示）。
        m_readButton->setProperty("ks_tour_target", QStringLiteral("ks_misc_disk_read"));
        m_writeButton->setProperty("ks_tour_target", QStringLiteral("ks_misc_disk_write"));
        m_readButton->setToolTip(QStringLiteral("读取当前偏移/长度处的磁盘数据到十六进制视图"));
        m_writeButton->setToolTip(QStringLiteral("把十六进制视图中修改过的数据写回磁盘原位置（会覆盖原数据，操作危险）"));
        m_partitionStartButton->setToolTip(QStringLiteral("把读取偏移跳转到所选分区的起始扇区"));
        m_refreshButton->setIcon(QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
        m_readButton->setIcon(QIcon(QStringLiteral(":/Icon/disk_storage.svg")));
        m_writeButton->setIcon(QIcon(QStringLiteral(":/Icon/disk_save.svg")));
        m_refreshButton->setStyleSheet(buildToolButtonStyle());
        m_readButton->setStyleSheet(buildToolButtonStyle());
        m_writeButton->setStyleSheet(buildToolButtonStyle());
        m_partitionStartButton->setStyleSheet(buildToolButtonStyle());
        // 写回保留独立危险语义，保护开关和写入前确认仍由原逻辑控制。
        ks::ui::ApplyFlatButtonTheme(m_writeButton, ks::ui::FlatButtonTone::Danger,
            ks::ui::FlatButtonAppearance::Solid);

        // offsetHelpText：读取偏移的进制说明，同时用作偏移框的悬停提示与保护行右侧的说明文字。
        const QString offsetHelpText = QStringLiteral("偏移是磁盘内的字节位置，不带 0x 也按十六进制");

        // 读取偏移：地址类数值，页面所有回填都写成 0x 形式，手工输入不带 0x 时也按十六进制解析。
        // 本页会写盘：照着框里的样子清空重打 100000，若按十进制读会落到磁盘另一个位置，
        // 所以默认进制固定为 16（与原 ParseNumericText 十六进制默认一致，0x 前缀恒为十六进制）。
        // 默认值 0 按 16 位十六进制补零显示，占位提示由输入框自己写出进制规则。
        m_offsetEdit = new ks::ui::NumericValueEdit(m_toolbarWidget, 16);
        m_offsetEdit->setHexDigits(16);
        m_offsetEdit->setValue(0);
        m_offsetEdit->setMinimumWidth(190);
        m_offsetEdit->setToolTip(offsetHelpText);
        // 磁盘读取参数属于工作台外部表单，专业 HEX 视图继续维护自身输入行为。
        ks::ui::StyleStandaloneInput(m_offsetEdit);

        m_lengthSpin = new QSpinBox(m_toolbarWidget);
        m_lengthSpin->setRange(512, 1024 * 1024);
        m_lengthSpin->setSingleStep(512);
        m_lengthSpin->setValue(4096);
        m_lengthSpin->setSuffix(QStringLiteral(" B"));
        ks::ui::StyleStandaloneInput(m_lengthSpin);

        m_readOnlyCheck = new QCheckBox(QStringLiteral("只读保护"), m_toolbarWidget);
        m_readOnlyCheck->setChecked(true);
        m_readOnlyCheck->setToolTip(QStringLiteral("开启时禁用 HEX 编辑和写回按钮"));

        m_requireAlignedCheck = new QCheckBox(QStringLiteral("R0 强制扇区对齐"), m_toolbarWidget);
        m_requireAlignedCheck->setChecked(true);
        m_requireAlignedCheck->setEnabled(false);
        m_requireAlignedCheck->setToolTip(QStringLiteral("所有访问层都由 R0 强制按逻辑扇区对齐，界面不能关闭此保护"));

        // offsetHelpLabel：偏移进制说明，占用保护行右侧的剩余宽度，不为它再加一行；
        // 可换行，窄窗口下折行而不撑出横向滚动，颜色由共享次级文字绑定拥有。
        auto* offsetHelpLabel = new QLabel(offsetHelpText, m_toolbarWidget);
        offsetHelpLabel->setWordWrap(true);
        ks::ui::StyleParameterSecondaryText(offsetHelpLabel);

        m_toolbarLayout->addWidget(new QLabel(QStringLiteral("磁盘"), m_toolbarWidget), 0);
        m_toolbarLayout->addWidget(m_diskCombo, 2);
        m_toolbarLayout->addWidget(new QLabel(QStringLiteral("访问层"), m_toolbarWidget), 0);
        m_toolbarLayout->addWidget(m_backendCombo, 0);
        m_toolbarLayout->addWidget(m_refreshButton, 0);
        rangeLayout->addWidget(new QLabel(QStringLiteral("偏移"), m_toolbarWidget), 0);
        rangeLayout->addWidget(m_offsetEdit, 1);
        rangeLayout->addWidget(new QLabel(QStringLiteral("长度"), m_toolbarWidget), 0);
        rangeLayout->addWidget(m_lengthSpin, 0);
        rangeLayout->addWidget(m_partitionStartButton, 0);
        rangeLayout->addWidget(m_readButton, 0);
        rangeLayout->addWidget(m_writeButton, 0);
        protectionLayout->addWidget(m_readOnlyCheck, 0);
        protectionLayout->addWidget(m_requireAlignedCheck, 0);
        protectionLayout->addWidget(offsetHelpLabel, 1);
        ks::ui::NormalizeToolbarRow(m_toolbarLayout);
        ks::ui::NormalizeToolbarRow(rangeLayout);
        ks::ui::NormalizeToolbarRow(protectionLayout);
        ks::ui::StyleParameterFields(m_toolbarWidget);
    }

    void DiskEditorTab::initializeLayoutPanels()
    {
        m_mainSplitter = new QSplitter(Qt::Horizontal, this);
        m_rootLayout->addWidget(m_mainSplitter, 1);

        QWidget* leftPanel = new QWidget(m_mainSplitter);
        QVBoxLayout* leftLayout = new QVBoxLayout(leftPanel);
        leftLayout->setContentsMargins(16, 16, 16, 16);
        leftLayout->setSpacing(12);
        ks::ui::StylePrimaryContentPanel(leftPanel, false);

        m_diskMapWidget = new DiskMapWidget(leftPanel);
        leftLayout->addWidget(m_diskMapWidget, 0);

        m_partitionTable = new ks::ui::VisibleTableWidget(leftPanel);
        m_partitionTable->setColumnCount(7);
        m_partitionTable->setHorizontalHeaderLabels({
            QStringLiteral("#"),
            QStringLiteral("名称"),
            QStringLiteral("类型"),
            QStringLiteral("卷/盘符"),
            QStringLiteral("起始偏移"),
            QStringLiteral("容量"),
            QStringLiteral("标记")
            });
        m_partitionTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_partitionTable->setSelectionMode(QAbstractItemView::SingleSelection);
        m_partitionTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_partitionTable->setAlternatingRowColors(true);
        m_partitionTable->verticalHeader()->setVisible(false);
        m_partitionTable->horizontalHeader()->setStretchLastSection(true);
        m_partitionTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        m_partitionTable->setStyleSheet(buildTableStyle());
        installDiskEditorTableCopyMenu(m_partitionTable);
        // 分区表是 HEX 跳转选择器，已有复制菜单，隐藏无关快照。
        ks::ui::SetTableActionBarMode(m_partitionTable, ks::ui::TableActionBarMode::None);
        leftLayout->addWidget(m_partitionTable, 0);

        m_hexEditor = new ks::ui::HexView(leftPanel);
        // 逐页引导目标：十六进制区（“卷映射”页引导）。
        m_hexEditor->setProperty("ks_tour_target", QStringLiteral("ks_misc_disk_hex"));
        m_hexEditor->setEditable(false);
        m_hexEditor->setBytesPerRow(16);
        leftLayout->addWidget(m_hexEditor, 1);

        m_advancedTabs = new QTabWidget(leftPanel);
        ks::ui::StylePageTabsContentFrame(m_advancedTabs);
        initializeAdvancedPanels(m_advancedTabs);
        leftLayout->addWidget(m_advancedTabs, 1);

        QWidget* rightPanel = new QWidget(m_mainSplitter);
        QVBoxLayout* rightLayout = new QVBoxLayout(rightPanel);
        rightLayout->setContentsMargins(16, 16, 16, 16);
        rightLayout->setSpacing(12);
        ks::ui::StylePrimaryContentPanel(rightPanel, false);

        QGroupBox* diskSummaryGroup = new QGroupBox(QStringLiteral("磁盘摘要"), rightPanel);
        // 逐页引导目标：磁盘摘要分区（“健康/能力”页引导）。
        diskSummaryGroup->setProperty("ks_tour_target", QStringLiteral("ks_misc_disk_summary"));
        ks::ui::StylePrimaryGroup(diskSummaryGroup);
        QVBoxLayout* diskSummaryLayout = new QVBoxLayout(diskSummaryGroup);
        m_diskSummaryLabel = new QLabel(QStringLiteral("等待磁盘枚举..."), diskSummaryGroup);
        m_diskSummaryLabel->setWordWrap(true);
        m_diskSummaryLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        diskSummaryLayout->addWidget(m_diskSummaryLabel);
        ks::ui::StyleParameterSection(diskSummaryGroup);
        rightLayout->addWidget(diskSummaryGroup, 0);

        QGroupBox* partitionDetailGroup = new QGroupBox(QStringLiteral("分区详情"), rightPanel);
        ks::ui::StylePrimaryGroup(partitionDetailGroup);
        QVBoxLayout* partitionDetailLayout = new QVBoxLayout(partitionDetailGroup);
        m_partitionDetailLabel = new QLabel(QStringLiteral("尚未选择分区。"), partitionDetailGroup);
        m_partitionDetailLabel->setWordWrap(true);
        m_partitionDetailLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        partitionDetailLayout->addWidget(m_partitionDetailLabel);
        ks::ui::StyleParameterSection(partitionDetailGroup);
        rightLayout->addWidget(partitionDetailGroup, 0);

        QGroupBox* logGroup = new QGroupBox(QStringLiteral("操作日志"), rightPanel);
        ks::ui::StylePrimaryGroup(logGroup);
        QVBoxLayout* logLayout = new QVBoxLayout(logGroup);
        m_logEdit = new CodeEditorWidget(logGroup);
        m_logEdit->setReadOnly(true);
        // 日志主题、工具和原文追加由共享外壳处理。
        logLayout->addWidget(m_logEdit, 1);
        ks::ui::StyleParameterSection(logGroup);
        rightLayout->addWidget(logGroup, 1);

        m_mainSplitter->addWidget(leftPanel);
        m_mainSplitter->addWidget(rightPanel);
        m_mainSplitter->setStretchFactor(0, 4);
        m_mainSplitter->setStretchFactor(1, 1);
        m_mainSplitter->setSizes({ 980, 300 });
    }

    void DiskEditorTab::initializeAdvancedPanels(QWidget* parent)
    {
        // 高级页保持只读分析与工具操作分离，减少误写盘入口。
        QWidget* structurePage = new QWidget(parent);
        QVBoxLayout* structureLayout = new QVBoxLayout(structurePage);
        structureLayout->setContentsMargins(4, 4, 4, 4);
        structureLayout->setSpacing(6);

        QHBoxLayout* structureToolbar = new QHBoxLayout();
        m_analyzeButton = new QPushButton(QStringLiteral("刷新结构解析"), structurePage);
        m_analyzeButton->setIcon(QIcon(QStringLiteral(":/Icon/disk_analyze.svg")));
        m_analyzeButton->setStyleSheet(buildToolButtonStyle());
        structureToolbar->addWidget(m_analyzeButton, 0);
        structureToolbar->addWidget(new QLabel(QStringLiteral("解析 MBR/GPT/启动扇区，校验 CRC，并映射卷/盘符。"), structurePage), 1);
        ks::ui::NormalizeToolbarRow(structureToolbar);
        structureLayout->addLayout(structureToolbar);

        m_structureTable = createReadOnlyTable(structurePage, {
            QStringLiteral("分组"),
            QStringLiteral("字段"),
            QStringLiteral("值"),
            QStringLiteral("偏移"),
            QStringLiteral("长度"),
            QStringLiteral("等级"),
            QStringLiteral("说明")
            });
        // 逐页引导目标：结构字段表（“结构解析”页引导）。
        m_structureTable->setProperty("ks_tour_target", QStringLiteral("ks_misc_disk_structure_table"));
        // 解析出的字段映射是静态磁盘结构，不需要冻结对比栏。
        ks::ui::SetTableActionBarMode(m_structureTable, ks::ui::TableActionBarMode::None);
        structureLayout->addWidget(m_structureTable, 1);
        m_navigationTabs.add(kDiskEditorTabNavigation[0], m_advancedTabs, structurePage, QIcon(QStringLiteral(":/Icon/disk_analyze.svg")));

        QWidget* volumePage = new QWidget(parent);
        QVBoxLayout* volumeLayout = new QVBoxLayout(volumePage);
        volumeLayout->setContentsMargins(4, 4, 4, 4);
        m_volumeTable = createReadOnlyTable(volumePage, {
            QStringLiteral("卷"),
            QStringLiteral("盘符/挂载点"),
            QStringLiteral("设备路径"),
            QStringLiteral("文件系统"),
            QStringLiteral("卷标"),
            QStringLiteral("起始偏移"),
            QStringLiteral("长度")
            });
        // 逐页引导目标：卷映射表（“卷映射”页引导）。
        m_volumeTable->setProperty("ks_tour_target", QStringLiteral("ks_misc_disk_volume_table"));
        // 所选磁盘的卷映射小表是定位信息，隐藏重复工具条。
        ks::ui::SetTableActionBarMode(m_volumeTable, ks::ui::TableActionBarMode::None);
        volumeLayout->addWidget(m_volumeTable, 1);
        m_navigationTabs.add(kDiskEditorTabNavigation[1], m_advancedTabs, volumePage, QIcon(QStringLiteral(":/Icon/disk_volume.svg")));

        QWidget* healthPage = new QWidget(parent);
        QVBoxLayout* healthLayout = new QVBoxLayout(healthPage);
        healthLayout->setContentsMargins(4, 4, 4, 4);
        m_healthTable = createReadOnlyTable(healthPage, {
            QStringLiteral("类别"),
            QStringLiteral("项目"),
            QStringLiteral("值"),
            QStringLiteral("等级"),
            QStringLiteral("说明")
            });
        // 逐页引导目标：健康与能力表（“健康/能力”页引导）。
        m_healthTable->setProperty("ks_tour_target", QStringLiteral("ks_misc_disk_health_table"));
        // 健康与能力键值摘要不需要快照对比栏。
        ks::ui::SetTableActionBarMode(m_healthTable, ks::ui::TableActionBarMode::None);
        healthLayout->addWidget(m_healthTable, 1);
        m_navigationTabs.add(kDiskEditorTabNavigation[2], m_advancedTabs, healthPage, QIcon(QStringLiteral(":/Icon/disk_health.svg")));

        auto* fileSystemForensicsPanel = new DiskFileSystemForensicsPanel(
            [this]() -> std::optional<DiskForensicsSelection>
            {
                const DiskDeviceInfo* disk = currentDisk();
                const DiskPartitionInfo* partition = currentPartition();
                if (disk == nullptr
                    || partition == nullptr
                    || partition->lengthBytes == 0U
                    || partition->kind == DiskPartitionKind::Unallocated)
                {
                    return std::nullopt;
                }
                DiskForensicsSelection selection;
                selection.diskIndex = disk->diskIndex;
                selection.backend = currentRawBackend();
                selection.partitionOffset = partition->offsetBytes;
                selection.partitionLength = partition->lengthBytes;
                selection.logicalSectorSize = disk->bytesPerSector;
                selection.backendMask = disk->rawBackendMask;
                selection.capabilityFlags = disk->rawCapabilityFlags;
                selection.displayText = QStringLiteral("%1 / %2")
                    .arg(disk->devicePath)
                    .arg(partition->name);
                return selection;
            },
            [this](const std::uint64_t absoluteOffset)
            {
                m_offsetEdit->setValue(absoluteOffset);
                readCurrentRangeAsync(QStringLiteral("文件系统取证跳转读取"));
            },
            parent);
        m_navigationTabs.add(kDiskEditorTabNavigation[3], m_advancedTabs, fileSystemForensicsPanel, QIcon(QStringLiteral(":/Icon/disk_volume.svg")));

        // “搜索/镜像/扫描”子页：参数页、执行、进度与结果都在独立模块中，导航描述符保持不变。
        QWidget* toolPage = createRangeToolsPanel(parent);
        m_navigationTabs.add(kDiskEditorTabNavigation[4], m_advancedTabs, toolPage, QIcon(QStringLiteral(":/Icon/disk_tools.svg")));
    }

    QWidget* DiskEditorTab::createRangeToolsPanel(QWidget* parent)
    {
        // 宿主回调：子页通过它们读取当前磁盘/分区/读取范围，并共用本页的忙碌状态、日志与状态栏。
        DiskRangeToolsHost host;
        host.currentDisk = [this]() { return currentDisk(); };
        host.currentPartition = [this]() { return currentPartition(); };
        host.currentReadRange = [this]() -> std::pair<std::uint64_t, std::uint64_t>
        {
            // 与拆分前相同：顶部偏移无效时回退到已加载缓冲的起点，长度取读取长度。
            // offsetValid：偏移框文本是否合法（不带 0x 也按十六进制）；offset：解析出的字节偏移。
            bool offsetValid = false;
            std::uint64_t offset = m_offsetEdit->value(&offsetValid);
            if (!offsetValid)
            {
                offset = m_loadedBaseOffset;
            }
            return { offset, static_cast<std::uint64_t>(m_lengthSpin->value()) };
        };
        host.readOnlyProtected = [this]() { return m_readOnlyCheck->isChecked(); };
        host.requireSectorAligned = [this]() { return m_requireAlignedCheck->isChecked(); };

        // 忙碌状态：与读取/写回/刷新共用 m_busy，任一后台任务进行时其它入口禁用。
        host.tryBeginBusy = [this]()
        {
            if (m_busy)
            {
                return false;
            }
            m_busy = true;
            setControlsEnabledForBusy(true);
            return true;
        };
        host.endBusy = [this]()
        {
            m_busy = false;
            setControlsEnabledForBusy(false);
        };

        // 日志、状态栏、跳转读取与写盘后的结构刷新。
        host.appendLog = [this](const QString& message) { appendLog(message); };
        host.setStatus = [this](const QString& text) { m_statusLabel->setText(text); };
        host.jumpToOffset = [this](const std::uint64_t absoluteOffset)
        {
            m_offsetEdit->setValue(absoluteOffset);
            readCurrentRangeAsync(QStringLiteral("搜索结果跳转读取"));
        };
        host.refreshStructureAfterWrite = [this]()
        {
            refreshStructureReportAsync(QStringLiteral("导入后刷新结构解析"));
        };
        m_rangeToolsPanel = new DiskRangeToolsPanel(std::move(host), parent);
        return m_rangeToolsPanel;
    }

    void DiskEditorTab::initializeConnections()
    {
        connect(m_refreshButton, &QPushButton::clicked, this, [this]()
        {
            refreshDiskListAsync(true);
        });

        connect(m_diskCombo, &QComboBox::currentIndexChanged, this, [this](const int index)
        {
            Q_UNUSED(index);
            invalidateCapturedRange();
            m_structureReport = DiskStructureReport{};
            updateDiskSummary();
            rebuildRawBackendSelector();
            rebuildPartitionTable();
            rebuildStructureTable();
            rebuildVolumeTable();
            rebuildHealthTable();
            const DiskDeviceInfo* disk = currentDisk();
            if (disk != nullptr)
            {
                m_diskMapWidget->setDisk(*disk);
                if (!disk->partitions.empty())
                {
                    m_diskMapWidget->setSelectedPartitionIndex(disk->partitions.front().tableIndex);
                }
                appendLog(QStringLiteral("切换到 %1。").arg(disk->devicePath));
                refreshStructureReportAsync(QStringLiteral("切换磁盘自动解析"));
            }
            else
            {
                m_diskMapWidget->clearDisk();
            }
        });

        connect(m_diskMapWidget, &DiskMapWidget::partitionActivated, this, [this](const int partitionIndex)
        {
            syncPartitionSelection(partitionIndex, true);
        });

        connect(m_partitionTable, &QTableWidget::currentCellChanged, this,
            [this](const int currentRow, const int currentColumn, const int previousRow, const int previousColumn)
        {
            Q_UNUSED(currentColumn);
            Q_UNUSED(previousRow);
            Q_UNUSED(previousColumn);
            if (currentRow < 0)
            {
                return;
            }
            QTableWidgetItem* item = m_partitionTable->item(currentRow, kPartitionColumnNumber);
            if (item == nullptr)
            {
                return;
            }
            syncPartitionSelection(item->data(Qt::UserRole).toInt(), false);
        });

        connect(m_partitionStartButton, &QPushButton::clicked, this, [this]()
        {
            const DiskPartitionInfo* partition = currentPartition();
            if (partition == nullptr)
            {
                appendLog(QStringLiteral("未选择分区，无法跳转到分区起点。"));
                return;
            }
            m_offsetEdit->setValue(partition->offsetBytes);
            readCurrentRangeAsync(QStringLiteral("读取当前分区起点"));
        });

        connect(m_readButton, &QPushButton::clicked, this, [this]()
        {
            readCurrentRangeAsync(QStringLiteral("手动读取"));
        });

        connect(m_backendCombo, &QComboBox::currentIndexChanged, this, [this](const int index)
        {
            Q_UNUSED(index);
            invalidateCapturedRange();
            appendLog(QStringLiteral("磁盘访问层切换为：%1。")
                .arg(m_backendCombo->currentText()));
        });

        connect(m_writeButton, &QPushButton::clicked, this, [this]()
        {
            writeCurrentBuffer();
        });

        connect(m_readOnlyCheck, &QCheckBox::toggled, this, [this](const bool checked)
        {
            if (m_hexEditor != nullptr)
            {
                m_hexEditor->setEditable(!checked);
            }
            if (m_writeButton != nullptr)
            {
                m_writeButton->setEnabled(!checked && !m_busy && hasWritableCapture());
            }
            if (m_rangeToolsPanel != nullptr)
            {
                // 子页据此刷新“导入写盘”的确认勾选与危险按钮可用状态。
                m_rangeToolsPanel->setReadOnlyProtection(checked);
            }
            appendLog(checked
                ? QStringLiteral("只读保护已开启，HEX 编辑和写回被禁用。")
                : QStringLiteral("只读保护已关闭，允许编辑当前缓冲；写盘仍需要二次确认。"));
        });

        connect(m_hexEditor, &ks::ui::HexView::byteEdited, this,
            [this](const std::uint64_t absoluteAddress, const std::uint8_t oldValue, const std::uint8_t newValue)
        {
            updateDirtyState(true);
            appendLog(QStringLiteral("编辑字节 %1: %2 -> %3")
                .arg(HexOffsetText(absoluteAddress))
                .arg(oldValue, 2, 16, QChar('0'))
                .arg(newValue, 2, 16, QChar('0'))
                .toUpper());
        });

        connect(m_analyzeButton, &QPushButton::clicked, this, [this]()
        {
            refreshStructureReportAsync(QStringLiteral("手动刷新结构解析"));
        });

        ks::ui::InstallKeyboardItemActivation(m_structureTable);
        connect(m_structureTable, &QTableWidget::cellDoubleClicked, this,
            [this](const int row, const int column)
        {
            Q_UNUSED(column);
            QTableWidgetItem* item = m_structureTable->item(row, kStructureColumnOffset);
            if (item == nullptr)
            {
                return;
            }
            const std::uint64_t offset = item->data(Qt::UserRole).toULongLong();
            m_offsetEdit->setValue(offset);
            readCurrentRangeAsync(QStringLiteral("结构字段跳转读取"));
        });

        ks::ui::InstallKeyboardItemActivation(m_volumeTable);
        connect(m_volumeTable, &QTableWidget::cellDoubleClicked, this,
            [this](const int row, const int column)
        {
            Q_UNUSED(column);
            QTableWidgetItem* item = m_volumeTable->item(row, 5);
            if (item == nullptr)
            {
                return;
            }
            const std::uint64_t offset = item->data(Qt::UserRole).toULongLong();
            m_offsetEdit->setValue(offset);
            readCurrentRangeAsync(QStringLiteral("卷映射跳转读取"));
        });
        // “搜索/镜像/扫描”子页的按钮、命中表跳转等连接由 DiskRangeToolsPanel 自己完成。
    }

    void DiskEditorTab::refreshDiskListAsync(const bool forceRefresh)
    {
        if (m_busy)
        {
            appendLog(QStringLiteral("当前已有后台任务，刷新请求被忽略。"));
            return;
        }

        m_busy = true;
        setControlsEnabledForBusy(true);
        if (m_statusLabel != nullptr)
        {
            m_statusLabel->setText(forceRefresh ? QStringLiteral("状态：正在刷新磁盘列表...") : QStringLiteral("状态：正在枚举磁盘..."));
        }
        // 打开页面的首次枚举与手动刷新都显示进度行（枚举完成会接着结构解析，进度行连续显示）。
        beginPageProgress(PageProgressKind::Enumerate);

        QPointer<DiskEditorTab> safeThis(this);
        std::thread([safeThis]()
        {
            std::vector<DiskDeviceInfo> disks;
            QString errorText;
            DiskEditorBackend::enumerateDisks(disks, errorText);

            if (safeThis.isNull())
            {
                return;
            }

            const bool invokeOk = QMetaObject::invokeMethod(
                safeThis.data(),
                [safeThis, disks = std::move(disks), errorText]() mutable
                {
                    if (safeThis.isNull())
                    {
                        return;
                    }
                    safeThis->applyDiskList(std::move(disks), errorText);
                },
                Qt::QueuedConnection);
            if (!invokeOk && !safeThis.isNull())
            {
                QMetaObject::invokeMethod(
                    safeThis.data(),
                    [safeThis]()
                    {
                        if (!safeThis.isNull())
                        {
                            safeThis->m_busy = false;
                            safeThis->setControlsEnabledForBusy(false);
                            safeThis->finishPageProgress(PageProgressKind::Enumerate);
                        }
                    },
                    Qt::QueuedConnection);
            }
        }).detach();
    }

    void DiskEditorTab::applyDiskList(std::vector<DiskDeviceInfo> disks, const QString& errorText)
    {
        const QList<QTableView*> diskEditorTables = {
            m_partitionTable,
            m_structureTable,
            m_volumeTable,
            m_healthTable
        };
        if (ks::ui::IsTableUiCommitBlockedByContextMenu(diskEditorTables))
        {
            const QPointer<DiskEditorTab> safeThis(this);
            ks::ui::DeferTableUiCommitIfContextMenuOpen(
                this,
                QStringLiteral("disk-editor-device-list-apply"),
                diskEditorTables,
                [safeThis, disks = std::move(disks), errorText]() mutable
                {
                    if (!safeThis.isNull())
                    {
                        safeThis->applyDiskList(
                            std::move(disks),
                            errorText);
                    }
                });
            return;
        }

        invalidateCapturedRange();
        m_disks = std::move(disks);
        m_diskCombo->blockSignals(true);
        m_diskCombo->clear();
        for (int index = 0; index < static_cast<int>(m_disks.size()); ++index)
        {
            const DiskDeviceInfo& disk = m_disks[static_cast<std::size_t>(index)];
            m_diskCombo->addItem(disk.displayName.isEmpty() ? disk.devicePath : disk.displayName, index);
        }
        m_diskCombo->blockSignals(false);

        if (!m_disks.empty())
        {
            m_diskCombo->setCurrentIndex(0);
            updateDiskSummary();
            rebuildRawBackendSelector();
            rebuildPartitionTable();
            m_diskMapWidget->setDisk(m_disks.front());
            if (!m_disks.front().partitions.empty())
            {
                m_diskMapWidget->setSelectedPartitionIndex(m_disks.front().partitions.front().tableIndex);
            }
            m_statusLabel->setText(QStringLiteral("状态：已枚举 %1 个磁盘。").arg(static_cast<int>(m_disks.size())));
            appendLog(QStringLiteral("磁盘枚举完成，共 %1 个条目。").arg(static_cast<int>(m_disks.size())));
        }
        else
        {
            m_diskMapWidget->clearDisk();
            m_partitionTable->setRowCount(0);
            m_hexEditor->clearBuffer();
            m_structureReport = DiskStructureReport{};
            rebuildStructureTable();
            rebuildVolumeTable();
            rebuildHealthTable();
            // 失败时先收起进度行，再弹出提权/失败提示，避免提示期间仍显示“正在枚举”。
            finishPageProgress(PageProgressKind::Enumerate);
            (void)ks::ui::promptForPrivilegeFailure(this, QStringLiteral("枚举物理磁盘"), errorText);
            m_statusLabel->setText(QStringLiteral("状态：磁盘枚举失败：%1").arg(errorText));
            appendLog(QStringLiteral("磁盘枚举失败：%1").arg(errorText));
        }

        m_busy = false;
        setControlsEnabledForBusy(false);

        if (!m_disks.empty())
        {
            refreshStructureReportAsync(QStringLiteral("枚举完成自动解析"));
        }
        // 枚举这一轮收尾：结构解析已接手进度行时这里不做任何事，未接手时收起进度行。
        finishPageProgress(PageProgressKind::Enumerate);
    }

    const DiskDeviceInfo* DiskEditorTab::currentDisk() const
    {
        if (m_diskCombo == nullptr)
        {
            return nullptr;
        }
        if (!m_diskCombo->currentData().isValid())
        {
            return nullptr;
        }
        const int diskVectorIndex = m_diskCombo->currentData().toInt();
        if (diskVectorIndex < 0 || diskVectorIndex >= static_cast<int>(m_disks.size()))
        {
            return nullptr;
        }
        return &m_disks[static_cast<std::size_t>(diskVectorIndex)];
    }

    const DiskPartitionInfo* DiskEditorTab::currentPartition() const
    {
        const DiskDeviceInfo* disk = currentDisk();
        if (disk == nullptr || m_selectedPartitionIndex < 0)
        {
            return nullptr;
        }

        for (const DiskPartitionInfo& partition : disk->partitions)
        {
            if (partition.tableIndex == m_selectedPartitionIndex)
            {
                return &partition;
            }
        }
        return nullptr;
    }

    void DiskEditorTab::rebuildRawBackendSelector()
    {
        if (m_backendCombo == nullptr)
        {
            return;
        }

        const QSignalBlocker blocker(m_backendCombo);
        m_backendCombo->clear();
        const DiskDeviceInfo* disk = currentDisk();
        const std::uint32_t backendMask = disk == nullptr ? 1U : disk->rawBackendMask;
        if ((backendMask & 0x1U) != 0U)
        {
            m_backendCombo->addItem(
                QStringLiteral("Windows 存储栈"),
                static_cast<int>(KSWORD_ARK_RAW_DISK_BACKEND_WINDOWS_STACK));
        }
        if ((backendMask & 0x2U) != 0U)
        {
            m_backendCombo->addItem(
                QStringLiteral("存储端口直达"),
                static_cast<int>(KSWORD_ARK_RAW_DISK_BACKEND_STORAGE_PORT));
        }
        if ((backendMask & 0x4U) != 0U)
        {
            m_backendCombo->addItem(
                QStringLiteral("离线控制器直达"),
                static_cast<int>(KSWORD_ARK_RAW_DISK_BACKEND_CONTROLLER));
        }
        if (m_backendCombo->count() == 0)
        {
            m_backendCombo->addItem(
                QStringLiteral("Windows 存储栈"),
                static_cast<int>(KSWORD_ARK_RAW_DISK_BACKEND_WINDOWS_STACK));
        }
        m_backendCombo->setCurrentIndex(0);
        if (disk != nullptr)
        {
            m_backendCombo->setToolTip(disk->rawBackendDetail);
        }
    }

    unsigned long DiskEditorTab::currentRawBackend() const
    {
        if (m_backendCombo == nullptr
            || !m_backendCombo->currentData().isValid())
        {
            return KSWORD_ARK_RAW_DISK_BACKEND_WINDOWS_STACK;
        }
        return static_cast<unsigned long>(
            m_backendCombo->currentData().toULongLong());
    }

    void DiskEditorTab::updateDiskSummary()
    {
        const DiskDeviceInfo* disk = currentDisk();
        if (disk == nullptr)
        {
            m_diskSummaryLabel->setText(QStringLiteral("未选择磁盘。"));
            return;
        }

        m_diskSummaryLabel->setText(
            QStringLiteral(
                "设备：%1\n"
                "型号：%2\n"
                "厂商：%3\n"
                "序列号：%4\n"
                "总线：%5\n"
                "介质：%6\n"
                "容量：%7 (%8 字节)\n"
                "分区表：%9\n"
                "逻辑扇区：%10 B\n"
                "物理扇区：%11 B\n"
                "打开状态：%12\n"
                "访问层预检：%13")
            .arg(disk->devicePath)
            .arg(disk->model.isEmpty() ? QStringLiteral("<未知>") : disk->model)
            .arg(disk->vendor.isEmpty() ? QStringLiteral("<未知>") : disk->vendor)
            .arg(disk->serial.isEmpty() ? QStringLiteral("<未知>") : disk->serial)
            .arg(disk->busType.isEmpty() ? QStringLiteral("<未知>") : disk->busType)
            .arg(disk->mediaType.isEmpty() ? QStringLiteral("<未知>") : disk->mediaType)
            .arg(DiskEditorBackend::formatBytes(disk->sizeBytes))
            .arg(static_cast<qulonglong>(disk->sizeBytes))
            .arg(DiskEditorBackend::partitionStyleText(disk->partitionStyle))
            .arg(disk->bytesPerSector)
            .arg(disk->physicalBytesPerSector == 0 ? disk->bytesPerSector : disk->physicalBytesPerSector)
            .arg(disk->openErrorText.isEmpty() ? QStringLiteral("可读") : disk->openErrorText)
            .arg(disk->rawBackendDetail.isEmpty()
                ? QStringLiteral("未返回 R0 预检")
                : disk->rawBackendDetail));
    }

    void DiskEditorTab::rebuildPartitionTable()
    {
        const DiskDeviceInfo* disk = currentDisk();
        m_partitionTable->setRowCount(0);
        m_selectedPartitionIndex = -1;
        m_partitionDetailLabel->setText(QStringLiteral("尚未选择分区。"));

        if (disk == nullptr)
        {
            return;
        }

        m_partitionTable->setRowCount(static_cast<int>(disk->partitions.size()));
        for (int row = 0; row < static_cast<int>(disk->partitions.size()); ++row)
        {
            const DiskPartitionInfo& partition = disk->partitions[static_cast<std::size_t>(row)];

            QTableWidgetItem* numberItem = makeReadOnlyItem(partition.partitionNumber == 0
                ? QStringLiteral("-")
                : QString::number(partition.partitionNumber));
            numberItem->setData(Qt::UserRole, partition.tableIndex);
            m_partitionTable->setItem(row, kPartitionColumnNumber, numberItem);
            m_partitionTable->setItem(row, kPartitionColumnName, makeReadOnlyItem(partition.name));
            m_partitionTable->setItem(row, kPartitionColumnType, makeReadOnlyItem(partition.typeText));
            m_partitionTable->setItem(row, kPartitionColumnVolume, makeReadOnlyItem(partition.volumeHint));
            m_partitionTable->setItem(row, kPartitionColumnOffset, makeReadOnlyItem(HexOffsetText(partition.offsetBytes)));
            m_partitionTable->setItem(row, kPartitionColumnLength, makeReadOnlyItem(DiskEditorBackend::formatBytes(partition.lengthBytes)));
            m_partitionTable->setItem(row, kPartitionColumnFlags, makeReadOnlyItem(partition.flagsText));
        }

        m_partitionTable->resizeColumnsToContents();
        if (!disk->partitions.empty())
        {
            syncPartitionSelection(disk->partitions.front().tableIndex, false);
        }
    }

    void DiskEditorTab::rebuildVolumeHints()
    {
        // m_disks 中的分区缓存用于 UI 展示，卷映射只回填当前磁盘。
        const int diskVectorIndex = (m_diskCombo == nullptr || !m_diskCombo->currentData().isValid())
            ? -1
            : m_diskCombo->currentData().toInt();
        if (diskVectorIndex < 0 || diskVectorIndex >= static_cast<int>(m_disks.size()))
        {
            return;
        }

        DiskDeviceInfo& disk = m_disks[static_cast<std::size_t>(diskVectorIndex)];
        const int previousSelection = m_selectedPartitionIndex;
        for (DiskPartitionInfo& partition : disk.partitions)
        {
            partition.volumeHint = findVolumeHintForPartition(partition, m_structureReport.volumes);
        }

        rebuildPartitionTable();
        if (previousSelection >= 0)
        {
            syncPartitionSelection(previousSelection, false);
        }
    }

    void DiskEditorTab::syncPartitionSelection(const int partitionIndex, const bool focusHex)
    {
        const DiskDeviceInfo* disk = currentDisk();
        if (disk == nullptr)
        {
            return;
        }

        const DiskPartitionInfo* selected = nullptr;
        for (const DiskPartitionInfo& partition : disk->partitions)
        {
            if (partition.tableIndex == partitionIndex)
            {
                selected = &partition;
                break;
            }
        }
        if (selected == nullptr)
        {
            return;
        }

        m_selectedPartitionIndex = partitionIndex;
        m_diskMapWidget->setSelectedPartitionIndex(partitionIndex);

        for (int row = 0; row < m_partitionTable->rowCount(); ++row)
        {
            QTableWidgetItem* item = m_partitionTable->item(row, kPartitionColumnNumber);
            if (item != nullptr && item->data(Qt::UserRole).toInt() == partitionIndex)
            {
                if (m_partitionTable->currentRow() != row)
                {
                    QSignalBlocker tableSignalBlocker(m_partitionTable);
                    m_partitionTable->setCurrentCell(row, 0);
                }
                break;
            }
        }

        m_offsetEdit->setValue(selected->offsetBytes);
        m_partitionDetailLabel->setText(
            QStringLiteral(
                "名称：%1\n"
                "类型：%2\n"
                "分区号：%3\n"
                "起始偏移：%4 (%5)\n"
                "长度：%6 (%7 字节)\n"
                "结束偏移：%8\n"
                "样式：%9\n"
                "唯一标识：%10\n"
                "卷提示：%11\n"
                "标记：%12")
            .arg(selected->name.isEmpty() ? QStringLiteral("<未命名>") : selected->name)
            .arg(selected->typeText.isEmpty() ? QStringLiteral("<未知>") : selected->typeText)
            .arg(selected->partitionNumber == 0 ? QStringLiteral("-") : QString::number(selected->partitionNumber))
            .arg(HexOffsetText(selected->offsetBytes))
            .arg(static_cast<qulonglong>(selected->offsetBytes))
            .arg(DiskEditorBackend::formatBytes(selected->lengthBytes))
            .arg(static_cast<qulonglong>(selected->lengthBytes))
            .arg(HexOffsetText(selected->offsetBytes + selected->lengthBytes))
            .arg(DiskEditorBackend::partitionStyleText(selected->style))
            .arg(selected->uniqueIdText.isEmpty() ? QStringLiteral("-") : selected->uniqueIdText)
            .arg(selected->volumeHint.isEmpty() ? QStringLiteral("-") : selected->volumeHint)
            .arg(selected->flagsText.isEmpty() ? QStringLiteral("-") : selected->flagsText));

        if (focusHex)
        {
            readCurrentRangeAsync(QStringLiteral("点击分区读取起点"));
        }
    }

    void DiskEditorTab::refreshStructureReportAsync(const QString& reasonText)
    {
        const DiskDeviceInfo* disk = currentDisk();
        if (disk == nullptr)
        {
            appendLog(QStringLiteral("结构解析失败：未选择磁盘。"));
            return;
        }
        if (m_busy)
        {
            appendLog(QStringLiteral("结构解析请求被忽略：当前已有后台任务。"));
            return;
        }

        const DiskDeviceInfo diskSnapshot = *disk;
        const unsigned long backend = currentRawBackend();
        const std::uint64_t diskLimit = diskSnapshot.sizeBytes == 0
            ? 16ULL * 1024ULL * 1024ULL
            : diskSnapshot.sizeBytes;
        const std::uint64_t bytesToRead64 = std::min<std::uint64_t>(
            std::max<std::uint64_t>(1024ULL * 1024ULL, static_cast<std::uint64_t>(diskSnapshot.bytesPerSector) * 4096ULL),
            diskLimit);
        const std::uint32_t bytesToRead = static_cast<std::uint32_t>(std::min<std::uint64_t>(
            bytesToRead64,
            16ULL * 1024ULL * 1024ULL));

        m_busy = true;
        setControlsEnabledForBusy(true);
        // 自动解析（枚举后、切换磁盘、写回后）与手动刷新都显示进度行；只由用户操作触发，没有定时轮询。
        beginPageProgress(PageProgressKind::Structure);
        m_statusLabel->setText(QStringLiteral("状态：正在解析磁盘结构..."));
        appendLog(QStringLiteral("%1：读取前部 %2 用于结构解析。")
            .arg(reasonText)
            .arg(DiskEditorBackend::formatBytes(bytesToRead)));

        QPointer<DiskEditorTab> safeThis(this);
        std::thread([safeThis, diskSnapshot, backend, bytesToRead]()
        {
            QByteArray leadingBytes;
            QString readError;
            DiskEditorBackend::readBytesWithBackend(
                diskSnapshot.diskIndex,
                backend,
                0,
                bytesToRead,
                leadingBytes,
                readError);

            DiskStructureReport report;
            QString parseError;
            if (readError.isEmpty())
            {
                report = DiskStructureParser::buildReport(diskSnapshot, leadingBytes, parseError);
            }
            else
            {
                parseError = readError;
            }

            if (safeThis.isNull())
            {
                return;
            }

            QMetaObject::invokeMethod(
                safeThis.data(),
                [safeThis, report = std::move(report), parseError]() mutable
                {
                    if (safeThis.isNull())
                    {
                        return;
                    }
                    safeThis->applyStructureReport(std::move(report), parseError);
                },
                Qt::QueuedConnection);
        }).detach();
    }

    void DiskEditorTab::applyStructureReport(DiskStructureReport report, const QString& errorText)
    {
        const QList<QTableView*> structureTables = {
            m_structureTable,
            m_volumeTable,
            m_healthTable
        };
        if (ks::ui::IsTableUiCommitBlockedByContextMenu(structureTables))
        {
            const QPointer<DiskEditorTab> safeThis(this);
            ks::ui::DeferTableUiCommitIfContextMenuOpen(
                this,
                QStringLiteral("disk-editor-structure-report-apply"),
                structureTables,
                [safeThis, report = std::move(report), errorText]() mutable
                {
                    if (!safeThis.isNull())
                    {
                        safeThis->applyStructureReport(
                            std::move(report),
                            errorText);
                    }
                });
            return;
        }

        // 结果真正提交时才收起进度行（右键菜单延后期间保持显示），失败提示弹出前已收起。
        finishPageProgress(PageProgressKind::Structure);
        if (!errorText.isEmpty())
        {
            (void)ks::ui::promptForPrivilegeFailure(this, QStringLiteral("解析物理磁盘结构"), errorText);
            appendLog(QStringLiteral("结构解析失败：%1").arg(errorText));
            m_statusLabel->setText(QStringLiteral("状态：结构解析失败：%1").arg(errorText));
        }
        else
        {
            m_structureReport = std::move(report);
            rebuildStructureTable();
            rebuildVolumeTable();
            rebuildHealthTable();
            rebuildVolumeHints();
            for (const QString& warning : m_structureReport.warnings)
            {
                appendLog(QStringLiteral("结构解析提示：%1").arg(warning));
            }
            appendLog(QStringLiteral("结构解析完成：字段 %1，卷映射 %2，健康项 %3。")
                .arg(static_cast<int>(m_structureReport.fields.size()))
                .arg(static_cast<int>(m_structureReport.volumes.size()))
                .arg(static_cast<int>(m_structureReport.healthItems.size())));
            m_statusLabel->setText(QStringLiteral("状态：结构解析完成。"));
        }

        m_busy = false;
        setControlsEnabledForBusy(false);
    }

    void DiskEditorTab::rebuildStructureTable()
    {
        if (m_structureTable == nullptr)
        {
            return;
        }
        m_structureTable->setRowCount(static_cast<int>(m_structureReport.fields.size()));
        for (int row = 0; row < static_cast<int>(m_structureReport.fields.size()); ++row)
        {
            const DiskStructureField& field = m_structureReport.fields[static_cast<std::size_t>(row)];
            QTableWidgetItem* offsetItem = makeReadOnlyItem(HexOffsetText(field.offsetBytes));
            offsetItem->setData(Qt::UserRole, static_cast<qulonglong>(field.offsetBytes));
            m_structureTable->setItem(row, kStructureColumnGroup, makeReadOnlyItem(field.group));
            m_structureTable->setItem(row, kStructureColumnName, makeReadOnlyItem(field.name));
            m_structureTable->setItem(row, kStructureColumnValue, makeReadOnlyItem(field.value));
            m_structureTable->setItem(row, kStructureColumnOffset, offsetItem);
            m_structureTable->setItem(row, kStructureColumnSize, makeReadOnlyItem(QString::number(field.sizeBytes)));
            m_structureTable->setItem(row, kStructureColumnSeverity, makeReadOnlyItem(severityText(field.severity)));
            m_structureTable->setItem(row, kStructureColumnDetail, makeReadOnlyItem(field.detail));
            for (int column = 0; column < m_structureTable->columnCount(); ++column)
            {
                applySeverityToItem(m_structureTable->item(row, column), field.severity);
            }
        }
        m_structureTable->resizeColumnsToContents();
    }

    void DiskEditorTab::rebuildVolumeTable()
    {
        if (m_volumeTable == nullptr)
        {
            return;
        }
        m_volumeTable->setRowCount(static_cast<int>(m_structureReport.volumes.size()));
        for (int row = 0; row < static_cast<int>(m_structureReport.volumes.size()); ++row)
        {
            const DiskVolumeInfo& volume = m_structureReport.volumes[static_cast<std::size_t>(row)];
            QTableWidgetItem* offsetItem = makeReadOnlyItem(HexOffsetText(volume.offsetBytes));
            offsetItem->setData(Qt::UserRole, static_cast<qulonglong>(volume.offsetBytes));
            m_volumeTable->setItem(row, 0, makeReadOnlyItem(volume.volumeName));
            m_volumeTable->setItem(row, 1, makeReadOnlyItem(volume.mountPoints));
            m_volumeTable->setItem(row, 2, makeReadOnlyItem(volume.devicePath));
            m_volumeTable->setItem(row, 3, makeReadOnlyItem(volume.fileSystem));
            m_volumeTable->setItem(row, 4, makeReadOnlyItem(volume.label));
            m_volumeTable->setItem(row, 5, offsetItem);
            m_volumeTable->setItem(row, 6, makeReadOnlyItem(DiskEditorBackend::formatBytes(volume.lengthBytes)));
        }
        m_volumeTable->resizeColumnsToContents();
    }

    void DiskEditorTab::rebuildHealthTable()
    {
        if (m_healthTable == nullptr)
        {
            return;
        }
        m_healthTable->setRowCount(static_cast<int>(m_structureReport.healthItems.size()));
        for (int row = 0; row < static_cast<int>(m_structureReport.healthItems.size()); ++row)
        {
            const DiskHealthItem& item = m_structureReport.healthItems[static_cast<std::size_t>(row)];
            m_healthTable->setItem(row, 0, makeReadOnlyItem(item.category));
            m_healthTable->setItem(row, 1, makeReadOnlyItem(item.name));
            m_healthTable->setItem(row, 2, makeReadOnlyItem(item.value));
            m_healthTable->setItem(row, 3, makeReadOnlyItem(severityText(item.severity)));
            m_healthTable->setItem(row, 4, makeReadOnlyItem(item.detail));
            for (int column = 0; column < m_healthTable->columnCount(); ++column)
            {
                applySeverityToItem(m_healthTable->item(row, column), item.severity);
            }
        }
        m_healthTable->resizeColumnsToContents();
    }

    void DiskEditorTab::updateDirtyState(const bool dirty)
    {
        m_dirty = dirty;
        if (m_writeButton != nullptr)
        {
            m_writeButton->setEnabled(!m_readOnlyCheck->isChecked() && !m_busy && hasWritableCapture());
            m_writeButton->setText(m_dirty ? QStringLiteral("写回*") : QStringLiteral("写回"));
            m_writeButton->setIcon(QIcon(m_dirty
                ? QStringLiteral(":/Icon/disk_warning.svg")
                : QStringLiteral(":/Icon/disk_save.svg")));
        }
    }

    void DiskEditorTab::appendLog(const QString& message)
    {
        if (m_logEdit == nullptr)
        {
            return;
        }
        const QString line = QStringLiteral("[%1] %2")
            .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")))
            .arg(message);
        m_logEdit->appendRawText(line);
    }

    QString DiskEditorTab::severityText(const DiskStructureSeverity severity)
    {
        switch (severity)
        {
        case DiskStructureSeverity::Error: return QStringLiteral("错误");
        case DiskStructureSeverity::Warning: return QStringLiteral("警告");
        case DiskStructureSeverity::Info: break;
        }
        return QStringLiteral("信息");
    }

    void DiskEditorTab::setControlsEnabledForBusy(const bool busy)
    {
        if (m_refreshButton != nullptr)
        {
            m_refreshButton->setEnabled(!busy);
        }
        if (m_readButton != nullptr)
        {
            m_readButton->setEnabled(!busy);
        }
        if (m_partitionStartButton != nullptr)
        {
            m_partitionStartButton->setEnabled(!busy);
        }
        if (m_diskCombo != nullptr)
        {
            m_diskCombo->setEnabled(!busy);
        }
        if (m_backendCombo != nullptr)
        {
            m_backendCombo->setEnabled(!busy);
        }
        if (m_writeButton != nullptr)
        {
            m_writeButton->setEnabled(!busy && !m_readOnlyCheck->isChecked() && hasWritableCapture());
        }
        if (m_analyzeButton != nullptr)
        {
            m_analyzeButton->setEnabled(!busy);
        }
        if (m_rangeToolsPanel != nullptr)
        {
            // 子页按宿主忙碌状态启禁用执行、填充与文件选择；进行中任务的停止按钮不受影响。
            m_rangeToolsPanel->setHostBusy(busy);
        }
    }
}

ks::ui::PageNavigationCatalog ks::misc::DiskEditorTab::navigationCatalog(const DiskEditorTab* existing)
{
    ks::ui::PageNavigationCatalog schema;
    for (const auto& definition : kDiskEditorTabNavigation)
        schema.append(ks::ui::PageNavigationTabDescriptor(definition));
    return existing ? existing->m_navigationTabs.describe(std::move(schema)) : schema;
}
QWidget* ks::misc::DiskEditorTab::activateNavigationDescriptor(const QString& id)
{
    return m_navigationTabs.activate(id, navigationCatalog(this));
}
namespace { const bool kDiskEditorTabNavigationRegistered =
    ks::ui::RegisterTypedPageNavigationCatalog<ks::misc::DiskEditorTab>(QStringLiteral("misc.disk_editor")); }
