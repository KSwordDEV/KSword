#include "DiskRangeToolsPanel.h"

// ============================================================
// DiskRangeToolsPanel.cpp
// 作用：
// 1) 构造“搜索/镜像/扫描”子页：操作类型、目标范围、操作参数、文件四个参数分区，
//    底部固定动作栏，以及带进度条与空态说明的结果区；
// 2) 按所选操作只显示适用字段（不适用的字段整行隐藏而非置灰）；
// 3) 处理范围快速填入与文件选择。执行与结果展示见 DiskRangeToolsPanel.Run.cpp。
// ============================================================

#include "DiskEditorBackend.h"
#include "DiskEditorFormat.h"
#include "DiskEditorTableMenu.h"

#include "../../UI/CodeEditorWidget.h"
#include "../../UI/EnumValueCombo.h"
#include "../../UI/FlatButtonTheme.h"
#include "../../UI/FlatTableModel.h"
#include "../../UI/InlineProgressStrip.h"
#include "../../UI/KeyboardItemActivation.h"
#include "../../UI/NumericValueEdit.h"
#include "../../UI/ParameterForm.h"
#include "../../UI/ParameterWorkspace.h"
#include "../../UI/PrimaryPageStyle.h"
#include "../../UI/TablePresentation.h"
#include "../../UI/VisibleTableWidget.h"

#include <QAbstractProxyModel>
#include <QCheckBox>
#include <QCryptographicHash>
#include <QFileDialog>
#include <QGroupBox>
#include <QHeaderView>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSortFilterProxyModel>
#include <QVBoxLayout>

namespace
{
    using ks::misc::DiskRangeOperation;
    using ks::misc::DiskSearchDisplayRow;
    using ks::misc::diskeditor_detail::HexOffsetText;

    // 搜索结果表列索引：offset 列携带绝对地址，preview 列展示命中附近 HEX。
    constexpr int kSearchColumnIndex = 0;
    constexpr int kSearchColumnOffset = 1;
    constexpr int kSearchColumnPreview = 2;

    // 数量字段的取值范围：与拆分前的 QSpinBox 范围相同。
    constexpr quint64 kMinimumResultLimit = 1;          // kMinimumResultLimit：命中/差异上限下限。
    constexpr quint64 kMaximumResultLimit = 10000;      // kMaximumResultLimit：命中/差异上限上限。
    constexpr quint64 kDefaultResultLimit = 512;        // kDefaultResultLimit：命中/差异上限默认值。
    constexpr quint64 kMinimumScanBlock = 512;          // kMinimumScanBlock：读扫块大小下限（字节）。
    constexpr quint64 kMaximumScanBlock = 8ULL * 1024ULL * 1024ULL; // kMaximumScanBlock：读扫块大小上限（字节）。
    constexpr quint64 kDefaultScanBlock = 1024ULL * 1024ULL;        // kDefaultScanBlock：读扫块大小默认值（字节）。
    constexpr quint64 kDefaultToolLength = 0x100000ULL;            // kDefaultToolLength：工具长度默认值（1 MiB）。

    // bytesToPreviewText：把搜索结果预览字节转成空格分隔的大写 HEX。
    QString bytesToPreviewText(const QByteArray& bytes)
    {
        return QString::fromLatin1(bytes.toHex(' ')).toUpper();
    }

    // createSectionForm：
    // - 创建一个参数分区（标题 + 说明行 + 字段表单）；
    // - parent 为分区父控件，title/description 为中文源文；
    // - formOut 返回分区内的字段表单；返回分组控件。
    QGroupBox* createSectionForm(
        QWidget* parent,
        const QString& title,
        const QString& description,
        ks::ui::ParameterForm*& formOut)
    {
        auto* group = new QGroupBox(title, parent);
        ks::ui::StylePrimaryGroup(group);
        auto* layout = new QVBoxLayout(group);
        formOut = new ks::ui::ParameterForm(group);
        layout->addWidget(formOut);
        ks::ui::StyleParameterSection(group);
        ks::ui::SetParameterSectionDescription(group, description);
        return group;
    }
}

namespace ks::misc
{
    DiskRangeToolsPanel::DiskRangeToolsPanel(DiskRangeToolsHost host, QWidget* parent)
        : QWidget(parent)
        , m_host(std::move(host))
    {
        // 先读取一次顶部只读保护，再构造界面并按默认操作（搜索）排版。
        m_readOnly = m_host.readOnlyProtected ? m_host.readOnlyProtected() : true;
        initializeUi();
        initializeConnections();
        applyOperationMode();
    }

    DiskRangeToolsPanel::~DiskRangeToolsPanel()
    {
        // 只读任务随页面关闭停止，节省磁盘读取；写盘任务不打断，避免留下未告知的半截写入。
        if (m_running && !m_runningWritesDisk && m_activeCancelFlag)
        {
            m_activeCancelFlag->store(true, std::memory_order_release);
        }
        if (m_progressStrip != nullptr)
        {
            m_progressStrip->finish();
        }
    }

    void DiskRangeToolsPanel::initializeUi()
    {
        // 子页根布局不加边距：参数工作区自身已有 16px 留白。
        auto* rootLayout = new QVBoxLayout(this);
        rootLayout->setContentsMargins(0, 0, 0, 0);
        rootLayout->setSpacing(0);
        m_workspace = new ks::ui::ParameterWorkspace(this, 460);
        m_workspace->useWideParameterLayout(60);
        rootLayout->addWidget(m_workspace, 1);

        // 四个分区按“先选操作 → 范围 → 专用参数 → 文件”的阅读顺序加入参数区。
        QGroupBox* operationGroup = createOperationSection();
        m_rangeGroup = createRangeSection();
        // 逐页引导目标：目标范围分区（“搜索/镜像/扫描”页引导）。
        m_rangeGroup->setProperty("ks_tour_target", QStringLiteral("ks_misc_disk_tools_range"));
        m_parameterGroup = createParameterSection();
        m_fileGroup = createFileSection();
        m_workspace->parameters()->addWidget(operationGroup);
        m_workspace->parameters()->addWidget(m_rangeGroup);
        m_workspace->parameters()->addWidget(m_parameterGroup);
        m_workspace->parameters()->addWidget(m_fileGroup);

        // 动作栏与结果区，宽屏时操作/范围一列、专用参数/文件一列。
        createActionBar();
        createResultArea();
        ks::ui::ArrangeParameterColumns(m_workspace->parameters(),
            { operationGroup, m_rangeGroup }, { m_parameterGroup, m_fileGroup }, 300);
        m_workspace->setResultsPlaceholder(QStringLiteral("选择操作并设置范围后点击执行，结果显示在这里"));
        m_workspace->finish();
    }

    QGroupBox* DiskRangeToolsPanel::createOperationSection()
    {
        ks::ui::ParameterForm* form = nullptr;
        QGroupBox* group = createSectionForm(this,
            QStringLiteral("操作类型"),
            QStringLiteral("先选操作，下方只显示该操作需要的参数"),
            form);

        // 操作下拉框：选项说明直接显示在字段下方，导入写盘带风险标记。
        m_operationCombo = new ks::ui::EnumValueCombo(form);
        // 逐页引导目标：操作下拉框（“搜索/镜像/扫描”页引导）。
        m_operationCombo->setProperty("ks_tour_target", QStringLiteral("ks_misc_disk_tools_operation"));
        m_operationCombo->setRawInputAllowed(false);
        m_operationCombo->setValueDisplayRadix(0);
        m_operationCombo->addOption(static_cast<qint64>(DiskRangeOperation::Search),
            QStringLiteral("搜索"), QStringLiteral("在范围内查找字节或文本，列出命中位置"));
        m_operationCombo->addOption(static_cast<qint64>(DiskRangeOperation::Hash),
            QStringLiteral("计算哈希"), QStringLiteral("读取整个范围并计算校验值"));
        m_operationCombo->addOption(static_cast<qint64>(DiskRangeOperation::Export),
            QStringLiteral("导出镜像"), QStringLiteral("把范围内的数据保存为镜像文件"));
        m_operationCombo->addOption(static_cast<qint64>(DiskRangeOperation::Import),
            QStringLiteral("导入写盘"), QStringLiteral("把文件写到起始偏移处，覆盖原数据且不可撤销"), true);
        m_operationCombo->addOption(static_cast<qint64>(DiskRangeOperation::Compare),
            QStringLiteral("对比文件"), QStringLiteral("逐字节比较磁盘范围与文件，列出差异"));
        m_operationCombo->addOption(static_cast<qint64>(DiskRangeOperation::Scan),
            QStringLiteral("坏道扫描"), QStringLiteral("按块读取范围，统计读不出的块"));
        ks::ui::StylePrimaryCombo(m_operationCombo);
        form->addField(QStringLiteral("操作"), m_operationCombo);

        // 导入且只读保护开启时提示先关闭保护；行本身只在该情况下显示。
        m_readOnlyNoteRow = form->addNote(QStringLiteral("导入写盘前需关闭顶部的只读保护"));
        if (auto* noteLabel = qobject_cast<QLabel*>(m_readOnlyNoteRow->field()))
        {
            // 整行说明本身就是字段，直接切换为提醒语气（颜色仍由共享次级文字绑定拥有）。
            ks::ui::SetParameterSecondaryTextTone(noteLabel, ks::ui::ParameterTextTone::Warning);
        }
        m_readOnlyNoteRow->setVisible(false);
        return group;
    }

    QGroupBox* DiskRangeToolsPanel::createRangeSection()
    {
        ks::ui::ParameterForm* form = nullptr;
        QGroupBox* group = createSectionForm(this,
            QStringLiteral("目标范围"),
            QStringLiteral("要处理的磁盘字节范围"),
            form);

        // 快速填入按钮放在最上方，下方字段随之更新。
        m_useSelectionButton = new QPushButton(QStringLiteral("填入当前范围"), form);
        m_usePartitionButton = new QPushButton(QStringLiteral("填入所选分区"), form);
        m_useSelectionButton->setToolTip(QStringLiteral("用当前读取/选中的范围填入下方工具的偏移和长度"));
        m_usePartitionButton->setToolTip(QStringLiteral("用当前所选分区的范围填入下方工具的偏移和长度"));
        for (QPushButton* button : { m_useSelectionButton, m_usePartitionButton })
        {
            ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Neutral,
                ks::ui::FlatButtonAppearance::Solid);
        }
        form->addField(QStringLiteral("快速填入"),
            ks::ui::ParameterForm::combineFields({ m_useSelectionButton, m_usePartitionButton }, -1, form));

        // 偏移与长度都是地址类数值：不带 0x 也按十六进制解释（与页面其它偏移框一致）。
        m_offsetEdit = new ks::ui::NumericValueEdit(form, 16);
        m_offsetEdit->setHexDigits(16);
        m_offsetEdit->setValue(0);
        form->addField(QStringLiteral("起始偏移"), m_offsetEdit,
            QStringLiteral("磁盘内的绝对字节位置，不带 0x 也按十六进制"));
        m_lengthEdit = new ks::ui::NumericValueEdit(form, 16);
        m_lengthEdit->setValue(kDefaultToolLength);
        m_lengthRow = form->addField(QStringLiteral("长度"), m_lengthEdit,
            QStringLiteral("要处理的字节数，按十六进制；超出磁盘末尾时自动截短"));
        return group;
    }

    QGroupBox* DiskRangeToolsPanel::createParameterSection()
    {
        ks::ui::ParameterForm* form = nullptr;
        QGroupBox* group = createSectionForm(this,
            QStringLiteral("操作参数"),
            QStringLiteral("只对当前操作生效的设置"),
            form);

        // 搜索：先选内容格式，再填写内容与命中上限。
        m_patternModeCombo = new ks::ui::EnumValueCombo(form);
        m_patternModeCombo->setRawInputAllowed(false);
        m_patternModeCombo->setValueDisplayRadix(0);
        m_patternModeCombo->addOption(static_cast<qint64>(DiskSearchPatternMode::HexBytes),
            QStringLiteral("HEX 字节/??通配"), QStringLiteral("两位一组的十六进制，?? 匹配任意字节"));
        m_patternModeCombo->addOption(static_cast<qint64>(DiskSearchPatternMode::AsciiText),
            QStringLiteral("ASCII 文本"), QStringLiteral("按系统本地编码转换后匹配"));
        m_patternModeCombo->addOption(static_cast<qint64>(DiskSearchPatternMode::Utf16Text),
            QStringLiteral("UTF-16 文本"), QStringLiteral("按 UTF-16LE 编码后匹配"));
        ks::ui::StylePrimaryCombo(m_patternModeCombo);
        m_patternModeRow = form->addField(QStringLiteral("内容格式"), m_patternModeCombo);

        m_patternEdit = new QLineEdit(form);
        m_patternEdit->setPlaceholderText(QStringLiteral("搜索：AA BB ?? 或 ASCII/UTF-16 文本"));
        m_patternRow = form->addField(QStringLiteral("搜索内容"), m_patternEdit,
            QStringLiteral("例如 4D 5A 90 00，或一段文本"));

        m_maxHitsEdit = new ks::ui::NumericValueEdit(form, 10);
        m_maxHitsEdit->setRange(kMinimumResultLimit, kMaximumResultLimit);
        m_maxHitsEdit->setValue(kDefaultResultLimit);
        m_maxHitsEdit->setUnitSuffix(QStringLiteral("条"));
        m_maxHitsRow = form->addField(QStringLiteral("最多命中"), m_maxHitsEdit,
            QStringLiteral("命中达到此数量后停止搜索，1 到 10000 条"));
        m_maxHitsRow->setToolTip(QStringLiteral("搜索结果最多保留的条数，超出后停止记录"));

        // 哈希：算法选择，数值保存 QCryptographicHash 枚举。
        m_hashAlgorithmCombo = new ks::ui::EnumValueCombo(form);
        m_hashAlgorithmCombo->setRawInputAllowed(false);
        m_hashAlgorithmCombo->setValueDisplayRadix(0);
        m_hashAlgorithmCombo->addOption(static_cast<qint64>(QCryptographicHash::Sha256),
            QStringLiteral("SHA-256"), QStringLiteral("推荐，适合校验镜像是否一致"));
        m_hashAlgorithmCombo->addOption(static_cast<qint64>(QCryptographicHash::Sha1),
            QStringLiteral("SHA-1"), QStringLiteral("用于与已有 SHA-1 记录对照"));
        m_hashAlgorithmCombo->addOption(static_cast<qint64>(QCryptographicHash::Md5),
            QStringLiteral("MD5"), QStringLiteral("用于与已有 MD5 记录对照"));
        ks::ui::StylePrimaryCombo(m_hashAlgorithmCombo);
        m_hashAlgorithmRow = form->addField(QStringLiteral("哈希算法"), m_hashAlgorithmCombo);

        // 对比：差异明细上限（超出后只计数）。
        m_maxDifferencesEdit = new ks::ui::NumericValueEdit(form, 10);
        m_maxDifferencesEdit->setRange(kMinimumResultLimit, kMaximumResultLimit);
        m_maxDifferencesEdit->setValue(kDefaultResultLimit);
        m_maxDifferencesEdit->setUnitSuffix(QStringLiteral("条"));
        m_maxDifferencesRow = form->addField(QStringLiteral("最多列出差异"), m_maxDifferencesEdit,
            QStringLiteral("超过此数量只计数，不再列出位置"));

        // 读扫：块大小（十进制字节）。
        m_blockSizeEdit = new ks::ui::NumericValueEdit(form, 10);
        m_blockSizeEdit->setRange(kMinimumScanBlock, kMaximumScanBlock);
        m_blockSizeEdit->setValue(kDefaultScanBlock);
        m_blockSizeEdit->setUnitSuffix(QStringLiteral("字节"));
        m_blockSizeRow = form->addField(QStringLiteral("扫描块大小"), m_blockSizeEdit,
            QStringLiteral("块越大扫描越快，坏道位置越粗；512 到 8388608 字节"));
        m_blockSizeRow->setToolTip(QStringLiteral("每次读取的块大小；块越大速度越快，定位坏道的位置越粗"));
        return group;
    }

    QGroupBox* DiskRangeToolsPanel::createFileSection()
    {
        ks::ui::ParameterForm* form = nullptr;
        QGroupBox* group = createSectionForm(this,
            QStringLiteral("文件"),
            QStringLiteral("镜像保存位置、写入来源或对比用的本地文件"),
            form);

        // 路径输入与选择按钮排成一行；标签、说明与按钮文字随操作切换。
        m_fileEdit = new QLineEdit(form);
        m_fileEdit->setPlaceholderText(QStringLiteral("镜像导出/导入/对比文件路径"));
        m_browseButton = new QPushButton(QStringLiteral("选择输入文件…"), form);
        ks::ui::ApplyFlatButtonTheme(m_browseButton, ks::ui::FlatButtonTone::Neutral,
            ks::ui::FlatButtonAppearance::Solid);
        m_fileRow = form->addField(QStringLiteral("对比文件"),
            ks::ui::ParameterForm::combineFields({ m_fileEdit, m_browseButton }, 0, form));
        return group;
    }

    void DiskRangeToolsPanel::createActionBar()
    {
        // 写盘确认勾选紧挨执行按钮，只在导入写盘时显示。
        m_writeAcknowledgeCheck = new QCheckBox(QStringLiteral("确认覆盖磁盘数据"), this);
        m_writeAcknowledgeCheck->setToolTip(QStringLiteral("勾选后才能写入；写入会覆盖原数据且不可撤销"));

        // 只读操作共用一个强调色执行按钮，文字随操作变化。
        m_executeButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_start.svg")),
            QStringLiteral("搜索"), this);
        // 逐页引导目标：执行按钮（“搜索/镜像/扫描”页引导；导入写盘时它隐藏，该步骤自动跳过）。
        m_executeButton->setProperty("ks_tour_target", QStringLiteral("ks_misc_disk_tools_execute"));
        ks::ui::ApplyFlatButtonTheme(m_executeButton, ks::ui::FlatButtonTone::Accent,
            ks::ui::FlatButtonAppearance::Solid);

        // 写盘使用独立的危险色按钮，避免同一按钮在两种语气之间切换。
        m_writeButton = new QPushButton(QIcon(QStringLiteral(":/Icon/disk_warning.svg")),
            QStringLiteral("导入写盘"), this);
        m_writeButton->setToolTip(QStringLiteral("把外部文件的内容写入磁盘指定位置（会覆盖原有数据，操作危险）"));
        ks::ui::ApplyFlatButtonTheme(m_writeButton, ks::ui::FlatButtonTone::Danger,
            ks::ui::FlatButtonAppearance::Solid);

        m_workspace->actions()->addWidget(m_writeAcknowledgeCheck);
        m_workspace->actions()->addWidget(m_executeButton);
        m_workspace->actions()->addWidget(m_writeButton);
        m_workspace->actions()->addStretch(1);
    }

    void DiskRangeToolsPanel::createResultArea()
    {
        // 进度条位于结果区顶部，同一条在每次执行时复用；默认隐藏。
        m_progressStrip = new ks::ui::InlineProgressStrip(this);
        m_progressStrip->setValueFormat(ks::ui::InlineProgressStrip::ValueFormat::Percent);
        m_workspace->results()->addWidget(m_progressStrip, 0);

        // 结果标题写明本次结果对应的操作、磁盘、范围与开始时间；摘要随结果变色。
        m_resultHeaderLabel = new QLabel(this);
        m_resultHeaderLabel->setWordWrap(true);
        m_resultHeaderLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        ks::ui::StyleParameterSecondaryText(m_resultHeaderLabel);
        m_workspace->results()->addWidget(m_resultHeaderLabel, 0);
        m_resultSummaryLabel = new QLabel(this);
        m_resultSummaryLabel->setWordWrap(true);
        m_resultSummaryLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        ks::ui::StyleParameterSecondaryText(m_resultSummaryLabel);
        m_workspace->results()->addWidget(m_resultSummaryLabel, 0);

        // 搜索命中表：保留复制导出，收拢无关现场快照。
        m_searchResultTable = new ks::ui::TableActionTableView(this);
        using SearchModel = ks::ui::FlatTableModel<DiskSearchDisplayRow>;
        m_searchResultModel = new SearchModel({
            {QStringLiteral("#")}, {QStringLiteral("命中偏移")}, {QStringLiteral("预览 HEX")}},
            [](const DiskSearchDisplayRow& row, const int column, const int role) -> QVariant
            {
                if (column == kSearchColumnOffset && role == Qt::UserRole)
                {
                    return QVariant::fromValue<qulonglong>(row.hit.offsetBytes);
                }
                if (role != Qt::DisplayRole)
                {
                    return {};
                }
                switch (column)
                {
                case kSearchColumnIndex: return QString::number(row.ordinal);
                case kSearchColumnOffset: return HexOffsetText(row.hit.offsetBytes);
                case kSearchColumnPreview: return bytesToPreviewText(row.hit.preview);
                default: return {};
                }
            }, m_searchResultTable);

        // 表格外观与交互保持拆分前设置：可排序、单选整行、列宽可调。
        auto* searchProxy = new QSortFilterProxyModel(m_searchResultTable);
        searchProxy->setSourceModel(m_searchResultModel);
        m_searchResultTable->setModel(searchProxy);
        m_searchResultTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_searchResultTable->setSelectionMode(QAbstractItemView::SingleSelection);
        m_searchResultTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_searchResultTable->setAlternatingRowColors(true);
        m_searchResultTable->verticalHeader()->setVisible(false);
        m_searchResultTable->horizontalHeader()->setStretchLastSection(true);
        m_searchResultTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
        m_searchResultTable->setSortingEnabled(true);
        m_searchResultTable->sortByColumn(-1, Qt::AscendingOrder);
        ks::ui::ApplyTablePresentation(m_searchResultTable);
        diskeditor_detail::installDiskEditorTableCopyMenu(m_searchResultTable);
        ks::ui::SetTableActionBarMode(m_searchResultTable, ks::ui::TableActionBarMode::Compact);
        m_workspace->results()->addWidget(m_searchResultTable, 1);

        // 其它操作的明细（差异位置、失败块、写入范围）使用项目内置编辑器，支持查找、复制与导出。
        m_resultDetailEdit = new CodeEditorWidget(this);
        m_resultDetailEdit->setReadOnly(true);
        m_resultDetailEdit->setReadOnlyExportEnabled(true);
        m_resultDetailEdit->setVisible(false);
        m_workspace->results()->addWidget(m_resultDetailEdit, 1);
    }

    void DiskRangeToolsPanel::initializeConnections()
    {
        // 切换操作只改变字段显隐与按钮文字，不清空已填写的值。
        connect(m_operationCombo, &ks::ui::EnumValueCombo::valueChanged, this, [this](qint64)
        {
            applyOperationMode();
        });

        // 范围快速填入与文件选择。
        connect(m_useSelectionButton, &QPushButton::clicked, this, [this]()
        {
            fillRangeFromSelection(false);
        });
        connect(m_usePartitionButton, &QPushButton::clicked, this, [this]()
        {
            fillRangeFromSelection(true);
        });
        connect(m_browseButton, &QPushButton::clicked, this, [this]()
        {
            browseFile();
        });

        // 写盘确认与两个执行按钮。
        connect(m_writeAcknowledgeCheck, &QCheckBox::toggled, this, [this](bool)
        {
            refreshActionState();
        });
        connect(m_executeButton, &QPushButton::clicked, this, [this]()
        {
            executeCurrentOperation();
        });
        connect(m_writeButton, &QPushButton::clicked, this, [this]()
        {
            executeCurrentOperation();
        });

        // 双击或回车搜索命中：跳到命中偏移并读取到十六进制视图。
        ks::ui::InstallKeyboardItemActivation(m_searchResultTable);
        connect(m_searchResultTable, &QTableView::doubleClicked, this,
            [this](const QModelIndex& index)
            {
                QModelIndex source = index;
                while (source.isValid() && source.model() != m_searchResultModel)
                {
                    const auto* proxy = qobject_cast<const QAbstractProxyModel*>(source.model());
                    if (proxy == nullptr)
                    {
                        return;
                    }
                    source = proxy->mapToSource(source);
                }
                const DiskSearchDisplayRow* hit = source.isValid()
                    && source.model() == m_searchResultModel ? m_searchResultModel->rowAt(source.row()) : nullptr;
                if (hit == nullptr || !m_host.jumpToOffset)
                {
                    return;
                }
                m_host.jumpToOffset(hit->hit.offsetBytes);
            });
    }

    DiskRangeOperation DiskRangeToolsPanel::currentOperation() const
    {
        // 下拉框只含固定选项，读取失败时按默认的搜索处理。
        bool ok = false;
        const qint64 value = m_operationCombo != nullptr ? m_operationCombo->value(&ok) : 0;
        if (!ok || value < static_cast<qint64>(DiskRangeOperation::Search)
            || value > static_cast<qint64>(DiskRangeOperation::Scan))
        {
            return DiskRangeOperation::Search;
        }
        return static_cast<DiskRangeOperation>(value);
    }

    void DiskRangeToolsPanel::applyOperationMode()
    {
        const DiskRangeOperation operation = currentOperation();
        const bool isSearch = operation == DiskRangeOperation::Search;
        const bool isImport = operation == DiskRangeOperation::Import;
        const bool usesFile = operation == DiskRangeOperation::Export
            || isImport
            || operation == DiskRangeOperation::Compare;

        // 范围：导入的写入长度等于文件大小，长度行隐藏。
        m_lengthRow->setVisible(!isImport);

        // 操作参数：每个字段只在所属操作显示；导出/导入没有专用参数，整个分区隐藏。
        m_patternModeRow->setVisible(isSearch);
        m_patternRow->setVisible(isSearch);
        m_maxHitsRow->setVisible(isSearch);
        m_hashAlgorithmRow->setVisible(operation == DiskRangeOperation::Hash);
        m_maxDifferencesRow->setVisible(operation == DiskRangeOperation::Compare);
        m_blockSizeRow->setVisible(operation == DiskRangeOperation::Scan);
        m_parameterGroup->setVisible(operation != DiskRangeOperation::Export && !isImport);

        // 文件：标签、说明和选择按钮按用途切换。
        m_fileGroup->setVisible(usesFile);
        if (operation == DiskRangeOperation::Export)
        {
            m_fileRow->setLabelText(QStringLiteral("保存到"));
            m_fileRow->setHelpText(QStringLiteral("已有同名文件会被覆盖"));
            m_browseButton->setText(QStringLiteral("选择保存位置…"));
        }
        else if (isImport)
        {
            m_fileRow->setLabelText(QStringLiteral("写入来源"));
            m_fileRow->setHelpText(QStringLiteral("写入长度等于文件大小，不使用上方长度"));
            m_browseButton->setText(QStringLiteral("选择输入文件…"));
        }
        else
        {
            m_fileRow->setLabelText(QStringLiteral("对比文件"));
            m_fileRow->setHelpText(QStringLiteral("只比较范围与文件重叠的部分"));
            m_browseButton->setText(QStringLiteral("选择输入文件…"));
        }

        // 动作栏：导入显示确认勾选与危险按钮；切走时清除确认，回来需重新勾选。
        if (!isImport && m_writeAcknowledgeCheck->isChecked())
        {
            const QSignalBlocker blocker(m_writeAcknowledgeCheck);
            m_writeAcknowledgeCheck->setChecked(false);
        }
        m_writeAcknowledgeCheck->setVisible(isImport);
        m_writeButton->setVisible(isImport);
        m_executeButton->setVisible(!isImport);

        // 执行按钮文字与提示随操作变化。
        switch (operation)
        {
        case DiskRangeOperation::Search:
            m_executeButton->setText(QStringLiteral("搜索"));
            m_executeButton->setToolTip(QStringLiteral("在所选范围内查找内容并列出命中位置"));
            break;
        case DiskRangeOperation::Hash:
            m_executeButton->setText(QStringLiteral("计算哈希"));
            m_executeButton->setToolTip(QStringLiteral("计算所选磁盘区间的哈希值，用于校验数据一致性"));
            break;
        case DiskRangeOperation::Export:
            m_executeButton->setText(QStringLiteral("导出镜像"));
            m_executeButton->setToolTip(QStringLiteral("把所选范围保存为镜像文件"));
            break;
        case DiskRangeOperation::Compare:
            m_executeButton->setText(QStringLiteral("对比文件"));
            m_executeButton->setToolTip(QStringLiteral("逐字节比较所选范围与文件"));
            break;
        case DiskRangeOperation::Scan:
            m_executeButton->setText(QStringLiteral("坏道扫描"));
            m_executeButton->setToolTip(QStringLiteral("按块顺序读取所选磁盘范围，检测可读性与坏道"));
            break;
        case DiskRangeOperation::Import:
            break;
        }
        refreshActionState();
    }

    void DiskRangeToolsPanel::refreshActionState()
    {
        // 宿主忙碌时禁用全部会启动操作或修改输入来源的按钮；停止按钮在进度条内，不受影响。
        const bool idle = !m_hostBusy;
        m_useSelectionButton->setEnabled(idle);
        m_usePartitionButton->setEnabled(idle);
        m_browseButton->setEnabled(idle);
        m_executeButton->setEnabled(idle);

        // 写盘：只读保护开启时清除并禁用确认；确认勾选后危险按钮才可用。
        if (m_readOnly && m_writeAcknowledgeCheck->isChecked())
        {
            const QSignalBlocker blocker(m_writeAcknowledgeCheck);
            m_writeAcknowledgeCheck->setChecked(false);
        }
        m_writeAcknowledgeCheck->setEnabled(idle && !m_readOnly);
        m_writeButton->setEnabled(idle && !m_readOnly && m_writeAcknowledgeCheck->isChecked());
        m_readOnlyNoteRow->setVisible(currentOperation() == DiskRangeOperation::Import && m_readOnly);
    }

    void DiskRangeToolsPanel::setHostBusy(const bool busy)
    {
        m_hostBusy = busy;
        refreshActionState();
    }

    void DiskRangeToolsPanel::setReadOnlyProtection(const bool readOnly)
    {
        m_readOnly = readOnly;
        refreshActionState();
    }

    void DiskRangeToolsPanel::fillRangeFromSelection(const bool usePartitionRange)
    {
        // 分区模式：使用当前所选分区的起点与容量。
        if (usePartitionRange)
        {
            const DiskPartitionInfo* partition = m_host.currentPartition ? m_host.currentPartition() : nullptr;
            if (partition == nullptr)
            {
                if (m_host.appendLog)
                {
                    m_host.appendLog(QStringLiteral("无法同步工具范围：未选择分区。"));
                }
                return;
            }
            m_offsetEdit->setValue(partition->offsetBytes);
            m_lengthEdit->setValue(partition->lengthBytes);
            if (m_host.appendLog)
            {
                m_host.appendLog(QStringLiteral("工具范围已设置为当前分区：%1 + %2。")
                    .arg(HexOffsetText(partition->offsetBytes))
                    .arg(DiskEditorBackend::formatBytes(partition->lengthBytes)));
            }
            return;
        }

        // 读取范围模式：使用顶部偏移框与读取长度（偏移无效时宿主回退到已加载缓冲的起点）。
        if (!m_host.currentReadRange)
        {
            return;
        }
        const std::pair<std::uint64_t, std::uint64_t> readRange = m_host.currentReadRange();
        m_offsetEdit->setValue(readRange.first);
        m_lengthEdit->setValue(readRange.second);
        if (m_host.appendLog)
        {
            m_host.appendLog(QStringLiteral("工具范围已设置为当前读取范围。"));
        }
    }

    void DiskRangeToolsPanel::browseFile()
    {
        // 导出选择保存位置，导入/对比选择已有文件；对话框文字与拆分前相同。
        const bool saveMode = currentOperation() == DiskRangeOperation::Export;
        const QString filePath = saveMode
            ? QFileDialog::getSaveFileName(this, QStringLiteral("选择镜像保存路径"), QString(), QStringLiteral("镜像文件 (*.bin *.img *.dd);;所有文件 (*.*)"))
            : QFileDialog::getOpenFileName(this, QStringLiteral("选择输入文件"), QString(), QStringLiteral("镜像/二进制文件 (*.bin *.img *.dd);;所有文件 (*.*)"));
        if (!filePath.isEmpty())
        {
            m_fileEdit->setText(filePath);
        }
    }
}
