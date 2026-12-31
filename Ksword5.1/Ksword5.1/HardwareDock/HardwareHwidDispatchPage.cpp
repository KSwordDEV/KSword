#include "../UI/StructuredFieldView.h"
#include "../UI/ToolbarMetrics.h"
#include "HardwareHwidDispatchPage.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ParameterForm.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/AsyncOperation.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/InlineProgressStripHost.h"
#include "../UI/TableInteractionSupport.h"

#include "../ArkDriverClient/ArkDriverClient.h"
#include "../theme.h"
#include "../UI/CodeEditorWidget.h"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDateTime>
#include <QGridLayout>
#include <QFormLayout>
#include <QGroupBox>
#include <QGuiApplication>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPixmap>
#include <QPushButton>
#include <QPointer>
#include <QShowEvent>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVariant>
#include <QVBoxLayout>

#include <algorithm>
#include <cwchar>

namespace
{
    // hwidDispatchProgressKey 作用：返回本页进度行的登记名（小写下划线，不进入翻译审计）。
    // 调用方式：创建与查找进度行时调用；传出：固定登记名。
    QString hwidDispatchProgressKey()
    {
        return QStringLiteral("hardware_hwid_dispatch_progress");
    }

    // copyQStringToWide：
    // - 输入：Qt 字符串、固定宽字符缓冲区和容量；
    // - 处理：截断复制并强制 NUL 结尾；
    // - 返回：无返回值。
    void copyQStringToWide(const QString& text, wchar_t* destination, const std::size_t destinationChars)
    {
        if (destination == nullptr || destinationChars == 0U)
        {
            return;
        }

        std::fill(destination, destination + destinationChars, L'\0');
        const std::wstring wideText = text.trimmed().toStdWString();
        const std::size_t copyChars = std::min(destinationChars - 1U, wideText.size());
        if (copyChars > 0U)
        {
            std::wmemcpy(destination, wideText.c_str(), copyChars);
        }
        destination[copyChars] = L'\0';
    }

    // fixedWideToQString：
    // - 输入：共享协议固定宽字符数组；
    // - 处理：按 NUL 终止转换为 QString；
    // - 返回：Qt 文本。
    QString fixedWideToQString(const wchar_t* text)
    {
        return text != nullptr ? QString::fromWCharArray(text) : QString();
    }

    // ntStatusText：
    // - 输入：NTSTATUS 数值；
    // - 处理：固定 8 位十六进制展示；
    // - 返回：例如 0xC0000001。
    QString ntStatusText(const long status)
    {
        return QStringLiteral("0x%1")
            .arg(static_cast<quint32>(status), 8, 16, QChar('0'))
            .toUpper();
    }

    // addressText：
    // - 输入：64 位地址；
    // - 处理：0 时展示短横线，非 0 时展示 16 位十六进制；
    // - 返回：界面地址文本。
    QString addressText(const unsigned long long address)
    {
        if (address == 0ULL)
        {
            return QStringLiteral("-");
        }
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(address), 16, 16, QChar('0'))
            .toUpper();
    }

    // createReadOnlyItem：
    // - 输入：单元格文本；
    // - 处理：创建不可编辑表格项；
    // - 返回：由 QTableWidget 接管生命周期的 item。
    QTableWidgetItem* createReadOnlyItem(const QString& text)
    {
        QTableWidgetItem* item = new QTableWidgetItem(text);
        item->setFlags(item->flags() & ~Qt::ItemIsEditable);
        return item;
    }

    // targetNameFromFlag：
    // - 输入：KSWORD_ARK_HWID_DISPATCH_TARGET_*；
    // - 处理：转换为页面标题；
    // - 返回：目标名称。
    QString targetNameFromFlag(const unsigned long targetFlag)
    {
        switch (targetFlag)
        {
        case KSWORD_ARK_HWID_DISPATCH_TARGET_DISK:
            return QStringLiteral("磁盘序列号");
        case KSWORD_ARK_HWID_DISPATCH_TARGET_PARTMGR:
            return QStringLiteral("分区/GPT GUID");
        case KSWORD_ARK_HWID_DISPATCH_TARGET_MOUNTMGR:
            return QStringLiteral("卷唯一标识");
        case KSWORD_ARK_HWID_DISPATCH_TARGET_NVIDIA:
            return QStringLiteral("NVIDIA GPU");
        case KSWORD_ARK_HWID_DISPATCH_TARGET_NSIPROXY:
            return QStringLiteral("NSI/ARP");
        default:
            return QStringLiteral("未知目标");
        }
    }
}

HardwareHwidDispatchPage::HardwareHwidDispatchPage(QWidget* parent)
    : QWidget(parent)
{
    initializeUi();
    initializeConnections();
    updatePlanPreview();
    m_operation = new ks::ui::AsyncOperation(this);
    // 页内进度行插在结果区状态文字下方；查询与控制请求共用，控制器空闲时由 updateOperationControls 结束。
    ks::ui::InsertInlineProgressStripAfter(this, hwidDispatchProgressKey(), m_statusLabel);
    m_operation->setStateChangedCallback([this]() { updateOperationControls(); });
}

HardwareHwidDispatchPage::~HardwareHwidDispatchPage()
{
    m_operation->close(); // close the delivery gate before QWidget members/children are destroyed
}

void HardwareHwidDispatchPage::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    const QPointer<HardwareHwidDispatchPage> guard(this);
    showBlueScreenWarningOnce();
    if (guard == nullptr) return;
    if (!m_hasStatus || m_statusAge.elapsed() >= 5000) refreshStatus();
}

void HardwareHwidDispatchPage::initializeUi()
{
    m_rootLayout = new QVBoxLayout(this);
    m_rootLayout->setContentsMargins(0, 0, 0, 0);
    auto* workspace = new ks::ui::ParameterWorkspace(this, 480); // 方案参数与状态/计划保持同屏。
    m_rootLayout->addWidget(workspace);

    QLabel* titleLabel = new QLabel(QStringLiteral("HWID Dispatch 派遣函数"), this);
    titleLabel->setStyleSheet(
        QStringLiteral("font-size:18px;font-weight:700;color:%1;")
        .arg(KswordTheme::TextPrimaryHex()));
    workspace->parameters()->addWidget(titleLabel);

    m_statusLabel = new QLabel(QStringLiteral("状态：尚未查询驱动。"), this);
    m_statusLabel->setStyleSheet(QStringLiteral("font-weight:600;color:%1;").arg(KswordTheme::PrimaryBlueHex));
    m_statusLabel->setWordWrap(true);
    workspace->results()->addWidget(m_statusLabel);

    // 风险说明改为常驻文字：真实下发前仍会弹出确认框，
    // 不再要求先勾选确认框（重复门槛，且忘记勾选只会得到一句报错）。
    auto* riskNoticeLabel = new QLabel(
        QStringLiteral("注意：启用/卸载派遣钩子可能导致蓝屏，请先保存工作并准备好恢复方案。"),
        this);
    riskNoticeLabel->setWordWrap(true);
    riskNoticeLabel->setStyleSheet(QStringLiteral("color:%1;").arg(KswordTheme::WarningHex()));
    workspace->parameters()->addWidget(riskNoticeLabel);

    // ===================== 选择目标驱动 =====================
    // 勾选哪个驱动，就改写哪个驱动的查询结果；下方参数按勾选的目标显示。
    QGroupBox* targetGroup = new QGroupBox(QStringLiteral("选择目标驱动"), this);
    // 逐页引导目标：选择目标驱动分区。
    targetGroup->setProperty("ks_tour_target", QStringLiteral("ks_hwid_targets"));
    QVBoxLayout* targetLayout = new QVBoxLayout(targetGroup);
    ks::ui::StyleParameterSection(targetGroup);
    ks::ui::SetParameterSectionDescription(targetGroup, QStringLiteral("勾选要改写查询结果的驱动"));
    ks::ui::ParameterForm* targetForm = new ks::ui::ParameterForm(targetGroup);
    targetLayout->addWidget(targetForm);
    // 驱动路径带反斜杠，作为复选框文字直接显示；每行补一句用途说明。
    m_diskCheck = new QCheckBox(QStringLiteral("\\Driver\\Disk - 磁盘查询派遣"), targetForm);
    m_partMgrCheck = new QCheckBox(QStringLiteral("\\Driver\\partmgr - 分区信息派遣"), targetForm);
    m_mountMgrCheck = new QCheckBox(QStringLiteral("\\Driver\\mountmgr - 卷唯一标识派遣"), targetForm);
    m_nvidiaCheck = new QCheckBox(QStringLiteral("\\Driver\\nvlddmkm - NVIDIA GPU 派遣"), targetForm);
    m_nsiProxyCheck = new QCheckBox(QStringLiteral("\\Driver\\nsiproxy - NSI/ARP 派遣"), targetForm);
    m_diskCheck->setChecked(true);
    m_partMgrCheck->setChecked(true);
    m_mountMgrCheck->setChecked(true);
    targetForm->addWideField(m_diskCheck, QStringLiteral("改写磁盘序列号与型号的查询结果"));
    targetForm->addWideField(m_partMgrCheck, QStringLiteral("改写分区 GPT 标识的查询结果"));
    targetForm->addWideField(m_mountMgrCheck, QStringLiteral("改写卷唯一标识的查询结果"));
    targetForm->addWideField(m_nvidiaCheck, QStringLiteral("改写显卡序列号的查询结果"));
    targetForm->addWideField(m_nsiProxyCheck, QStringLiteral("改写网络 ARP 表的查询结果"));
    workspace->parameters()->addWidget(targetGroup);

    // ===================== 磁盘标识 =====================
    // 磁盘模式决定改写方式，序列号等文本只在自定义模式下写入。
    QGroupBox* diskGroup = new QGroupBox(QStringLiteral("磁盘标识"), this);
    QVBoxLayout* diskLayout = new QVBoxLayout(diskGroup);
    ks::ui::StyleParameterSection(diskGroup);
    ks::ui::SetParameterSectionDescription(diskGroup, QStringLiteral("改写磁盘序列号等查询结果"));
    ks::ui::ParameterForm* diskForm = new ks::ui::ParameterForm(diskGroup);
    diskLayout->addWidget(diskForm);
    // 磁盘模式是有限取值，用命名取值下拉框，仍可直接输入原始数字（限定在有效模式范围内）。
    m_diskModeCombo = new ks::ui::EnumValueCombo(diskForm);
    m_diskModeCombo->setValueDisplayRadix(0);
    m_diskModeCombo->setRawRange(
        static_cast<qint64>(KSWORD_ARK_HWID_DISPATCH_DISK_MODE_CUSTOM),
        static_cast<qint64>(KSWORD_ARK_HWID_DISPATCH_DISK_MODE_NULL));
    m_diskModeCombo->addOption(
        static_cast<qint64>(KSWORD_ARK_HWID_DISPATCH_DISK_MODE_CUSTOM),
        QStringLiteral("自定义"), QStringLiteral("按下方文本写入序列号、产品名与固件值"));
    m_diskModeCombo->addOption(
        static_cast<qint64>(KSWORD_ARK_HWID_DISPATCH_DISK_MODE_RANDOM),
        QStringLiteral("随机"), QStringLiteral("每次查询返回随机序列号等字段"));
    m_diskModeCombo->addOption(
        static_cast<qint64>(KSWORD_ARK_HWID_DISPATCH_DISK_MODE_NULL),
        QStringLiteral("清空"), QStringLiteral("把序列号等字段清为空白"));
    ks::ui::StylePrimaryCombo(m_diskModeCombo);
    m_diskSerialEdit = new QLineEdit(diskForm);
    m_diskProductEdit = new QLineEdit(diskForm);
    m_diskRevisionEdit = new QLineEdit(diskForm);
    m_gpuSerialEdit = new QLineEdit(diskForm);
    // MAC 字段保留给协议，但当前版本不修改 MAC；隐藏并留空，下发内容与原来一致。
    m_permanentMacEdit = new QLineEdit(this);
    m_currentMacEdit = new QLineEdit(this);
    m_macModeCombo = new QComboBox(this);
    m_macModeCombo->addItem(
        QStringLiteral("随机化物理 MAC"),
        QVariant::fromValue(static_cast<qulonglong>(KSWORD_ARK_HWID_DISPATCH_MAC_MODE_RANDOM)));
    m_macModeCombo->addItem(
        QStringLiteral("自定义物理 MAC"),
        QVariant::fromValue(static_cast<qulonglong>(KSWORD_ARK_HWID_DISPATCH_MAC_MODE_CUSTOM)));
    m_permanentMacEdit->setVisible(false);
    m_currentMacEdit->setVisible(false);
    m_macModeCombo->setVisible(false);
    for (QLineEdit* field : {m_diskSerialEdit, m_diskProductEdit, m_diskRevisionEdit, m_gpuSerialEdit})
    {
        ks::ui::StyleStandaloneInput(field);
    }
    m_diskModeRow = diskForm->addField(QStringLiteral("磁盘模式"), m_diskModeCombo);
    m_diskSerialRow = diskForm->addField(QStringLiteral("磁盘序列号"), m_diskSerialEdit,
        QStringLiteral("自定义模式下写入的序列号"));
    m_diskProductRow = diskForm->addField(QStringLiteral("磁盘产品名"), m_diskProductEdit,
        QStringLiteral("自定义模式下写入的产品名"));
    m_diskRevisionRow = diskForm->addField(QStringLiteral("磁盘固件值"), m_diskRevisionEdit,
        QStringLiteral("自定义模式下写入的固件版本"));
    workspace->parameters()->addWidget(diskGroup);

    // ===================== 网络与其他标识 =====================
    // 显卡、分区、卷与网络的改写选项按各自目标显示。
    QGroupBox* otherGroup = new QGroupBox(QStringLiteral("网络与其他标识"), this);
    QVBoxLayout* otherLayout = new QVBoxLayout(otherGroup);
    ks::ui::StyleParameterSection(otherGroup);
    ks::ui::SetParameterSectionDescription(otherGroup, QStringLiteral("改写显卡、网络等查询结果"));
    ks::ui::ParameterForm* otherForm = new ks::ui::ParameterForm(otherGroup);
    otherLayout->addWidget(otherForm);
    m_diskGuidCheck = new QCheckBox(QStringLiteral("随机化 GPT GUID 查询结果"), otherForm);
    m_volumeCleanCheck = new QCheckBox(QStringLiteral("清理 MountMgr 卷唯一标识查询结果"), otherForm);
    m_arpCleanCheck = new QCheckBox(QStringLiteral("清理 ARP Table 查询结果"), otherForm);
    m_gpuSerialRow = otherForm->addField(QStringLiteral("GPU 序列号"), m_gpuSerialEdit,
        QStringLiteral("留空则随机生成显卡序列号"));
    m_diskGuidRow = otherForm->addWideField(m_diskGuidCheck,
        QStringLiteral("随机化分区 GPT 标识的查询结果"));
    m_volumeCleanRow = otherForm->addWideField(m_volumeCleanCheck,
        QStringLiteral("清理卷唯一标识的查询结果"));
    m_arpCleanRow = otherForm->addWideField(m_arpCleanCheck,
        QStringLiteral("清理 ARP 表的查询结果"));
    m_macNoteRow = otherForm->addNote(QStringLiteral("当前版本不修改网卡 MAC 地址"));
    m_noTargetNoteRow = otherForm->addNote(QStringLiteral("请先勾选要改写的目标驱动"));
    workspace->parameters()->addWidget(otherGroup);

    // 说明较多的目标与磁盘列在左，其他标识列在右；窄窗恢复单列。
    ks::ui::ArrangeParameterColumns(workspace->parameters(),
        { targetGroup, diskGroup }, { otherGroup }, 300);

    QHBoxLayout* buttonLayout = new QHBoxLayout();
    m_refreshButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_refresh.svg")), QStringLiteral("查询状态"), this);
    m_refreshButton->setToolTip(QStringLiteral("查询 KswordARK 驱动当前保存的 HWID Dispatch hook 状态。"));
    m_dryRunButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_details.svg")), QStringLiteral("干跑验证"), this);
    // 逐页引导目标：干跑验证按钮。
    m_dryRunButton->setProperty("ks_tour_target", QStringLiteral("ks_hwid_dry_run"));
    m_dryRunButton->setToolTip(QStringLiteral("只验证目标驱动对象是否可引用，不实际替换派遣函数。"));
    m_enableButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_resume.svg")), QStringLiteral("启用派遣函数"), this);
    // 逐页引导目标：启用派遣函数按钮。
    m_enableButton->setProperty("ks_tour_target", QStringLiteral("ks_hwid_enable"));
    // 作用域边界并入这个按钮：它是唯一真正改变系统行为的动作，说明放在这里最有机会被读到。
    m_enableButton->setToolTip(QStringLiteral("按所选目标替换 IRP_MJ_DEVICE_CONTROL 派遣函数；高风险，可能蓝屏。只改变所选设备的查询结果，不直接写入物理内存、固件或磁盘；网络选项目前仅影响 NSI/ARP 查询结果。"));
    m_disableButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_terminate.svg")), QStringLiteral("卸载全部派遣函数"), this);
    m_disableButton->setToolTip(QStringLiteral("恢复本页安装过的全部 Dispatch hook；高风险，可能蓝屏。"));
    m_copyPlanButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_copy_row.svg")), QStringLiteral("复制计划"), this);
    m_copyPlanButton->setToolTip(QStringLiteral("复制当前目标、参数和风险说明，便于留档或复核。"));
    buttonLayout->addWidget(m_refreshButton);
    buttonLayout->addWidget(m_copyPlanButton);
    buttonLayout->addStretch(1);
    ks::ui::NormalizeToolbarRow(buttonLayout);
    workspace->results()->addLayout(buttonLayout);
    // 三个执行动作纵向固定，保留完整文字和风险提示，不依靠隐藏滚动条裁切。
    auto* executionPanel = new QWidget(this);
    auto* executionLayout = new QVBoxLayout(executionPanel);
    executionLayout->setContentsMargins(0, 0, 0, 0);
    executionLayout->setSpacing(8);
    executionLayout->addWidget(m_dryRunButton);
    executionLayout->addWidget(m_enableButton);
    executionLayout->addWidget(m_disableButton);
    workspace->actions()->addWidget(executionPanel, 1);
    for (QPushButton* action : {m_dryRunButton, m_enableButton, m_disableButton})
    {
        ks::ui::NormalizeToolbarControl(action); // 纵排动作保留统一行高。
    }

    m_statusTable = new ks::ui::VisibleTableWidget(this);
    // 调节表单的操作回执小表不需要独立快照、冻结或对比工具条。
    ks::ui::SetTableActionBarMode(m_statusTable, ks::ui::TableActionBarMode::None);
    m_statusTable->setColumnCount(7);
    m_statusTable->setHorizontalHeaderLabels(QStringList{
        QStringLiteral("目标"),
        QStringLiteral("驱动对象"),
        QStringLiteral("Active"),
        QStringLiteral("LastStatus"),
        QStringLiteral("DriverObject"),
        QStringLiteral("OriginalDispatch"),
        QStringLiteral("CurrentDispatch")
        });
    m_statusTable->verticalHeader()->setVisible(false);
    m_statusTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_statusTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_statusTable->setAlternatingRowColors(true);
    m_statusTable->horizontalHeader()->setStretchLastSection(true);
    workspace->results()->addWidget(m_statusTable, 1);

    QWidget* editorPanel = new QWidget(this);
    QHBoxLayout* editorLayout = new QHBoxLayout(editorPanel);
    editorLayout->setContentsMargins(0, 0, 0, 0);
    editorLayout->setSpacing(8);
    m_planEditor = new ks::ui::StructuredFieldView(editorPanel);

    editorLayout->addWidget(m_planEditor, 1);
    workspace->results()->addWidget(editorPanel, 1);
    workspace->finish();

    // 结果区同屏混有查询/复制按钮与状态表，不整体套空态；改由顶部状态行与首次自动查询提示状态。
    // 按当前目标与磁盘模式先收起不适用的参数行。
    updateFieldApplicability();
}

void HardwareHwidDispatchPage::initializeConnections()
{
    const QList<QObject*> planSources{
        m_diskCheck, m_partMgrCheck, m_mountMgrCheck, m_nvidiaCheck, m_nsiProxyCheck,
        m_diskGuidCheck, m_volumeCleanCheck, m_arpCleanCheck,
        m_diskModeCombo, m_macModeCombo,
        m_diskSerialEdit, m_diskProductEdit, m_diskRevisionEdit,
        m_gpuSerialEdit, m_permanentMacEdit, m_currentMacEdit
    };
    for (QObject* sourceObject : planSources)
    {
        if (auto* checkBox = qobject_cast<QCheckBox*>(sourceObject))
        {
            connect(checkBox, &QCheckBox::toggled, this, [this]() { updatePlanPreview(); });
        }
        else if (auto* comboBox = qobject_cast<QComboBox*>(sourceObject))
        {
            connect(comboBox, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int) { updatePlanPreview(); });
        }
        else if (auto* lineEdit = qobject_cast<QLineEdit*>(sourceObject))
        {
            connect(lineEdit, &QLineEdit::textChanged, this, [this](const QString&) { updatePlanPreview(); });
        }
    }

    // 目标勾选或磁盘模式变化时，按适用关系显隐参数行（计划预览已在上面单独刷新）。
    for (QCheckBox* targetCheck : {m_diskCheck, m_partMgrCheck, m_mountMgrCheck, m_nvidiaCheck, m_nsiProxyCheck})
    {
        connect(targetCheck, &QCheckBox::toggled, this, [this]() { updateFieldApplicability(); });
    }
    // 磁盘模式用 EnumValueCombo 的 valueChanged，兼顾下拉选择与直接输入的原始数字。
    connect(m_diskModeCombo, &ks::ui::EnumValueCombo::valueChanged,
        this, [this](qint64) { updateFieldApplicability(); updatePlanPreview(); });

    connect(m_refreshButton, &QPushButton::clicked, this, [this]() { refreshStatus(); });
    connect(m_dryRunButton, &QPushButton::clicked, this, [this]() {
        sendControlRequest(KSWORD_ARK_HWID_DISPATCH_ACTION_ENABLE, true);
    });
    connect(m_enableButton, &QPushButton::clicked, this, [this]() {
        sendControlRequest(KSWORD_ARK_HWID_DISPATCH_ACTION_ENABLE, false);
    });
    connect(m_disableButton, &QPushButton::clicked, this, [this]() {
        sendControlRequest(KSWORD_ARK_HWID_DISPATCH_ACTION_DISABLE_ALL, false);
    });
    connect(m_copyPlanButton, &QPushButton::clicked, this, [this]() {
        if (QGuiApplication::clipboard() != nullptr)
        {
            QGuiApplication::clipboard()->setText(buildPlanText().toPlainText(true));
        }
    });
}

void HardwareHwidDispatchPage::showBlueScreenWarningOnce()
{
    if (m_warningShown)
    {
        return;
    }
    m_warningShown = true;
    QMessageBox::warning(
        this,
        QStringLiteral("蓝屏风险提示"),
        QStringLiteral("本页会接触内核驱动派遣函数 MajorFunction。启用或卸载 Dispatch hook 可能立即蓝屏，继续前请确认已保存工作、准备好 WinDbg 或恢复方案。"));
}

void HardwareHwidDispatchPage::updateOperationControls()
{
    const bool busy = m_operation->isBusy();
    // 控制器回到空闲：请求已收尾（含回执被丢弃的情况），结束进度行。
    if (!busy)
    {
        if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(this, hwidDispatchProgressKey()))
        {
            strip->finish();
        }
    }
    if (m_requestPending && !busy)
    {
        m_requestPending = false;
        m_hasStatus = false;
        m_statusLabel->setText(m_pendingControl
            ? QStringLiteral("状态：HWID Dispatch 请求已结束，但未收到可显示的回执；请查询状态，勿自动重发操作。")
            : QStringLiteral("状态：HWID Dispatch 查询已结束，但未收到结果；请重新查询。"));
    }
    const bool enabled = !m_confirming && !busy;
    const QList<QWidget*> controls{ m_refreshButton, m_dryRunButton, m_enableButton, m_disableButton,
        m_diskCheck, m_partMgrCheck, m_mountMgrCheck, m_nvidiaCheck, m_nsiProxyCheck,
        m_diskGuidCheck, m_volumeCleanCheck, m_arpCleanCheck, m_diskModeCombo, m_macModeCombo,
        m_diskSerialEdit, m_diskProductEdit, m_diskRevisionEdit, m_gpuSerialEdit,
        m_permanentMacEdit, m_currentMacEdit };
    for (QWidget* const control : controls)
        if (control != nullptr) control->setEnabled(enabled);
}

void HardwareHwidDispatchPage::consumeResponse(const ksword::ark::HwidDispatchResult& result)
{
    m_requestPending = false;
    m_hasStatus = true;
    m_statusAge.start();
    applyResponseToUi(result);
}

void HardwareHwidDispatchPage::submitRequest(const bool control,
    const KSWORD_ARK_HWID_DISPATCH_CONTROL_REQUEST request)
{
    if (m_confirming || m_operation->isBusy()) return;
    struct Request
    {
        bool control;
        KSWORD_ARK_HWID_DISPATCH_CONTROL_REQUEST value;
    };
    Request work{ control, request };
    const auto execute = [](const Request& work) {
        const ksword::ark::DriverClient client;
        return work.control ? client.controlHwidDispatch(work.value) : client.queryHwidDispatchState();
    };
    const auto apply = [this](const ksword::ark::HwidDispatchResult& result, std::uint64_t ticket) {
        const QPointer<HardwareHwidDispatchPage> guard(this);
        if (ks::ui::DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("hwid-dispatch-response"),
            {m_statusTable}, [guard, result, ticket]() {
                if (guard == nullptr || !guard->m_operation->isCurrent(ticket)) return;
                guard->consumeResponse(result);
                guard->m_operation->completeDeferred(ticket);
            })) return false;
        consumeResponse(result);
        return true;
    };
    const auto failed = [this](std::exception_ptr failure) {
        m_requestPending = false;
        m_hasStatus = false;
        m_statusLabel->setText(QStringLiteral("状态：HWID Dispatch 后台请求失败。"));
        try { if (failure) std::rethrow_exception(failure); }
        catch (const std::exception& error) { appendLogLine(QString::fromUtf8(error.what())); }
        catch (...) {}
    };
    m_statusLabel->setText(control
        ? QStringLiteral("状态：正在提交 HWID Dispatch 请求并等待驱动完成…")
        : QStringLiteral("状态：正在查询 HWID Dispatch 状态…"));
    m_requestPending = true;
    m_pendingControl = control;
    std::uint64_t accepted = 0;
    if (control)
        accepted = m_operation->submitTransaction<Request, ksword::ark::HwidDispatchResult>(
            std::move(work), execute, apply, failed);
    else
        accepted = m_operation->submit<Request, ksword::ark::HwidDispatchResult>(std::move(work),
            [execute](const Request& value, const ks::ui::AsyncOperationToken&) { return execute(value); },
            apply, failed);
    if (accepted == 0)
    {
        m_requestPending = false;
        m_statusLabel->setText(QStringLiteral("状态：当前忙碌或正在退出，未接受新的 HWID Dispatch 请求。"));
        updateOperationControls();
    }
    else if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(this, hwidDispatchProgressKey()))
    {
        // 单次驱动请求：查询可被新请求替换，控制请求已提交不可撤回，均只显示忙碌状态与用时。
        strip->start(control ? QStringLiteral("正在提交 Dispatch 请求") : QStringLiteral("正在查询 Dispatch 状态"), 0);
    }
}

void HardwareHwidDispatchPage::refreshStatus()
{
    submitRequest(false);
}

void HardwareHwidDispatchPage::sendControlRequest(const unsigned long action, const bool dryRun)
{
    if (m_confirming || m_operation->isBusy()) return;
    const auto request = buildControlRequest(action, dryRun); // immutable values before any nested modal loop
    if (!dryRun)
    {
        m_confirming = true;
        updateOperationControls();
        const QPointer<HardwareHwidDispatchPage> guard(this);
        const QMessageBox::StandardButton answer = QMessageBox::warning(
            this,
            QStringLiteral("二次确认"),
            QStringLiteral("即将修改或恢复目标驱动的 IRP_MJ_DEVICE_CONTROL 派遣函数，存在蓝屏风险。是否继续？"),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        if (guard == nullptr) return;
        m_confirming = false;
        updateOperationControls();
        if (answer != QMessageBox::Yes)
        {
            appendLogLine(QStringLiteral("[%1] 用户取消真实 Dispatch 操作。")
                .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"))));
            return;
        }
    }
    submitRequest(true, request);
}

KSWORD_ARK_HWID_DISPATCH_CONTROL_REQUEST HardwareHwidDispatchPage::buildControlRequest(
    const unsigned long action,
    const bool dryRun) const
{
    KSWORD_ARK_HWID_DISPATCH_CONTROL_REQUEST request{};
    request.size = sizeof(request);
    request.version = KSWORD_ARK_HWID_DISPATCH_PROTOCOL_VERSION;
    request.action = action;
    request.requestFlags = KSWORD_ARK_HWID_DISPATCH_REQUEST_FLAG_UI_CONFIRMED;
    if (dryRun)
    {
        request.requestFlags |= KSWORD_ARK_HWID_DISPATCH_REQUEST_FLAG_DRY_RUN;
    }
    request.profile.size = sizeof(request.profile);
    request.profile.version = KSWORD_ARK_HWID_DISPATCH_PROTOCOL_VERSION;
    request.profile.targetFlags = selectedTargetFlags();
    // 磁盘模式改用命名取值下拉框，value 即模式常量；取值集合与改造前一致。
    request.profile.diskMode = static_cast<unsigned long>(m_diskModeCombo->value());
    // MAC 模式字段保留给协议，隐藏控件的默认值与改造前（随机化物理 MAC）一致。
    request.profile.macMode = static_cast<unsigned long>(m_macModeCombo->currentData().toULongLong());
    request.profile.behaviorFlags =
        (m_diskGuidCheck->isChecked() ? KSWORD_ARK_HWID_DISPATCH_FLAG_DISK_GUID_RANDOM : 0UL) |
        (m_volumeCleanCheck->isChecked() ? KSWORD_ARK_HWID_DISPATCH_FLAG_VOLUME_ID_CLEAN : 0UL) |
        (m_arpCleanCheck->isChecked() ? KSWORD_ARK_HWID_DISPATCH_FLAG_ARP_TABLE_CLEAN : 0UL);
    copyQStringToWide(m_diskSerialEdit->text(), request.profile.diskSerial, KSWORD_ARK_HWID_DISPATCH_TEXT_CHARS);
    copyQStringToWide(m_diskProductEdit->text(), request.profile.diskProduct, KSWORD_ARK_HWID_DISPATCH_TEXT_CHARS);
    copyQStringToWide(m_diskRevisionEdit->text(), request.profile.diskRevision, KSWORD_ARK_HWID_DISPATCH_TEXT_CHARS);
    copyQStringToWide(m_gpuSerialEdit->text(), request.profile.gpuSerial, KSWORD_ARK_HWID_DISPATCH_TEXT_CHARS);
    copyQStringToWide(m_permanentMacEdit->text(), request.profile.permanentMac, KSWORD_ARK_HWID_DISPATCH_TEXT_CHARS);
    copyQStringToWide(m_currentMacEdit->text(), request.profile.currentMac, KSWORD_ARK_HWID_DISPATCH_TEXT_CHARS);
    return request;
}

unsigned long HardwareHwidDispatchPage::selectedTargetFlags() const
{
    unsigned long flags = 0UL;
    flags |= (m_diskCheck != nullptr && m_diskCheck->isChecked()) ? KSWORD_ARK_HWID_DISPATCH_TARGET_DISK : 0UL;
    flags |= (m_partMgrCheck != nullptr && m_partMgrCheck->isChecked()) ? KSWORD_ARK_HWID_DISPATCH_TARGET_PARTMGR : 0UL;
    flags |= (m_mountMgrCheck != nullptr && m_mountMgrCheck->isChecked()) ? KSWORD_ARK_HWID_DISPATCH_TARGET_MOUNTMGR : 0UL;
    flags |= (m_nvidiaCheck != nullptr && m_nvidiaCheck->isChecked()) ? KSWORD_ARK_HWID_DISPATCH_TARGET_NVIDIA : 0UL;
    flags |= (m_nsiProxyCheck != nullptr && m_nsiProxyCheck->isChecked()) ? KSWORD_ARK_HWID_DISPATCH_TARGET_NSIPROXY : 0UL;
    return flags;
}

ks::ui::FieldDocument HardwareHwidDispatchPage::buildPlanText() const
{
    ks::ui::FieldDocument lines;
    lines.note(QStringLiteral("HWID Dispatch 派遣函数接入计划"));
    lines.field(QStringLiteral("来源"), QStringLiteral("https://github.com/FiYHer/EASY-HWID-SPOOFER"), true);
    lines.field(QStringLiteral("保留原理"), QStringLiteral("修改驱动程序的派遣函数(兼容性强)"), true);
    lines.field(QStringLiteral("排除原理"), QStringLiteral("定位物理内存直接修改硬件数据(兼容性弱)"), true);
    lines.field(QStringLiteral("网络范围"), QStringLiteral("仅 NSI/ARP 查询输出清理；NDIS 私有块 MAC 改写不接入。"), true);

    lines.field(QStringLiteral("目标 flags"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(selectedTargetFlags(), 8, 16, QChar('0')).toUpper()));
    lines.field(QStringLiteral("- \\Driver\\Disk"), QStringLiteral("%1").arg(m_diskCheck->isChecked() ? QStringLiteral("启用") : QStringLiteral("跳过")));
    lines.field(QStringLiteral("- \\Driver\\partmgr"), QStringLiteral("%1").arg(m_partMgrCheck->isChecked() ? QStringLiteral("启用") : QStringLiteral("跳过")));
    lines.field(QStringLiteral("- \\Driver\\mountmgr"), QStringLiteral("%1").arg(m_mountMgrCheck->isChecked() ? QStringLiteral("启用") : QStringLiteral("跳过")));
    lines.field(QStringLiteral("- \\Driver\\nvlddmkm"), QStringLiteral("%1").arg(m_nvidiaCheck->isChecked() ? QStringLiteral("启用") : QStringLiteral("跳过")));
    lines.field(QStringLiteral("- \\Driver\\nsiproxy"), QStringLiteral("%1").arg(m_nsiProxyCheck->isChecked() ? QStringLiteral("启用") : QStringLiteral("跳过")));

    lines.field(QStringLiteral("磁盘模式"), QStringLiteral("%1").arg(m_diskModeCombo->currentText()));
    lines.field(QStringLiteral("磁盘序列号"), QStringLiteral("%1").arg(m_diskSerialEdit->text().trimmed()));
    lines.field(QStringLiteral("磁盘产品名"), QStringLiteral("%1").arg(m_diskProductEdit->text().trimmed()));
    lines.field(QStringLiteral("磁盘固件值"), QStringLiteral("%1").arg(m_diskRevisionEdit->text().trimmed()));
    lines.field(QStringLiteral("GPU 序列号"), QStringLiteral("%1").arg(m_gpuSerialEdit->text().trimmed()));
    lines.field(QStringLiteral("MAC 模式"), QStringLiteral("%1").arg(m_macModeCombo->currentText()));
    lines.field(QStringLiteral("永久 MAC"), QStringLiteral("%1").arg(m_permanentMacEdit->text().trimmed()));
    lines.field(QStringLiteral("当前 MAC"), QStringLiteral("%1").arg(m_currentMacEdit->text().trimmed()));
    lines.field(QStringLiteral("MAC 字段说明"), QStringLiteral("当前仅随协议下发并作为预留，不触发 NDIS 私有链表扫描。"), true);
    lines.field(QStringLiteral("GPT GUID 随机化"), QStringLiteral("%1").arg(m_diskGuidCheck->isChecked() ? QStringLiteral("是") : QStringLiteral("否")));
    lines.field(QStringLiteral("卷唯一标识清理"), QStringLiteral("%1").arg(m_volumeCleanCheck->isChecked() ? QStringLiteral("是") : QStringLiteral("否")));
    lines.field(QStringLiteral("ARP Table 清理"), QStringLiteral("%1").arg(m_arpCleanCheck->isChecked() ? QStringLiteral("是") : QStringLiteral("否")));

    lines.field(QStringLiteral("风险"), QStringLiteral("启用/卸载 Dispatch hook 可能蓝屏；页面真实操作前仍需二次确认。"), true);
    return lines;
}

void HardwareHwidDispatchPage::updatePlanPreview()
{
    if (m_planEditor != nullptr)
    {
        m_planEditor->setDocument(buildPlanText());
    }
}

void HardwareHwidDispatchPage::updateFieldApplicability()
{
    // 行句柄尚未建立时直接返回，避免构造早期误访问。
    if (m_diskModeRow == nullptr)
    {
        return;
    }

    // 读取当前各目标勾选状态，决定其对应参数行是否显示。
    const bool diskSelected = m_diskCheck != nullptr && m_diskCheck->isChecked();
    const bool partMgrSelected = m_partMgrCheck != nullptr && m_partMgrCheck->isChecked();
    const bool mountMgrSelected = m_mountMgrCheck != nullptr && m_mountMgrCheck->isChecked();
    const bool nvidiaSelected = m_nvidiaCheck != nullptr && m_nvidiaCheck->isChecked();
    const bool nsiProxySelected = m_nsiProxyCheck != nullptr && m_nsiProxyCheck->isChecked();

    // 磁盘模式为自定义时才用到序列号/产品名/固件值文本。
    const bool diskCustomMode =
        m_diskModeCombo->value() == static_cast<qint64>(KSWORD_ARK_HWID_DISPATCH_DISK_MODE_CUSTOM);

    // 磁盘模式行跟随磁盘目标；三项自定义文本还需磁盘模式为自定义。
    m_diskModeRow->setVisible(diskSelected);
    const bool showDiskCustomText = diskSelected && diskCustomMode;
    m_diskSerialRow->setVisible(showDiskCustomText);
    m_diskProductRow->setVisible(showDiskCustomText);
    m_diskRevisionRow->setVisible(showDiskCustomText);

    // 其他标识行各自跟随对应目标。
    m_gpuSerialRow->setVisible(nvidiaSelected);
    m_diskGuidRow->setVisible(partMgrSelected);
    m_volumeCleanRow->setVisible(mountMgrSelected);
    m_arpCleanRow->setVisible(nsiProxySelected);
    // MAC 说明只在网络目标下有意义。
    m_macNoteRow->setVisible(nsiProxySelected);

    // 未勾选任何目标时给出提示，勾选后隐藏。
    const bool anyTargetSelected =
        diskSelected || partMgrSelected || mountMgrSelected || nvidiaSelected || nsiProxySelected;
    m_noTargetNoteRow->setVisible(!anyTargetSelected);
}

void HardwareHwidDispatchPage::applyResponseToUi(const ksword::ark::HwidDispatchResult& result)
{
    if (m_statusLabel != nullptr)
    {
        m_statusLabel->setText(result.unsupported
            ? QStringLiteral("状态：当前驱动未注册 HWID Dispatch IOCTL。")
            : QStringLiteral("状态：%1，Win32=%2，NT=%3，Active=0x%4")
                .arg(result.io.ok ? QStringLiteral("IOCTL 成功") : QStringLiteral("IOCTL 失败"))
                .arg(result.io.win32Error)
                .arg(ntStatusText(result.response.lastStatus))
                .arg(result.response.activeTargetFlags, 8, 16, QChar('0')).toUpper());
    }

    if (m_statusTable != nullptr)
    {
        m_statusTable->setRowCount(KSWORD_ARK_HWID_DISPATCH_ENTRY_COUNT);
        for (int rowIndex = 0; rowIndex < static_cast<int>(KSWORD_ARK_HWID_DISPATCH_ENTRY_COUNT); ++rowIndex)
        {
            const KSWORD_ARK_HWID_DISPATCH_ENTRY& entry = result.response.entries[rowIndex];
            m_statusTable->setItem(rowIndex, 0, createReadOnlyItem(targetNameFromFlag(entry.targetFlag)));
            m_statusTable->setItem(rowIndex, 1, createReadOnlyItem(fixedWideToQString(entry.driverName)));
            m_statusTable->setItem(rowIndex, 2, createReadOnlyItem(entry.active != 0UL ? QStringLiteral("是") : QStringLiteral("否")));
            m_statusTable->setItem(rowIndex, 3, createReadOnlyItem(ntStatusText(entry.lastStatus)));
            m_statusTable->setItem(rowIndex, 4, createReadOnlyItem(addressText(entry.driverObjectAddress)));
            m_statusTable->setItem(rowIndex, 5, createReadOnlyItem(addressText(entry.originalDispatchAddress)));
            m_statusTable->setItem(rowIndex, 6, createReadOnlyItem(addressText(entry.currentDispatchAddress)));
        }
        m_statusTable->resizeColumnsToContents();
    }

    appendLogLine(QStringLiteral("[%1] %2")
        .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")))
        .arg(QString::fromStdString(result.io.message)));
}

void HardwareHwidDispatchPage::appendLogLine(const QString& lineText)
{
    if (m_planEditor == nullptr) return;
    auto document = m_planEditor->document();
    if (document.isEmpty()) document = buildPlanText();
    document.note(lineText);
    m_planEditor->setDocument(document);
}
