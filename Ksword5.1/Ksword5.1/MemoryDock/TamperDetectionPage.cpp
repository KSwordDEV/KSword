#include "../UI/StructuredFieldView.h"
#include "TamperDetectionPage.h"
#include "TamperDetectionScan.h"
#include "MemoryDock.ReadOnlyModels.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ParameterForm.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/InlineProgressStrip.h"
#include "../Internationalization/LanguageManager.h"

#include "../UI/VisibleTableWidget.h"
#include "../theme.h"

#include <QCheckBox>
#include <QComboBox>
#include <QCoreApplication>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QRunnable>
#include <QShowEvent>
#include <QHideEvent>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QSplitter>
#include <QTableWidgetItem>
#include <QThreadPool>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <memory>

// ============================================================
// TamperDetectionPage.cpp
// 作用：篡改检测页的界面与结果展示。
// - 参数页使用共享 ParameterWorkspace：检查范围、活体读取路径、静态参考三个分区，
//   低频的原理说明放在可折叠分区；执行按钮与进度行固定在动作栏；
// - 采集逻辑在 TamperDetectionScan.cpp，判定逻辑在 shared/evidence，本文件不下结论；
// - 判定错了不会报错、只会安静地说"干净"，所以那部分必须待在能被离线穷举测试覆盖的地方。
// ============================================================

using namespace Ksword::Evidence;

namespace ksword::memory_dock
{
    namespace
    {
        // 扫描上限的缺省值。DDMA 每页要做"备份扇区→写→读→还原"四次磁盘往返，
        // 页数乘轮数直接决定耗时，所以必须有一个保守的缺省值和一个显式上限，
        // 而不是让用户一不小心提交一个跑十分钟的请求。
        constexpr int kDefaultMaxPages = 64;
        constexpr int kHardMaxPages = 1024;

        // kProgressPollIntervalMs：扫描进行中读取已完成页数的间隔，约 100ms 一次即可。
        constexpr int kProgressPollIntervalMs = 100;

        // verdictColorHex：结论的语义色。无法判定用警告色而不是中性色——
        // 它和"没问题"必须在一眼之内区分开，那正是这一整页最容易被读错的地方。
        // 传入：verdict 为判定层给出的结论；传出：#RRGGBB 颜色串（用于 QColor 构造）。
        QString verdictColorHex(const TamperVerdict verdict)
        {
            switch (verdict)
            {
            case TamperVerdict::Consistent:
                return KswordTheme::SuccessHex();
            case TamperVerdict::CpuViewRedirected:
            case TamperVerdict::UnexplainedDisagreement:
                return KswordTheme::ErrorHex();
            case TamperVerdict::UserModeViewDiffers:
            case TamperVerdict::LiveDiffersFromReference:
                return KswordTheme::WarningHex();
            case TamperVerdict::Inconclusive:
                break;
            }
            return KswordTheme::WarningHex();
        }

        // createSection 作用：创建一个参数分区（分组 + 说明 + 字段表单）。
        // 传入：parent 为分组父控件；title 为分区标题中文源文；description 为分区说明中文源文；
        //       formOut 返回分区内的字段表单。
        // 传出：已登记参数分区样式的分组。
        QGroupBox* createSection(QWidget* parent, const QString& title, const QString& description,
            ks::ui::ParameterForm** formOut)
        {
            auto* group = new QGroupBox(title, parent);
            auto* layout = new QVBoxLayout(group);
            ks::ui::StyleParameterSection(group);
            ks::ui::SetParameterSectionDescription(group, description);
            auto* form = new ks::ui::ParameterForm(group);
            layout->addWidget(form);
            if (formOut != nullptr)
            {
                *formOut = form;
            }
            return group;
        }
    }

    TamperDetectionPage::TamperDetectionPage(QWidget* const parent)
        : QWidget(parent)
    {
        buildUi();
        wireSignals();
        refreshChannelAvailability();
        invalidateHvmAvailability();
    }

    TamperDetectionPage::~TamperDetectionPage()
    {
        // 页面销毁时让在途扫描尽快在页与页之间停下，结果回投会因页面已不在而被丢弃。
        if (m_scanControl)
        {
            m_scanControl->cancelRequested.store(true);
        }
        if (m_progressStrip != nullptr)
        {
            m_progressStrip->finish();
        }
    }

    void TamperDetectionPage::showEvent(QShowEvent* event)
    {
        QWidget::showEvent(event);
        requestHvmAvailability();
    }

    void TamperDetectionPage::hideEvent(QHideEvent* event)
    {
        QWidget::hideEvent(event);
        // Reject the late observation of a previous visible branch.
        invalidateHvmAvailability();
    }

    void TamperDetectionPage::setHvmAvailabilityRequester(std::function<void()> request)
    {
        m_requestHvmAvailability = std::move(request);
        if (isVisible()) requestHvmAvailability();
    }

    QGroupBox* TamperDetectionPage::buildTargetSection()
    {
        // 检查范围分区：扫描目标、自定义起始地址、页数上限与采样轮数。
        ks::ui::ParameterForm* form = nullptr;
        QGroupBox* group = createSection(this, QStringLiteral("检查范围"),
            QStringLiteral("选择要逐页检查的模块或地址范围"), &form);

        // 扫描目标：模块候选由 MemoryDock 同步，第 0 项固定为“自定义范围”。
        m_targetCombo = new QComboBox(form);
        m_candidateModel = new ks::memory_detail::CoreListModel(m_targetCombo);
        m_targetCombo->setProperty("ks_i18n_preserve_model_data", true);
        m_targetCombo->setModel(m_candidateModel);
        m_candidateModel->publish(1, [](int, int role) -> QVariant {
            if (role == Qt::UserRole) { return -1; }
            return role == Qt::DisplayRole ? QVariant(ks::i18n::sourceText(QStringLiteral("自定义范围"))) : QVariant();
        });
        ks::ui::StylePrimaryCombo(m_targetCombo);
        // 长模块名称交给下拉列表展示，不能由sizeHint撑宽整页。
        m_targetCombo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        m_targetCombo->setMinimumContentsLength(12);
        m_targetCombo->setToolTip(QStringLiteral("选择要检查的模块，或选“自定义范围”后在右侧填写起始地址。"));
        form->addField(QStringLiteral("扫描目标"), m_targetCombo,
            QStringLiteral("选模块按模块大小扫描，自定义范围从起始地址开始"));

        // 起始地址：地址输入默认十六进制，0x 前缀同样按十六进制；只在自定义范围时显示。
        auto* rangeEdit = new ks::ui::NumericValueEdit(form, 16);
        rangeEdit->setClearButtonEnabled(true);
        m_rangeStartEdit = rangeEdit;
        m_rangeStartRow = form->addField(QStringLiteral("起始地址"), m_rangeStartEdit,
            QStringLiteral("会向下对齐到 4 KB 页边界"));

        // 最多扫描页数：保守缺省值 + 显式上限，避免一次提交跑十分钟。
        m_maxPageSpin = new QSpinBox(form);
        ks::ui::StyleStandaloneInput(m_maxPageSpin);
        m_maxPageSpin->setRange(1, kHardMaxPages);
        m_maxPageSpin->setValue(kDefaultMaxPages);
        m_maxPageSpin->setToolTip(QStringLiteral("DDMA 每页要做四次磁盘往返（备份扇区→写→读→还原），页数乘轮数直接决定耗时。先用小范围定位，再扩大。"));
        form->addField(QStringLiteral("最多扫描页数"), m_maxPageSpin,
            QStringLiteral("页数乘轮数决定耗时，先用小范围定位"));

        // 采样轮数：最少两轮，只有每一轮都不一致才升为结论。
        m_roundSpin = new QSpinBox(form);
        ks::ui::StyleStandaloneInput(m_roundSpin);
        m_roundSpin->setRange(2, 10);
        m_roundSpin->setValue(3);
        m_roundSpin->setToolTip(QStringLiteral("一轮无法把篡改和采样窗口内的正常写入分开，所以最少两轮。只有每一轮都不一致才会升为结论。"));
        form->addField(QStringLiteral("采样轮数"), m_roundSpin,
            QStringLiteral("每一轮都不一致才判为篡改，最少两轮"));
        form->setMaximumFieldWidth(420);
        return group;
    }

    QGroupBox* TamperDetectionPage::buildLivePathSection()
    {
        // 活体读取路径分区：五条反映内存现状的读取路径，每条一行并带说明，窄窗不会横向溢出。
        ks::ui::ParameterForm* form = nullptr;
        QGroupBox* group = createSection(this, QStringLiteral("活体读取路径"),
            QStringLiteral("至少勾选两条路径，逐页互比字节"), &form);

        // 复选框身份与默认值保持原样：五条活体路径默认全部勾选。
        m_useUserModeCheck = new QCheckBox(QStringLiteral("R3 用户态读"), form);
        m_useKernelVirtualCheck = new QCheckBox(QStringLiteral("R0 虚拟地址读"), form);
        m_useKernelPhysicalCheck = new QCheckBox(QStringLiteral("R0 物理地址读"), form);
        m_useHvmCheck = new QCheckBox(QStringLiteral("HVM 私有页表窗口"), form);
        m_useDmaCheck = new QCheckBox(QStringLiteral("DDMA 物理读"), form);
        m_useUserModeCheck->setChecked(true);
        m_useKernelVirtualCheck->setChecked(true);
        m_useKernelPhysicalCheck->setChecked(true);
        m_useHvmCheck->setChecked(true);
        m_useDmaCheck->setChecked(true);
        m_useDmaCheck->setToolTip(QStringLiteral("唯一一条不经过 CPU 页表的路径。去掉它之后，剩下的几条会被同一个隐藏者一起骗过，这一页就只能抓到普通补丁了。"));

        // 每条路径一行：说明写清这条路径的独立性来自哪里。
        form->addWideField(m_useUserModeCheck, QStringLiteral("经进程句柄读取，受 CPU 页表影响"));
        form->addWideField(m_useKernelVirtualCheck, QStringLiteral("驱动按虚拟地址读取，受 CPU 页表影响"));
        form->addWideField(m_useKernelPhysicalCheck, QStringLiteral("驱动读取同一物理页，受 SLAT / EPT 影响"));
        form->addWideField(m_useHvmCheck, QStringLiteral("不调用内存管理器例程，与 R0 分歧说明被挂钩"));
        form->addWideField(m_useDmaCheck, QStringLiteral("唯一不经过 CPU 页表的路径，能判定重定向"));

        // DDMA 通道状态：说明少了 DDMA 会少掉哪一类结论，颜色随可用性切换。
        m_channelHintLabel = new QLabel(form);
        m_channelHintLabel->setWordWrap(true);
        m_channelHintLabel->setMinimumWidth(0);
        form->addWideField(m_channelHintLabel);
        return group;
    }

    QGroupBox* TamperDetectionPage::buildReferenceSection()
    {
        // 静态参考分区：两条不反映内存现状、只回答“本来该是什么样”的来源。
        ks::ui::ParameterForm* form = nullptr;
        QGroupBox* group = createSection(this, QStringLiteral("静态参考"),
            QStringLiteral("这一页本来该是什么样，用来对照内存现状"), &form);

        m_useImageSectionCheck = new QCheckBox(QStringLiteral("节对象干净页"), form);
        m_useOnDiskImageCheck = new QCheckBox(QStringLiteral("磁盘映像"), form);
        m_useImageSectionCheck->setToolTip(QStringLiteral("内存管理器自己持有的那份“这个映像本来该是什么样”，与磁盘文件是两个互相独立的来源：文件被一起改掉时它还在。仅对已映射的映像页有效。"));
        m_useOnDiskImageCheck->setToolTip(QStringLiteral("模块文件按当前加载基址归一化后的字节。只有选中具体模块时可用（自定义范围没有对应的文件与基址）。零填充区、节间隙和不可归一化的范围会如实报成“不覆盖”，不会补 00 参与比较。"));
        form->addWideField(m_useImageSectionCheck, QStringLiteral("内存管理器保存的原始映像页，仅映像页有效"));
        // 磁盘映像需要模块文件与加载基址，只在选中具体模块时显示。
        m_onDiskImageRow = form->addWideField(m_useOnDiskImageCheck, QStringLiteral("按加载基址归一化的模块文件字节"));
        return group;
    }

    QGroupBox* TamperDetectionPage::buildPrincipleSection()
    {
        // 检查原理分区：长说明默认折叠，需要时展开阅读，不挤占常用参数。
        auto* group = new QGroupBox(QStringLiteral("检查原理"), this);
        auto* layout = new QVBoxLayout(group);
        QLabel* introLabel = new QLabel(group);
        introLabel->setWordWrap(true);
        introLabel->setMinimumWidth(0);
        introLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        introLabel->setText(QStringLiteral("对同一段内存同时走多条相互独立的读取路径，逐页互比。R3 / R0 虚拟 / R0 物理都经过 CPU 的地址翻译，会被 SLAT / EPT 一起影响；DDMA 走磁盘控制器的总线主控 DMA，不经过 CPU 页表。CPU 侧与 DMA 侧对同一物理页给出不同答案，就是内存被重定向的直接证据——这类隐藏用“内存 vs 磁盘映像”的比对抓不到，因为影子页里放的正是磁盘上那份原始字节。"));
        ks::ui::StyleParameterSecondaryText(introLabel);
        layout->addWidget(introLabel);
        return group;
    }

    void TamperDetectionPage::buildUi()
    {
        // 根布局：四边 6px 与内存 Dock 其它参数页一致；参数与结果由工作区各自滚动，
        // 不再套整页滚动壳，也不会因为复选框排成一行而横向撑宽。
        auto* rootLayout = new QVBoxLayout(this);
        rootLayout->setContentsMargins(6, 6, 6, 6);
        rootLayout->setSpacing(6);
        m_workspace = new ks::ui::ParameterWorkspace(this, 460);
        m_workspace->useWideParameterLayout(50);
        rootLayout->addWidget(m_workspace, 1);

        // 参数分区：先全部加入原布局，再交给共享两列排布。
        QGroupBox* targetGroup = buildTargetSection();
        // 逐页引导目标：“篡改检测”页的检查范围分区。
        targetGroup->setProperty("ks_tour_target", QStringLiteral("ks_memory_tamper_target"));
        QGroupBox* livePathGroup = buildLivePathSection();
        // 逐页引导目标：“篡改检测”页的活体读取路径分区。
        livePathGroup->setProperty("ks_tour_target", QStringLiteral("ks_memory_tamper_paths"));
        QGroupBox* referenceGroup = buildReferenceSection();
        m_workspace->parameters()->addWidget(targetGroup);
        m_workspace->parameters()->addWidget(livePathGroup);
        m_workspace->parameters()->addWidget(referenceGroup);
        QGroupBox* principleGroup = buildPrincipleSection();
        m_workspace->parameters()->addWidget(ks::ui::FoldParameterSection(principleGroup));

        // 动作栏：执行按钮固定在参数栏底部，进度行紧跟其后并占据剩余宽度。
        m_runButton = new QPushButton(QStringLiteral("开始交叉检查"), this);
        // 逐页引导目标：“篡改检测”页的开始交叉检查按钮。
        m_runButton->setProperty("ks_tour_target", QStringLiteral("ks_memory_tamper_run"));
        ks::ui::ApplyFlatButtonTheme(m_runButton, ks::ui::FlatButtonTone::Accent,
            ks::ui::FlatButtonAppearance::Solid);
        m_progressStrip = new ks::ui::InlineProgressStrip(this);
        m_progressStrip->setCancelHandler([this]() { requestScanCancel(); });
        m_workspace->actions()->addWidget(m_runButton);
        m_workspace->actions()->addWidget(m_progressStrip, 1);
        m_workspace->actions()->addStretch(0);

        // 结果区：汇总状态 + 结果表 + 逐页明细。
        m_statusLabel = new QLabel(QStringLiteral("尚未执行。"), this);
        m_statusLabel->setWordWrap(true);
        m_statusLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        m_workspace->results()->addWidget(m_statusLabel);

        QSplitter* splitter = new QSplitter(Qt::Vertical, this);
        m_resultTable = new ks::ui::VisibleTableWidget(splitter);
        // 独立篡改结论需保留证据快照，不能按参数选择器隐藏。
        ks::ui::SetTableActionBarMode(m_resultTable, ks::ui::TableActionBarMode::Full);
        m_resultTable->setColumnCount(5);
        m_resultTable->setHorizontalHeaderLabels(QStringList{
            QStringLiteral("虚拟地址"),
            QStringLiteral("物理地址"),
            QStringLiteral("结论"),
            QStringLiteral("分歧对数"),
            QStringLiteral("说明") });
        m_resultTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_resultTable->setSelectionMode(QAbstractItemView::SingleSelection);
        m_resultTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_resultTable->setAlternatingRowColors(true);
        m_resultTable->verticalHeader()->setVisible(false);
        m_resultTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);
        splitter->addWidget(m_resultTable);

        // 逐页明细：选中结果行后展示每条路径的状态与逐对分歧。
        m_detailText = new ks::ui::StructuredFieldView(splitter);
        m_detailText->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("选中上方任意一行查看该页每条路径的状态与逐对分歧。")));
        splitter->addWidget(m_detailText);
        splitter->setStretchFactor(0, 3);
        splitter->setStretchFactor(1, 2);
        m_workspace->results()->addWidget(splitter, 1);

        // 首次执行前结果区显示下一步说明；两列分区在宽窗并排、窄窗按原顺序单列。
        m_workspace->setResultsPlaceholder(QStringLiteral("附加进程并选好范围后，点击开始交叉检查"));
        ks::ui::ArrangeParameterColumns(m_workspace->parameters(),
            { targetGroup, referenceGroup }, { livePathGroup }, 280);
        m_workspace->finish();

        // 进度轮询计时器：只在扫描进行中运行。
        m_progressTimer = new QTimer(this);
        m_progressTimer->setInterval(kProgressPollIntervalMs);
        connect(m_progressTimer, &QTimer::timeout, this, [this]() { pollScanProgress(); });
    }

    void TamperDetectionPage::wireSignals()
    {
        connect(m_runButton, &QPushButton::clicked, this, [this]() { startScan(); });
        connect(m_resultTable, &QTableWidget::itemSelectionChanged, this,
            [this]() { renderSelectedDetail(); });
        connect(m_targetCombo, &QComboBox::currentIndexChanged, this,
            [this](int) { updateRunButtonState(); });
        const auto pathToggled = [this](bool) { updateRunButtonState(); };
        connect(m_useUserModeCheck, &QCheckBox::toggled, this, pathToggled);
        connect(m_useKernelVirtualCheck, &QCheckBox::toggled, this, pathToggled);
        connect(m_useKernelPhysicalCheck, &QCheckBox::toggled, this, pathToggled);
        connect(m_useHvmCheck, &QCheckBox::toggled, this, pathToggled);
        connect(m_useDmaCheck, &QCheckBox::toggled, this, pathToggled);
        connect(m_useImageSectionCheck, &QCheckBox::toggled, this, pathToggled);
        connect(m_useOnDiskImageCheck, &QCheckBox::toggled, this, pathToggled);
        // 用户改动起始地址后，用输入框自身的校验结果替换点击执行时写入的提示。
        connect(m_rangeStartEdit, &QLineEdit::textChanged, this, [this](const QString&) {
            const auto* rangeEdit = qobject_cast<const ks::ui::NumericValueEdit*>(m_rangeStartEdit);
            if (rangeEdit != nullptr && m_rangeStartRow != nullptr)
            {
                m_rangeStartRow->setValidationMessage(rangeEdit->validationMessage());
            }
        });
    }

    void TamperDetectionPage::setAttachedProcess(
        const std::uint32_t processId, const QString& processName)
    {
        ++m_candidateContextGeneration;
        m_attachedPid = processId;
        m_attachedProcessName = processName;
        if (m_channelPublishedVersion != m_channelQueryVersion) requestHvmAvailability();
        updateRunButtonState();
    }

    void TamperDetectionPage::setModuleCandidates(const std::shared_ptr<const ModuleCandidateSnapshot>& candidates)
    {
        if (!candidates) { return; }
        const QPointer<TamperDetectionPage> owner(this);
        const auto generation = m_candidateContextGeneration;
        const auto commit = [owner, candidates, generation] {
            if (!owner || owner->m_candidateContextGeneration != generation) { return; }
            if (candidates == owner->m_moduleCandidates) { return; }
            const int selected = owner->m_targetCombo->currentData().toInt();
            const auto previous = selected >= 0 && selected < static_cast<int>(owner->m_moduleCandidates->entries.size())
                ? ModuleCandidateSnapshot::identity(owner->m_moduleCandidates->entries[static_cast<std::size_t>(selected)]) : QString();
            QSignalBlocker blocker(owner->m_targetCombo);
            owner->m_moduleCandidates = candidates;
            owner->m_candidateModel->publish(static_cast<int>(candidates->entries.size()) + 1, [candidates](const int row, const int role) -> QVariant {
                if (role == Qt::UserRole) { return row - 1; }
                if (row == 0) { return role == Qt::DisplayRole ? QVariant(ks::i18n::sourceText(QStringLiteral("自定义范围"))) : QVariant(); }
                const auto& candidate = candidates->entries[static_cast<std::size_t>(row - 1)];
                return role == Qt::DisplayRole || role == Qt::ToolTipRole ? QVariant(candidate.displayText) : QVariant();
            });
            if (!owner) { blocker.dismiss(); return; }
            owner->m_targetCombo->setCurrentIndex(candidates->rowsByKey.contains(previous) ? candidates->rowsByKey.value(previous) + 1 : 0);
            if (!owner) { blocker.dismiss(); return; }
            owner->updateRunButtonState();
            if (!owner) { blocker.dismiss(); }
        };
        if (ks::ui::DeferUiCommitIfComboBoxPopupOpen(this, QStringLiteral("memory-tamper-module-candidates"), commit)) { return; }
        commit();
    }

    void TamperDetectionPage::refreshChannelAvailability()
    {
        QString reason;
        const bool ddmaUsable = ksword::memory_backend::isDdmaUsable(
            ksword::memory_backend::currentDdmaSession(), &reason);
        m_useDmaCheck->setEnabled(ddmaUsable);

        // HVM observations arrive independently from the host status worker.
        // Even a visible DDMA-only update must not invalidate or query HVM.
        if (ddmaUsable)
        {
            const auto hint=ks::i18n::packedSourceText(QStringLiteral("DDMA 通道就绪，本页可以判定 SLAT / EPT 级别的重定向。"));
            const auto style=QStringLiteral("color:%1;").arg(KswordTheme::SuccessHex());
            if(m_channelHintLabel->text()!=hint)m_channelHintLabel->setText(hint);
            if(m_channelHintLabel->styleSheet()!=style)m_channelHintLabel->setStyleSheet(style);
        }
        else
        {
            // 这里必须说清楚"少了 DDMA 会少掉哪一类结论"，而不是只说它不可用。
            // 否则用户会以为没有 DDMA 时这一页照样能回答同一个问题。
            m_useDmaCheck->setChecked(false);
            const auto hint=ks::i18n::packedSourceText(QStringLiteral("DDMA 暂不可用：%1。没有这条路径时，其余几条都经过 CPU 页表、会被同一个隐藏者一起骗过，本页只能发现普通补丁，无法判定 SLAT / EPT 重定向。").arg(reason));
            const auto style=QStringLiteral("color:%1;").arg(KswordTheme::WarningHex());
            if(m_channelHintLabel->text()!=hint)m_channelHintLabel->setText(hint);
            if(m_channelHintLabel->styleSheet()!=style)m_channelHintLabel->setStyleSheet(style);
        }
        updateRunButtonState();
    }

    void TamperDetectionPage::invalidateHvmAvailability()
    {
        ++m_channelQueryVersion;
        const QPointer<TamperDetectionPage> guard(this);
        // Preserve the user's preference while the authoritative result is
        // pending, but exclude the disabled path from all new scan requests.
        m_useHvmCheck->setEnabled(false);
        if (!guard) return;
        m_useHvmCheck->setToolTip(ks::i18n::packedSourceText(QStringLiteral("正在查询 HVM 私有页表窗口。")));
        if (guard) updateRunButtonState();
    }

    void TamperDetectionPage::requestHvmAvailability()
    {
        const QPointer<TamperDetectionPage> guard(this);
        invalidateHvmAvailability();
        if (guard && isVisible() && m_requestHvmAvailability) m_requestHvmAvailability();
    }

    void TamperDetectionPage::applyHvmAvailability(const std::uint64_t epoch,
        const bool usable, const QString& reason)
    {
        if (epoch != m_channelQueryVersion) return;
        m_channelPublishedVersion = epoch;
        const QPointer<TamperDetectionPage> guard(this);
        if (m_useHvmCheck->isEnabled() != usable) m_useHvmCheck->setEnabled(usable);
        if (!guard) return;
        if (!usable)
        {
            m_useHvmCheck->setChecked(false);
            if (!guard) return;
        }
        const QString tooltip = ks::i18n::packedSourceText(usable
            ? QStringLiteral("改写自有页表项指向目标帧，整条路径不调用文档化的内存管理器例程。它同样受 SLAT / EPT 约束，与 R0 分歧说明的是内存管理器被挂了钩，不是重定向。")
            : reason);
        if (m_useHvmCheck->toolTip() != tooltip) m_useHvmCheck->setToolTip(tooltip);
        if (guard) updateRunButtonState();
    }

    void TamperDetectionPage::updateRunButtonState()
    {
        // 磁盘映像需要文件路径与加载基址，"自定义范围"两样都没有。自定义范围时
        // 直接隐藏这一行并取消勾选，而不是让它跑完之后报一堆"不覆盖"——那样用户
        // 会以为是归一化出了问题。起始地址只对自定义范围有意义，选模块时隐藏。
        const int targetIndex = m_targetCombo->currentData().toInt();
        const bool moduleSelected =
            targetIndex >= 0 && targetIndex < static_cast<int>(m_moduleCandidates->entries.size());
        m_useOnDiskImageCheck->setEnabled(moduleSelected);
        if (!moduleSelected)
        {
            m_useOnDiskImageCheck->setChecked(false);
        }
        if (m_onDiskImageRow != nullptr && m_onDiskImageRow->isVisible() != moduleSelected)
        {
            m_onDiskImageRow->setVisible(moduleSelected);
        }
        if (m_rangeStartRow != nullptr && m_rangeStartRow->isVisible() == moduleSelected)
        {
            m_rangeStartRow->setVisible(!moduleSelected);
        }

        // 统计实际会进入请求的路径数：被禁用的路径即使保留勾选偏好也不计入。
        int selectedPathCount = 0;
        selectedPathCount += m_useUserModeCheck->isChecked() ? 1 : 0;
        selectedPathCount += m_useKernelVirtualCheck->isChecked() ? 1 : 0;
        selectedPathCount += m_useKernelPhysicalCheck->isChecked() ? 1 : 0;
        selectedPathCount += (m_useHvmCheck->isEnabled() && m_useHvmCheck->isChecked()) ? 1 : 0;
        selectedPathCount += (m_useDmaCheck->isEnabled() && m_useDmaCheck->isChecked()) ? 1 : 0;
        selectedPathCount += m_useImageSectionCheck->isChecked() ? 1 : 0;
        selectedPathCount += (m_useOnDiskImageCheck->isEnabled()
            && m_useOnDiskImageCheck->isChecked()) ? 1 : 0;

        // 执行按钮：需要已附加进程、至少两条路径且没有在途扫描。
        const bool ready = (m_attachedPid != 0) && (selectedPathCount >= 2) && !m_scanInFlight;
        m_runButton->setEnabled(ready);
        if (m_attachedPid == 0)
        {
            m_runButton->setToolTip(QStringLiteral("请先在顶部附加一个进程。"));
        }
        else if (selectedPathCount < 2)
        {
            m_runButton->setToolTip(QStringLiteral("至少要勾选两条路径才能互比。一条路径无从比对。"));
        }
        else
        {
            m_runButton->setToolTip(QStringLiteral("对选中范围逐页采样并互比。"));
        }
    }

    bool TamperDetectionPage::parseScanRange(
        std::uint64_t& startOut, std::uint64_t& pageCountOut, QString& errorOut) const
    {
        const int targetIndex = m_targetCombo->currentData().toInt();
        const std::uint64_t maxPages = static_cast<std::uint64_t>(m_maxPageSpin->value());

        // 选中模块：从模块基址所在页开始，页数取模块页数与上限的较小值。
        if (targetIndex >= 0 && targetIndex < static_cast<int>(m_moduleCandidates->entries.size()))
        {
            const ModuleCandidate& candidate =
                m_moduleCandidates->entries[static_cast<std::size_t>(targetIndex)];
            startOut = candidate.baseAddress & ~(kTamperPageBytes - 1ULL);
            const std::uint64_t modulePages =
                (candidate.sizeBytes + kTamperPageBytes - 1ULL) / kTamperPageBytes;
            pageCountOut = (std::min)(maxPages, (std::max)(std::uint64_t{1}, modulePages));
            return true;
        }

        // 自定义范围：起始地址由共享数值输入解析，无前缀与 0x 前缀都按十六进制。
        const auto* rangeEdit = qobject_cast<const ks::ui::NumericValueEdit*>(m_rangeStartEdit);
        bool parsedOk = false;
        const quint64 parsedValue = rangeEdit != nullptr ? rangeEdit->value(&parsedOk) : 0;
        if (!parsedOk)
        {
            errorOut = QStringLiteral("起始地址解析失败。无前缀按十六进制解释，也可写 0x 前缀。");
            return false;
        }
        startOut = static_cast<std::uint64_t>(parsedValue) & ~(kTamperPageBytes - 1ULL);
        pageCountOut = maxPages;
        return true;
    }

    void TamperDetectionPage::pollScanProgress()
    {
        // 没有在途扫描时停止轮询；否则按已完成页数刷新确定进度。
        if (!m_scanControl)
        {
            m_progressTimer->stop();
            return;
        }
        const std::uint64_t completed = m_scanControl->completedPages.load(std::memory_order_relaxed);
        m_progressStrip->setProgress(static_cast<qint64>(completed), static_cast<qint64>(m_scanTotalPages));
    }

    void TamperDetectionPage::requestScanCancel()
    {
        // 停止只置位标记：工作线程在页与页、轮与轮之间检查，当前这次读取总会完整结束。
        if (!m_scanControl)
        {
            return;
        }
        m_scanControl->cancelRequested.store(true);
        m_progressStrip->setStage(QStringLiteral("正在停止"));
    }

    void TamperDetectionPage::startScan()
    {
        if (m_scanInFlight)
        {
            return;
        }

        // 解析范围：自定义范围的地址错误显示在字段下方，同时保留原状态栏提示。
        TamperScanRequest request;
        QString rangeError;
        if (!parseScanRange(request.startAddress, request.pageCount, rangeError))
        {
            if (m_rangeStartRow != nullptr)
            {
                m_rangeStartRow->setValidationMessage(rangeError);
            }
            m_rangeStartEdit->setFocus(Qt::OtherFocusReason);
            m_statusLabel->setText(rangeError);
            m_statusLabel->setStyleSheet(
                QStringLiteral("color:%1;").arg(KswordTheme::WarningHex()));
            return;
        }

        // 请求只读取当前可用且已勾选的路径，与改版前完全相同。
        request.processId = m_attachedPid;
        request.roundCount = m_roundSpin->value();
        request.useUserMode = m_useUserModeCheck->isChecked();
        request.useKernelVirtual = m_useKernelVirtualCheck->isChecked();
        request.useKernelPhysical = m_useKernelPhysicalCheck->isChecked();
        request.useHvm = m_useHvmCheck->isEnabled() && m_useHvmCheck->isChecked();
        request.useDma = m_useDmaCheck->isEnabled() && m_useDmaCheck->isChecked();
        request.useImageSection = m_useImageSectionCheck->isChecked();
        request.useOnDiskImage =
            m_useOnDiskImageCheck->isEnabled() && m_useOnDiskImageCheck->isChecked();
        const int selectedTargetIndex = m_targetCombo->currentData().toInt();
        if (selectedTargetIndex >= 0
            && selectedTargetIndex < static_cast<int>(m_moduleCandidates->entries.size()))
        {
            const ModuleCandidate& candidate =
                m_moduleCandidates->entries[static_cast<std::size_t>(selectedTargetIndex)];
            request.moduleBaseAddress = candidate.baseAddress;
            request.moduleFilePath = candidate.filePath;
        }
        // 会话按值拷进请求：工作线程跑的过程中 DDMA 页可能被改配置，读引用会拿到
        // 半新半旧的组合，而那意味着这一轮里前后几页用的不是同一块暂存扇区。
        request.ddmaSession = ksword::memory_backend::currentDdmaSession();

        // 进入在途状态：代次递增、按钮置灰、结果区显示状态、进度行按页数开始。
        m_scanInFlight = true;
        ++m_scanGeneration;
        const std::uint64_t generation = m_scanGeneration;
        updateRunButtonState();
        m_workspace->setResultsReady(true);
        m_statusLabel->setText(QStringLiteral("正在采样：%1 页 × %2 轮…")
            .arg(request.pageCount)
            .arg(request.roundCount));
        m_statusLabel->setStyleSheet(
            QStringLiteral("color:%1;").arg(KswordTheme::TextSecondaryHex()));
        const auto control = std::make_shared<TamperScanControl>();
        m_scanControl = control;
        m_scanTotalPages = request.pageCount;
        m_progressStrip->start(QStringLiteral("正在逐页采样并互比"), static_cast<qint64>(request.pageCount));
        m_progressTimer->start();

        // 工作线程：只持有值请求与共享标记；结果按代次回投，过期结果直接丢弃。
        QPointer<TamperDetectionPage> guardedSelf(this);
        QRunnable* const task = QRunnable::create([guardedSelf, request, generation, control]() {
            const auto outcome = std::make_shared<TamperScanOutcome>(RunTamperScan(request, *control));
            QTimer::singleShot(0, QCoreApplication::instance(),
                [guardedSelf, outcome, generation, totalPages = request.pageCount]() {
                    if (guardedSelf == nullptr)
                    {
                        return;
                    }
                    // 代次过期说明期间又发起了一轮，旧结果直接丢弃：把它贴上去会
                    // 让界面显示的范围与用户刚刚提交的不是同一个。
                    if (guardedSelf->m_scanGeneration != generation)
                    {
                        return;
                    }
                    guardedSelf->m_scanInFlight = false;
                    guardedSelf->m_scanControl.reset();
                    guardedSelf->m_progressTimer->stop();
                    guardedSelf->m_progressStrip->finish();
                    guardedSelf->applyScanResults(outcome->results);
                    if (!outcome->abortReason.isEmpty())
                    {
                        // 整轮没跑完时原因必须盖在汇总之上：汇总里那句"一致 N"
                        // 在这种情况下是拿缺了一条参考的结果算出来的。
                        guardedSelf->m_statusLabel->setText(
                            QStringLiteral("%1 %2")
                                .arg(outcome->abortReason)
                                .arg(guardedSelf->m_statusLabel->text()));
                        guardedSelf->m_statusLabel->setStyleSheet(
                            QStringLiteral("color:%1;").arg(KswordTheme::WarningHex()));
                    }
                    if (outcome->cancelled)
                    {
                        // 用户中途停止：汇总只覆盖已完成的页，停止说明同样盖在最前面。
                        const QString stoppedText = ks::i18n::sourceText(QStringLiteral("已停止：完成 %1 / %2 页。"))
                            .arg(outcome->results.size())
                            .arg(totalPages);
                        guardedSelf->m_statusLabel->setText(
                            QStringLiteral("%1 %2")
                                .arg(stoppedText)
                                .arg(guardedSelf->m_statusLabel->text()));
                        guardedSelf->m_statusLabel->setStyleSheet(
                            QStringLiteral("color:%1;").arg(KswordTheme::WarningHex()));
                    }
                    guardedSelf->updateRunButtonState();
                });
            });
        task->setAutoDelete(true);
        QThreadPool::globalInstance()->start(task);
    }

    void TamperDetectionPage::applyScanResults(const std::vector<TamperPageResult>& results)
    {
        m_results = results;
        m_resultTable->setRowCount(static_cast<int>(results.size()));

        // 结论计数：重定向、无法判定、一致与其它差异分别统计。
        int redirectedCount = 0;
        int inconclusiveCount = 0;
        int consistentCount = 0;
        int otherFindingCount = 0;

        for (int row = 0; row < static_cast<int>(results.size()); ++row)
        {
            const TamperPageResult& pageResult = results[static_cast<std::size_t>(row)];
            const TamperVerdict verdict = pageResult.finding.verdict;
            switch (verdict)
            {
            case TamperVerdict::CpuViewRedirected: ++redirectedCount; break;
            case TamperVerdict::Inconclusive: ++inconclusiveCount; break;
            case TamperVerdict::Consistent: ++consistentCount; break;
            default: ++otherFindingCount; break;
            }

            // 地址列：虚拟地址 16 位、物理地址 12 位十六进制，翻译失败显示 "-"。
            m_resultTable->setItem(row, 0, new QTableWidgetItem(
                QStringLiteral("0x%1").arg(pageResult.virtualAddress, 16, 16, QChar('0'))
                    .toUpper().replace(QStringLiteral("0X"), QStringLiteral("0x"))));
            m_resultTable->setItem(row, 1, new QTableWidgetItem(
                pageResult.physicalAddressValid
                    ? QStringLiteral("0x%1").arg(pageResult.physicalAddress, 12, 16, QChar('0'))
                          .toUpper().replace(QStringLiteral("0X"), QStringLiteral("0x"))
                    : QStringLiteral("-")));

            QTableWidgetItem* const verdictItem =
                new QTableWidgetItem(QString::fromUtf8(TamperVerdictName(verdict)));
            verdictItem->setForeground(QColor(verdictColorHex(verdict)));
            m_resultTable->setItem(row, 2, verdictItem);

            m_resultTable->setItem(row, 3, new QTableWidgetItem(
                QString::number(pageResult.finding.disagreements.size())));

            // 说明列：优先显示无法判定原因，其次翻译失败原因，重定向时补一句判读。
            QString noteText = QString::fromStdString(pageResult.finding.inconclusiveReason);
            if (noteText.isEmpty() && !pageResult.translateFailureText.isEmpty())
            {
                noteText = pageResult.translateFailureText;
            }
            if (noteText.isEmpty() && verdict == TamperVerdict::CpuViewRedirected)
            {
                noteText = pageResult.finding.cpuMatchesStaticReference
                    ? QStringLiteral("CPU 侧与静态参考一致、DMA 侧不同：隐藏者正在给 CPU 看原始字节")
                    : QStringLiteral("CPU 侧与 DMA 侧持续不一致");
            }
            m_resultTable->setItem(row, 4, new QTableWidgetItem(noteText));
        }
        m_resultTable->resizeColumnsToContents();
        m_resultTable->horizontalHeader()->setSectionResizeMode(4, QHeaderView::Stretch);

        // 汇总里把"无法判定"单独列出来，而且不能和"一致"并排读成同一类好结果：
        // 它的含义是这一页没被检查到，不是这一页没问题。
        QString summary = QStringLiteral("共 %1 页：一致 %2，重定向 %3，其它差异 %4，无法判定 %5。")
            .arg(results.size())
            .arg(consistentCount)
            .arg(redirectedCount)
            .arg(otherFindingCount)
            .arg(inconclusiveCount);
        if (redirectedCount > 0)
        {
            summary += QStringLiteral(" 存在 CPU 视图被重定向的页——这是 SLAT / EPT 级别隐藏的直接证据，请逐页查看明细。");
            m_statusLabel->setStyleSheet(
                QStringLiteral("color:%1; font-weight:600;").arg(KswordTheme::ErrorHex()));
        }
        else if (inconclusiveCount > 0)
        {
            summary += QStringLiteral(" 无法判定的页不代表干净，只代表没能在这些页上取到足够的可比对读数。");
            m_statusLabel->setStyleSheet(
                QStringLiteral("color:%1;").arg(KswordTheme::WarningHex()));
        }
        else
        {
            m_statusLabel->setStyleSheet(
                QStringLiteral("color:%1;").arg(KswordTheme::SuccessHex()));
        }
        m_statusLabel->setText(summary);

        if (!results.empty())
        {
            m_resultTable->selectRow(0);
        }
        renderSelectedDetail();
    }

    void TamperDetectionPage::renderSelectedDetail()
    {
        const int row = m_resultTable->currentRow();
        if (row < 0 || row >= static_cast<int>(m_results.size()))
        {
            m_detailText->setDocument({});
            return;
        }
        const TamperPageResult& pageResult = m_results[static_cast<std::size_t>(row)];
        const TamperFinding& finding = pageResult.finding;

        // 明细文档：结论、各路径最后一轮状态，以及每一对分歧的轮数与首个差异。
        ks::ui::FieldDocument lines;
        lines.field(QStringLiteral("虚拟地址"), QStringLiteral("0x%1").arg(pageResult.virtualAddress, 16, 16, QChar('0')).toUpper());
        lines.field(QStringLiteral("结论"), QString::fromUtf8(TamperVerdictName(finding.verdict)), true);
        lines.field(QStringLiteral("可比对轮数"), QString::number(finding.comparableRoundCount));
        if (!finding.inconclusiveReason.empty()) lines.field(QStringLiteral("未能判定的原因"), QString::fromStdString(finding.inconclusiveReason), true);
        lines.section(QStringLiteral("各路径最后一轮的状态"));
        for (const TamperViewSample& sample : finding.lastRoundStatus) {
            lines.field(QString::fromUtf8(TamperReadPathName(sample.path)), QString::fromUtf8(TamperSampleStatusName(sample.status)), true);
            if (!sample.failureText.empty()) lines.note(QString::fromStdString(sample.failureText));
        }
        if (finding.disagreements.empty()) lines.note(QStringLiteral("未观察到任何一对路径之间的字节差异。"));
        else for (const TamperDisagreement& disagreement : finding.disagreements) {
            lines.section(QStringLiteral("%1 ↔ %2").arg(QString::fromUtf8(TamperReadPathName(disagreement.left)), QString::fromUtf8(TamperReadPathName(disagreement.right))));
            lines.field(QStringLiteral("不一致轮数 / 可比对轮数"), QStringLiteral("%1 / %2").arg(disagreement.disagreeingRounds).arg(disagreement.comparableRounds));
            lines.field(QStringLiteral("首个不同的页内偏移"), QStringLiteral("0x%1").arg(disagreement.firstDifferingOffset, 0, 16).toUpper());
            lines.field(QStringLiteral("两侧字节"), QStringLiteral("%1 / %2").arg(disagreement.leftByte, 2, 16, QChar('0')).arg(disagreement.rightByte, 2, 16, QChar('0')).toUpper());
            lines.field(QStringLiteral("不同字节数量"), QString::number(disagreement.differingByteCount));
        }
        m_detailText->setDocument(lines);
    }
}
