// NOMINMAX 必须排在任何一个 include 之前：下面几个项目头会级联引入 Windows.h，
// 等到那时候再定义就晚了，min/max 宏一旦进来就会把 std:: 里的同名模板打断。
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include "HvmHookWizard.h"
#include "HvmRehearsalResource.h"
#include "./SecondaryPageLayout.h"
#include "./ToolbarMetrics.h"
#include "StructuredFieldView.h"

#include "HvmControl.h"
#include "ThemeStatusRole.h"
#include "UI_All.h"
#include "MemoryWorkbench/SnapshotWorkbenchWidget.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../Internationalization/LanguageManager.h"
#include "../KernelDock/KernelThreadAuditTab.h"
#include "../../../shared/evidence/MemoryAddressInput.h"

#include <QComboBox>
#include <QFontDatabase>
#include <QFormLayout>
#include <QFrame>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QShowEvent>
#include <QStackedWidget>
#include <QStringList>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>

// 排练页要 VirtualAlloc / VirtualLock / VirtualFree。
#include <Windows.h>

#include <thread>
#include <vector>

// 这一份实现负责向导骨架、第 1 步（选目标）与第 4 步（安装）。
// 第 2 步在 HvmHookWizard.Patch.cpp，第 3/5 步在 HvmHookWizard.Verify.cpp，
// 分工见 HvmHookWizard.h 文件头那一段契约。

namespace
{
    // 目标物理地址上界。驱动只查「页对齐」和「小于这个数」两条
    // （hvm_ept_view.c:288-295 比的是 KSW_HVM_MAX_MAPPED_PHYSICAL =
    //  KSW_HVM_ONE_512_GIB * KSW_HVM_MAX_PML4_ENTRIES = 0x8000000000 * 128）。
    // 客户端先查一遍是为了把拒绝理由说清楚，不是为了替驱动做判定。
    constexpr quint64 kMaxTargetPhysical = 0x400000000000ULL;

    // 一页的字节数。取算术层的常量而不是自己写 4096，是为了让两处永远相等。
    constexpr qsizetype kPageBytes =
        static_cast<qsizetype>(Ksword::Evidence::kPatchPageBytes);

    // 排练页里写的标记字节。VirtualAlloc 给出的页是清零的，所以整页里只有
    // 这一个非零字节 —— 基线读回来之后一眼就能认出读到的是不是这一页。
    constexpr unsigned char kRehearsalMarkerByte = 0xA5U;

    // hexText：统一的十六进制回显形式，四个只读读数标签共用。
    QString hexText(const quint64 value)
    {
        return QStringLiteral("0x%1").arg(value, 0, 16);
    }

    // parseHexQuint64：解析输入框里的十六进制数，容忍 0x 前缀与前后空白。
    // 空串不算错，只是「还没填」，所以由调用方先自己判空。
    bool parseHexQuint64(const QString& text, quint64* const valueOut)
    {
        const QByteArray compact = text.trimmed().toLatin1();
        std::uint64_t value = 0;
        if (!Ksword::Evidence::ParseHexAddress(
                std::string_view(compact.constData(), static_cast<std::size_t>(compact.size())), value))
        {
            return false;
        }
        *valueOut = static_cast<quint64>(value);
        return true;
    }

    // makeMonospace：把只读的字节/地址回显控件切成等宽字体。
    // 地址是要被人逐位核对的，比例字体下这件事做不了。
    void makeMonospace(QWidget* const widget)
    {
        if (widget == nullptr)
        {
            return;
        }
        widget->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    }
}

namespace ks::ui
{
    QString describeHookTargetSource(const HvmHookTargetSource source)
    {
        switch (source)
        {
        case HvmHookTargetSource::ModuleOffset:
            return ks::i18n::sourceText(
                QStringLiteral("模块 + 偏移"));
        case HvmHookTargetSource::KernelVa:
            return ks::i18n::sourceText(
                QStringLiteral("裸内核虚拟地址"));
        case HvmHookTargetSource::RawPa:
            return ks::i18n::sourceText(
                QStringLiteral("裸物理地址"));
        case HvmHookTargetSource::Rehearsal:
            return ks::i18n::sourceText(
                QStringLiteral("排练（本进程自有页）"));
        default:
            break;
        }
        return ks::i18n::sourceText(QStringLiteral("未知入口"));
    }

    // =====================================================================
    // 生命周期
    // =====================================================================

    HvmHookWizard::HvmHookWizard(QWidget* const parent)
        : QDialog(parent)
    {
        setWindowTitle(ks::i18n::sourceText(
            QStringLiteral("HVM HOOK 视图安装向导")));
        setObjectName(QStringLiteral("HvmHookWizard"));
        buildUi();
        goToStep(Step::Target);
    }

    HvmHookWizard::~HvmHookWizard()
    {
        // Stop admitting work; accepted workers own value reservations until
        // their final page access and view publication, even if UI delivery drops.
        releaseRehearsalPage();
    }

    void HvmHookWizard::showEvent(QShowEvent* event)
    {
        QDialog::showEvent(event);
        presentResidentEvidence();
    }

    void HvmHookWizard::changeEvent(QEvent* event)
    {
        QDialog::changeEvent(event);
        if (event->type() == QEvent::WindowStateChange) presentResidentEvidence();
    }

    void HvmHookWizard::openWizard(QWidget* const parent)
    {
        // 只留一份。两份向导同时开着会各自分配一页排练页、各自持有一条视图，
        // 而析构顺序决定了谁先撤视图谁先还页 —— 那是一个没有理由去承担的竞态。
        // QPointer 而不是裸指针：窗口自己 WA_DeleteOnClose 之后这里要能看见。
        static QPointer<HvmHookWizard> openedWizard;
        if (!openedWizard.isNull())
        {
            openedWizard->show();
            openedWizard->raise();
            openedWizard->activateWindow();
            return;
        }

        HvmHookWizard* const wizard = new HvmHookWizard(parent);
        // 非模态：预检那一屏经常要一边看向导一边去别的面板改状态（开写权限门、
        // 停常驻），模态会把这条路堵死。
        wizard->setAttribute(Qt::WA_DeleteOnClose, true);
        openedWizard = wizard;
        wizard->show();
        wizard->raise();
        wizard->activateWindow();
    }

    // =====================================================================
    // 骨架与导航
    // =====================================================================

    void HvmHookWizard::buildUi()
    {
        StyleSecondaryWindow(this);
        QVBoxLayout* const rootLayout = new QVBoxLayout(this);
        StyleSecondaryContentLayout(rootLayout);
        rootLayout->setSizeConstraint(QLayout::SetNoConstraint);

        m_stepTitleLabel = new QLabel(QString(), this);
        m_stepTitleLabel->setWordWrap(true);
        rootLayout->addWidget(m_stepTitleLabel);

        m_stepHintLabel = new QLabel(QString(), this);
        m_stepHintLabel->setWordWrap(true);
        rootLayout->addWidget(m_stepHintLabel);

        m_pageStack = new QStackedWidget(this);
        m_pageStack->setMinimumSize(0, 0);
        m_pageStack->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Ignored);
        // 五页按 Step 顺序塞进去，下标与 Step 一一对应；第 2 步的控件由
        // HvmHookWizard.Patch.cpp 建，第 3/5 步的由 HvmHookWizard.Verify.cpp 建。
        m_pageStack->addWidget(buildTargetPage());
        m_pageStack->addWidget(buildPatchPage());
        m_pageStack->addWidget(buildPreflightPage());
        m_pageStack->addWidget(buildInstallPage());
        m_pageStack->addWidget(buildVerifyPage());
        rootLayout->addWidget(m_pageStack, 1);

        // 保留五步校验路由，导航和状态固定在页面栈之外，使用一条弱分隔线。
        auto* const footer = new QWidget(this);
        auto* const footerLayout = new QVBoxLayout(footer);

        m_statusLabel = new QLabel(QString(), this);
        m_statusLabel->setWordWrap(true);
        footerLayout->addWidget(m_statusLabel);

        QHBoxLayout* const navigationLayout = new QHBoxLayout();
        m_backButton = new QPushButton(
            ks::i18n::sourceText(QStringLiteral("上一步")), this);
        m_nextButton = new QPushButton(
            ks::i18n::sourceText(QStringLiteral("下一步")), this);
        m_closeButton = new QPushButton(
            ks::i18n::sourceText(QStringLiteral("关闭")), this);
        navigationLayout->addWidget(m_backButton);
        navigationLayout->addWidget(m_nextButton);
        navigationLayout->addStretch(1);
        navigationLayout->addWidget(m_closeButton);
        NormalizeToolbarRow(navigationLayout);
        footerLayout->addLayout(navigationLayout);
        StyleSecondaryFooter(footer);
        rootLayout->addWidget(footer);

        connect(m_backButton, &QPushButton::clicked, this, [this]() {
            const int previous = static_cast<int>(m_currentStep) - 1;
            if (previous >= 0)
            {
                goToStep(static_cast<Step>(previous));
            }
        });
        connect(m_nextButton, &QPushButton::clicked, this, [this]() {
            QString reason;
            if (!canLeaveStep(m_currentStep, &reason))
            {
                setStatusText(reason, HvmCheckVerdict::Fail);
                return;
            }
            const int next = static_cast<int>(m_currentStep) + 1;
            if (next < static_cast<int>(Step::Count))
            {
                goToStep(static_cast<Step>(next));
            }
        });
        connect(m_closeButton, &QPushButton::clicked, this, [this]() {
            close();
        });

        applyResponsiveWindowGeometry(this, parentWidget(), QSize(1120, 820), QSize(640, 480));
    }

    void HvmHookWizard::goToStep(const Step step)
    {
        const int index = static_cast<int>(step);
        if (index < 0 || index >= static_cast<int>(Step::Count))
        {
            return;
        }
        m_currentStep = step;
        if (m_pageStack != nullptr)
        {
            m_pageStack->setCurrentIndex(index);
        }

        QString title;
        QString hint;
        switch (step)
        {
        case Step::Target:
            title = ks::i18n::sourceText(
                QStringLiteral("第 1 步 / 共 5 步：指定目标页"));
            hint = ks::i18n::sourceText(
                QStringLiteral("四种入口都按同样的步骤处理：先算出虚拟地址，再换算成物理地址，最后拆成页基址与页内偏移。"));
            break;
        case Step::Patch:
            title = ks::i18n::sourceText(
                QStringLiteral("第 2 步 / 共 5 步：编补丁"));
            hint = ks::i18n::sourceText(
                QStringLiteral("HOOK 的影子页会被执行，必须是「原页 4096 字节 + 你的改动」，补丁以外的字节须与原页完全相同。"));
            break;
        case Step::Preflight:
            title = ks::i18n::sourceText(
                QStringLiteral("第 3 步 / 共 5 步：预检"));
            hint = ks::i18n::sourceText(
                QStringLiteral("这一屏只转述驱动侧的前置条件与本层的几何检查，它不放宽任何一条，也不替驱动发明新的检查。"));
            break;
        case Step::Install:
            title = ks::i18n::sourceText(
                QStringLiteral("第 4 步 / 共 5 步：安装"));
            hint = ks::i18n::sourceText(
                QStringLiteral("安装前会重读一次目标页并与第 2 步冻结的基线逐字节比对，比对不过就中止，不是提示一下继续装。"));
            break;
        case Step::Verify:
            title = ks::i18n::sourceText(
                QStringLiteral("第 5 步 / 共 5 步：校验"));
            hint = ks::i18n::sourceText(
                QStringLiteral("装上了与生效了是两件事。这一屏把能读回来的读数原样摆出来，读不到的如实写成「没有读数」，不涂成通过也不涂成失败。"));
            break;
        default:
            break;
        }
        if (m_stepTitleLabel != nullptr)
        {
            m_stepTitleLabel->setText(title);
        }
        if (m_stepHintLabel != nullptr)
        {
            m_stepHintLabel->setText(hint);
        }

        updateNavigationState();
        // 「进入这一步要做什么」只有这一个分派点。
        presentResidentEvidence();
        enterStep(step);
    }

    void HvmHookWizard::enterStep(const Step step)
    {
        switch (step)
        {
        case Step::Target:
            // 模块列表只在第一次进来时枚举一次：它走 R3 的
            // NtQuerySystemInformation，不便宜，也不会在向导开着的这几分钟里变。
            if (m_modules.isEmpty() && !m_moduleQueryInFlight)
            {
                refreshModuleList();
            }
            updateTargetReadout();
            break;
        case Step::Patch:
            // 基线不完整就抓一次。目标变了的时候 applyTargetResolve 会把
            // baselinePage 清掉，所以「目标变了」在这里表现为基线不完整。
            if (!m_plan.baselineIsComplete())
            {
                startBaselineCapture();
            }
            else
            {
                updatePatchEnabledState();
            }
            break;
        case Step::Preflight:
            startPreflightRefresh();
            break;
        case Step::Install:
            if (m_installSummaryView != nullptr)
            {
                m_installSummaryView->setDocument(buildInstallSummaryDocument());
            }
            break;
        case Step::Verify:
            startVerifyStatic();
            break;
        default:
            break;
        }
    }

    bool HvmHookWizard::canLeaveStep(
        const Step step,
        QString* const reasonOut) const
    {
        const auto refuse = [reasonOut](const QString& reason) {
            if (reasonOut != nullptr)
            {
                *reasonOut = reason;
            }
            return false;
        };

        switch (step)
        {
        case Step::Target:
            if (!m_plan.resolved)
            {
                return refuse(ks::i18n::sourceText(
                    QStringLiteral("目标还没有归一化成功：下一步要用的是页基址，没有它就没有可装的东西。")));
            }
            return true;
        case Step::Patch:
            if (!m_plan.baselineIsComplete())
            {
                return refuse(ks::i18n::sourceText(
                    QStringLiteral("基线页不是完整的 4096 字节：残缺的基线拼出来的影子页会在被执行的那一页里留一段零。")));
            }
            if (m_plan.patchIsEmpty())
            {
                return refuse(ks::i18n::sourceText(
                    QStringLiteral("补丁为空：空补丁产出的影子页与原页逐位相同，装上去什么都不改变却会让人以为补丁生效了。")));
            }
            if (m_plan.classifyPatchGeometry()
                != Ksword::Evidence::CrossPageClassification::InPage)
            {
                return refuse(ks::i18n::sourceText(
                    QStringLiteral("补丁跨过了页尾：一条视图恰好覆盖一页，协议里没有页数，跨页在两种后端下都必须直接拒绝。")));
            }
            return true;
        case Step::Preflight:
            if (m_preflightRows.isEmpty())
            {
                return refuse(ks::i18n::sourceText(
                    QStringLiteral("预检还没有读到任何读数：先刷新一次再往下走。")));
            }
            if (hasBlockingPreflightFailure())
            {
                return refuse(ks::i18n::sourceText(
                    QStringLiteral("预检中还有必须通过的检查项未通过或无读数，暂时不能进入下一步。")));
            }
            return true;
        case Step::Install:
            if (!m_plan.installed)
            {
                return refuse(ks::i18n::sourceText(
                    QStringLiteral("还没有安装成功：第 5 步校验的是这一条已安装视图，没装上就没有可校验的对象。")));
            }
            return true;
        case Step::Verify:
            return refuse(ks::i18n::sourceText(
                QStringLiteral("这已经是最后一步。")));
        default:
            break;
        }
        return true;
    }

    void HvmHookWizard::updateNavigationState()
    {
        if (m_backButton != nullptr)
        {
            m_backButton->setEnabled(
                !m_busy && m_currentStep != Step::Target);
        }
        if (m_nextButton != nullptr)
        {
            QString reason;
            const bool allowed =
                !m_busy
                && m_currentStep != Step::Verify
                && canLeaveStep(m_currentStep, &reason);
            m_nextButton->setEnabled(allowed);
            m_nextButton->setToolTip(allowed ? QString() : reason);
        }
        if (m_closeButton != nullptr)
        {
            m_closeButton->setEnabled(true);
        }
    }

    void HvmHookWizard::setBusy(const bool busy)
    {
        m_busy = busy;
        updateNavigationState();
        if (m_moduleReloadButton != nullptr)
        {
            m_moduleReloadButton->setEnabled(!busy && !m_moduleQueryInFlight);
        }
        if (m_rehearsalAllocButton != nullptr)
        {
            m_rehearsalAllocButton->setEnabled(
                !busy && m_rehearsalPage == nullptr);
        }
        if (m_installButton != nullptr)
        {
            m_installButton->setEnabled(!busy && !m_installInFlight);
        }
        if (m_preflightRefreshButton != nullptr)
        {
            m_preflightRefreshButton->setEnabled(!busy);
        }
        if (m_verifyRefreshButton != nullptr)
        {
            m_verifyRefreshButton->setEnabled(!busy);
        }
        if (m_verifyResidentButton != nullptr)
        {
            m_verifyResidentButton->setEnabled(!busy);
        }
        // 第 2 步的可用性规则不止「忙不忙」一条，所以交回给它自己算。
        if (m_shadowEditor != nullptr)
        {
            updatePatchEnabledState();
        }
    }

    void HvmHookWizard::setStatusText(
        const QString& text,
        const HvmCheckVerdict verdict)
    {
        if (m_statusLabel == nullptr)
        {
            return;
        }
        m_statusLabel->setText(text);
        ApplyStatusRole(m_statusLabel, checkVerdictStatusRole(verdict));
    }

    void HvmHookWizard::failBackTo(
        const Step step,
        const QString& reason,
        const unsigned long protocolStatus,
        const long lastStatus)
    {
        // 两级失败码原样附在文案后面：message 一旦成句就丢掉了「失败发生在哪一
        // 步」，而同一个 protocolStatus 会由多个分支产生，只有配上 lastStatus
        // 才分得开。人拿着这两个数才能去驱动里对分支。
        const QString detail = ks::i18n::sourceText(
            QStringLiteral("%1（协议状态 %2，NTSTATUS 0x%3）"))
            .arg(reason)
            .arg(protocolStatus)
            .arg(static_cast<quint32>(lastStatus), 8, 16, QLatin1Char('0'));
        if (m_installStatusLabel != nullptr)
        {
            m_installStatusLabel->setText(detail);
            ApplyStatusRole(m_installStatusLabel, StatusRole::Error);
        }
        // 先切页再写状态行：goToStep 会分派目标步骤的刷新，而那些刷新也写这一行。
        // 反过来写的话，这条失败原因会被目标步骤的「正在刷新...」当场盖掉。
        goToStep(step);
        setStatusText(detail, HvmCheckVerdict::Fail);
    }

    HvmHookWizard::Step HvmHookWizard::stepForViewFailure(
        const unsigned long protocolStatus,
        const long lastStatus)
    {
        // lastStatus 在这里不参与选步：能被它分开的两条来源（正在常驻 /
        // 拓扑与能力不满足）落在同一屏上。它由 failBackTo 原样带过去，
        // 让那一屏自己去指是哪一行 —— 这正是两级失败码要一起传的理由。
        (void)lastStatus;
        switch (protocolStatus)
        {
        case KSWORD_ARK_HVM_VIEW_STATUS_OK:
            // 零既是「成功」也是「客户端就把它拒了、根本没发 IOCTL」。走到这里
            // 的只可能是后者（调用方保证 ok 为假），而客户端侧的拒绝理由只有两条：
            // 写权限门关着、影子页长度不对。前者是预检的第一行。
            return Step::Preflight;
        case KSWORD_ARK_HVM_VIEW_STATUS_INVALID_REQUEST:
            // 驱动只查页对齐与 64 TiB 上界两条，两条都属于目标几何。
            return Step::Target;
        case KSWORD_ARK_HVM_VIEW_STATUS_CONFIRMATION_REQUIRED:
            // 与安全策略无关：这是 FORCE/确认位的形状问题，重来一次即可。
            return Step::Install;
        case KSWORD_ARK_HVM_VIEW_STATUS_NOT_PREPARED:
        case KSWORD_ARK_HVM_VIEW_STATUS_TABLE_FULL:
        case KSWORD_ARK_HVM_VIEW_STATUS_SPLIT_FAILED:
        case KSWORD_ARK_HVM_VIEW_STATUS_EXECUTE_ONLY_UNSUPPORTED:
        case KSWORD_ARK_HVM_VIEW_STATUS_RESOURCE_FAILED:
            return Step::Preflight;
        case KSWORD_ARK_HVM_VIEW_STATUS_NOT_FOUND:
            // ADD 路径上拿到 NOT_FOUND 说明这一页在基座层次里没有映射，
            // 那是目标选错了，不是前置条件的问题。
            return Step::Target;
        case KSWORD_ARK_HVM_VIEW_STATUS_LEAF_CONFLICT:
            // 这一页上已经有别的视图。要么换一页，要么先去视图面板腾位置，
            // 两条路都从重选目标开始。
            return Step::Target;
        case KSWORD_ARK_HVM_VIEW_STATUS_MULTIPROCESSOR_UNSAFE:
            // 这一个协议状态有两条来源：正在常驻（lastStatus = STATUS_DEVICE_BUSY
            // 0x80000011）与拓扑/能力不满足（STATUS_NOT_SUPPORTED 0xC00000BB）。
            // 两条在预检那一屏里各有自己的一行（NotResident 与 Topology），
            // 所以退回同一步；分得开它们的是 lastStatus，而它由 failBackTo
            // 原样带到那一屏上，不靠这里拿字符串去猜。
            return Step::Preflight;
        default:
            break;
        }
        return Step::Preflight;
    }

    // =====================================================================
    // 第 1 步：选目标
    // =====================================================================

    QWidget* HvmHookWizard::buildTargetPage()
    {
        QWidget* const page = new QWidget(this);
        QVBoxLayout* const pageLayout = new QVBoxLayout(page);
        pageLayout->setContentsMargins(0, 0, 0, 0);
        pageLayout->setSpacing(12);

        QFormLayout* const sourceForm = new QFormLayout();
        m_sourceBox = new QComboBox(page);
        m_sourceBox->addItem(
            describeHookTargetSource(HvmHookTargetSource::ModuleOffset),
            static_cast<int>(HvmHookTargetSource::ModuleOffset));
        m_sourceBox->addItem(
            describeHookTargetSource(HvmHookTargetSource::KernelVa),
            static_cast<int>(HvmHookTargetSource::KernelVa));
        m_sourceBox->addItem(
            describeHookTargetSource(HvmHookTargetSource::RawPa),
            static_cast<int>(HvmHookTargetSource::RawPa));
        m_sourceBox->addItem(
            describeHookTargetSource(HvmHookTargetSource::Rehearsal),
            static_cast<int>(HvmHookTargetSource::Rehearsal));
        sourceForm->addRow(
            ks::i18n::sourceText(QStringLiteral("目标入口")),
            m_sourceBox);
        StyleSecondaryForm(sourceForm, 210);
        pageLayout->addLayout(sourceForm);

        m_sourceStack = new QStackedWidget(page);

        // ---- 入口一：模块 + 偏移 ----
        QWidget* const modulePage = new QWidget(m_sourceStack);
        QVBoxLayout* const moduleLayout = new QVBoxLayout(modulePage);
        moduleLayout->setContentsMargins(0, 0, 0, 0);
        moduleLayout->setSpacing(8);
        QFormLayout* const moduleForm = new QFormLayout();
        QWidget* const moduleRow = new QWidget(modulePage);
        QHBoxLayout* const moduleRowLayout = new QHBoxLayout(moduleRow);
        moduleRowLayout->setContentsMargins(0, 0, 0, 0);
        m_moduleBox = new QComboBox(moduleRow);
        m_moduleReloadButton = new QPushButton(
            ks::i18n::sourceText(QStringLiteral("重新枚举")), moduleRow);
        moduleRowLayout->addWidget(m_moduleBox, 1);
        moduleRowLayout->addWidget(m_moduleReloadButton);
        NormalizeToolbarRow(moduleRowLayout);
        moduleForm->addRow(
            ks::i18n::sourceText(QStringLiteral("内核模块")),
            moduleRow);
        m_moduleOffsetEdit = new QLineEdit(modulePage);
        m_moduleOffsetEdit->setPlaceholderText(QStringLiteral("0x1234"));
        makeMonospace(m_moduleOffsetEdit);
        moduleForm->addRow(
            ks::i18n::sourceText(QStringLiteral("模块内偏移（十六进制）")),
            m_moduleOffsetEdit);
        StyleSecondaryForm(moduleForm, 210);
        moduleLayout->addLayout(moduleForm);

        m_moduleRangeLabel = new QLabel(QString(), modulePage);
        m_moduleRangeLabel->setWordWrap(true);
        moduleLayout->addWidget(m_moduleRangeLabel);

        QLabel* const moduleNoteLabel = new QLabel(
            ks::i18n::sourceText(QStringLiteral("模块列表来自 R3 查询，不经过驱动；从系统链表中摘除的驱动不会出现在这里。")),
            modulePage);
        moduleNoteLabel->setWordWrap(true);
        ApplyStatusRole(moduleNoteLabel, StatusRole::Info);
        moduleLayout->addWidget(moduleNoteLabel);
        moduleLayout->addStretch(1);
        m_sourceStack->addWidget(modulePage);

        // ---- 入口二：裸内核虚拟地址 ----
        QWidget* const kernelVaPage = new QWidget(m_sourceStack);
        QVBoxLayout* const kernelVaLayout = new QVBoxLayout(kernelVaPage);
        kernelVaLayout->setContentsMargins(0, 0, 0, 0);
        kernelVaLayout->setSpacing(8);
        QFormLayout* const kernelVaForm = new QFormLayout();
        m_kernelVaEdit = new QLineEdit(kernelVaPage);
        m_kernelVaEdit->setPlaceholderText(QStringLiteral("0xFFFFF80000000000"));
        makeMonospace(m_kernelVaEdit);
        kernelVaForm->addRow(
            ks::i18n::sourceText(QStringLiteral("内核虚拟地址（十六进制）")),
            m_kernelVaEdit);
        StyleSecondaryForm(kernelVaForm, 210);
        kernelVaLayout->addLayout(kernelVaForm);
        QLabel* const kernelVaNoteLabel = new QLabel(
            ks::i18n::sourceText(QStringLiteral("这条入口不做归属校验，只做翻译：地址抄错一位仍然会翻译成功，只是翻到了别的一页。")),
            kernelVaPage);
        kernelVaNoteLabel->setWordWrap(true);
        ApplyStatusRole(kernelVaNoteLabel, StatusRole::Warning);
        kernelVaLayout->addWidget(kernelVaNoteLabel);
        kernelVaLayout->addStretch(1);
        m_sourceStack->addWidget(kernelVaPage);

        // ---- 入口三：裸物理地址 ----
        QWidget* const rawPaPage = new QWidget(m_sourceStack);
        QVBoxLayout* const rawPaLayout = new QVBoxLayout(rawPaPage);
        rawPaLayout->setContentsMargins(0, 0, 0, 0);
        rawPaLayout->setSpacing(8);
        QFormLayout* const rawPaForm = new QFormLayout();
        m_rawPaEdit = new QLineEdit(rawPaPage);
        m_rawPaEdit->setPlaceholderText(QStringLiteral("0x1000"));
        makeMonospace(m_rawPaEdit);
        rawPaForm->addRow(
            ks::i18n::sourceText(QStringLiteral("物理地址（十六进制，跳过翻译）")),
            m_rawPaEdit);
        StyleSecondaryForm(rawPaForm, 210);
        rawPaLayout->addLayout(rawPaForm);
        QLabel* const rawPaWarningLabel = new QLabel(
            ks::i18n::sourceText(QStringLiteral("驱动对这条路径只校验页对齐与小于 64 TiB 两条，既不校验目标页是不是 RAM，也不校验它归谁。填错的结果是视图静默安装成功，然后对一页毫不相干的物理内存做执行重定向。")),
            rawPaPage);
        rawPaWarningLabel->setWordWrap(true);
        ApplyStatusRole(rawPaWarningLabel, StatusRole::Error);
        rawPaLayout->addWidget(rawPaWarningLabel);
        QLabel* const rawPaJumpLabel = new QLabel(
            ks::i18n::sourceText(QStringLiteral("此入口没有虚拟地址，第 2 步的近跳与绝对跳模板将停用。")),
            rawPaPage);
        rawPaJumpLabel->setWordWrap(true);
        ApplyStatusRole(rawPaJumpLabel, StatusRole::Info);
        rawPaLayout->addWidget(rawPaJumpLabel);
        rawPaLayout->addStretch(1);
        m_sourceStack->addWidget(rawPaPage);

        // ---- 入口四：排练 ----
        QWidget* const rehearsalPage = new QWidget(m_sourceStack);
        QVBoxLayout* const rehearsalLayout = new QVBoxLayout(rehearsalPage);
        rehearsalLayout->setContentsMargins(0, 0, 0, 0);
        rehearsalLayout->setSpacing(8);
        QLabel* const rehearsalIntroLabel = new QLabel(
            ks::i18n::sourceText(QStringLiteral("排练把目标换成本进程自己分配并锁住的一页，后面四步与真实目标逐条一致。它回答的是一个别处回答不了的问题：这一趟走完没生效，到底是整条编排有 bug，还是装上了但没生效 —— 在动内核之前把这两件事分开。")),
            rehearsalPage);
        rehearsalIntroLabel->setWordWrap(true);
        rehearsalLayout->addWidget(rehearsalIntroLabel);

        m_rehearsalAllocButton = new QPushButton(
            ks::i18n::sourceText(QStringLiteral("分配并锁住一页排练页")),
            rehearsalPage);
        NormalizeToolbarControl(m_rehearsalAllocButton);
        rehearsalLayout->addWidget(m_rehearsalAllocButton);

        m_rehearsalLabel = new QLabel(QString(), rehearsalPage);
        m_rehearsalLabel->setWordWrap(true);
        makeMonospace(m_rehearsalLabel);
        rehearsalLayout->addWidget(m_rehearsalLabel);

        QLabel* const rehearsalNoteLabel = new QLabel(
            ks::i18n::sourceText(QStringLiteral("分配之后会先写一个标记字节再 VirtualLock：没有驻留的页翻译出来的帧随时会换人，而接下来要往那个帧上挂视图。这一页在向导关闭时释放，且必须在移除视图之后。")),
            rehearsalPage);
        rehearsalNoteLabel->setWordWrap(true);
        ApplyStatusRole(rehearsalNoteLabel, StatusRole::Info);
        rehearsalLayout->addWidget(rehearsalNoteLabel);
        rehearsalLayout->addStretch(1);
        m_sourceStack->addWidget(rehearsalPage);

        pageLayout->addWidget(m_sourceStack);

        // ---- 归一化管线的四个产物 ----
        QGroupBox* const readoutGroup = new QGroupBox(
            ks::i18n::sourceText(QStringLiteral("归一化结果")), page);
        QFormLayout* const readoutForm = new QFormLayout(readoutGroup);
        m_readoutVaLabel = new QLabel(QString(), readoutGroup);
        m_readoutFullPaLabel = new QLabel(QString(), readoutGroup);
        m_readoutPageBaseLabel = new QLabel(QString(), readoutGroup);
        m_readoutPageOffsetLabel = new QLabel(QString(), readoutGroup);
        makeMonospace(m_readoutVaLabel);
        makeMonospace(m_readoutFullPaLabel);
        makeMonospace(m_readoutPageBaseLabel);
        makeMonospace(m_readoutPageOffsetLabel);
        readoutForm->addRow(
            ks::i18n::sourceText(QStringLiteral("虚拟地址")),
            m_readoutVaLabel);
        readoutForm->addRow(
            ks::i18n::sourceText(QStringLiteral("完整物理地址（含页内偏移）")),
            m_readoutFullPaLabel);
        readoutForm->addRow(
            ks::i18n::sourceText(QStringLiteral("页基址（安装用的就是它）")),
            m_readoutPageBaseLabel);
        readoutForm->addRow(
            ks::i18n::sourceText(QStringLiteral("页内偏移")),
            m_readoutPageOffsetLabel);
        StyleSecondaryForm(readoutForm, 210);
        StyleSecondarySection(readoutGroup);
        pageLayout->addWidget(readoutGroup);

        QLabel* const cr3NoteLabel = new QLabel(
            ks::i18n::sourceText(QStringLiteral("这里不需要填 CR3：翻译时页目录基址恒传 0，表示驱动用 __readcr3()，而内核地址在任何进程的页表里都能解析；排练页的目标就在本进程用户空间里，调用线程正好也在这个进程。")),
            page);
        cr3NoteLabel->setWordWrap(true);
        ApplyStatusRole(cr3NoteLabel, StatusRole::Info);
        pageLayout->addWidget(cr3NoteLabel);

        m_targetStatusLabel = new QLabel(QString(), page);
        m_targetStatusLabel->setWordWrap(true);
        pageLayout->addWidget(m_targetStatusLabel);
        pageLayout->addStretch(1);

        // 防抖定时器属于第 1 步，所以在第 1 步的 build 里建。
        m_targetDebounce = new QTimer(this);
        m_targetDebounce->setSingleShot(true);
        m_targetDebounce->setInterval(kInputDebounceMilliseconds);
        connect(m_targetDebounce, &QTimer::timeout, this, [this]() {
            startTargetResolve();
        });

        connect(
            m_sourceBox,
            &QComboBox::currentIndexChanged,
            this,
            [this](int) { onTargetSourceChanged(); });
        connect(
            m_moduleBox,
            &QComboBox::currentIndexChanged,
            this,
            [this](int) { scheduleTargetResolve(); });
        connect(m_moduleReloadButton, &QPushButton::clicked, this, [this]() {
            refreshModuleList();
        });
        connect(m_moduleOffsetEdit, &QLineEdit::textChanged, this, [this]() {
            scheduleTargetResolve();
        });
        connect(m_kernelVaEdit, &QLineEdit::textChanged, this, [this]() {
            scheduleTargetResolve();
        });
        connect(m_rawPaEdit, &QLineEdit::textChanged, this, [this]() {
            scheduleTargetResolve();
        });
        connect(m_rehearsalAllocButton, &QPushButton::clicked, this, [this]() {
            if (allocateRehearsalPage())
            {
                scheduleTargetResolve();
            }
        });

        // 默认停在排练：它是唯一一个可以在不冒险的前提下走完五步的入口，
        // 也与 HvmHookPlan::targetSource 的默认值一致。
        m_sourceBox->setCurrentIndex(
            static_cast<int>(HvmHookTargetSource::Rehearsal));
        m_sourceStack->setCurrentIndex(
            static_cast<int>(HvmHookTargetSource::Rehearsal));
        return page;
    }

    void HvmHookWizard::onTargetSourceChanged()
    {
        if (m_sourceBox == nullptr)
        {
            return;
        }
        const int index = m_sourceBox->currentIndex();
        if (index < 0)
        {
            return;
        }
        const HvmHookTargetSource source =
            static_cast<HvmHookTargetSource>(index);
        if (m_sourceStack != nullptr)
        {
            m_sourceStack->setCurrentIndex(index);
        }

        // 属于旧入口的字段一律清干净：留着旧值会让第 4 步的摘要显示一个用户
        // 已经不再选择的目标，而摘要正是安装前唯一一次复核的机会。
        m_plan.targetSource = source;
        m_plan.moduleName.clear();
        m_plan.moduleBase = 0;
        m_plan.imageSize = 0;
        m_plan.offset = 0;
        m_plan.virtualAddress = 0;
        m_plan.fullPhysicalAddress = 0;
        m_plan.pageBasePhysical = 0;
        m_plan.pageOffset = 0;
        m_plan.resolved = false;
        // 基线与补丁是上一个目标那一页的字节，换了目标就不再是任何东西的基线。
        m_plan.baselinePage.clear();
        m_plan.patchBytes.clear();
        if (m_patchEditor != nullptr)
        {
            m_patchEditor->clear();
        }
        // 序号在这里就要作废：换入口之后到防抖到点之前有一段空窗，上一个入口那次
        // 翻译要是正好在这段空窗里飞回来，序号还相等，就会把旧入口的页几何写进
        // 新入口的计划里。
        ++m_targetResolveSequence;

        updateTargetReadout();
        updateNavigationState();
        scheduleTargetResolve();
    }

    void HvmHookWizard::scheduleTargetResolve()
    {
        if (m_targetDebounce == nullptr)
        {
            startTargetResolve();
            return;
        }
        // 每敲一个字符发一次阻塞 IOCTL 会把 UI 拖垮，所以先攒一下。
        m_targetDebounce->start();
    }

    void HvmHookWizard::startTargetResolve()
    {
        if (m_targetResolveInFlight)
        {
            // 单飞：在飞的那一条回来时会重新排一次防抖，不叠发。
            if (m_targetDebounce != nullptr)
            {
                m_targetDebounce->start();
            }
            return;
        }

        const HvmHookTargetSource source = m_plan.targetSource;
        quint64 virtualAddress = 0;
        quint64 rawPhysicalAddress = 0;

        switch (source)
        {
        case HvmHookTargetSource::ModuleOffset:
        {
            const int moduleIndex =
                (m_moduleBox != nullptr) ? m_moduleBox->currentIndex() : -1;
            if (moduleIndex < 0 || moduleIndex >= m_modules.size())
            {
                m_plan.resolved = false;
                updateTargetReadout();
                if (m_targetStatusLabel != nullptr)
                {
                    m_targetStatusLabel->setText(ks::i18n::sourceText(
                        QStringLiteral("还没有选择模块。")));
                    ApplyStatusRole(m_targetStatusLabel, StatusRole::Idle);
                }
                updateNavigationState();
                return;
            }
            const HvmHookModuleChoice& choice = m_modules.at(moduleIndex);
            quint64 offset = 0;
            const QString offsetText = (m_moduleOffsetEdit != nullptr)
                ? m_moduleOffsetEdit->text()
                : QString();
            if (!parseHexQuint64(offsetText, &offset))
            {
                m_plan.resolved = false;
                updateTargetReadout();
                if (m_targetStatusLabel != nullptr)
                {
                    m_targetStatusLabel->setText(ks::i18n::sourceText(
                        QStringLiteral("模块内偏移不是合法的十六进制数。")));
                    ApplyStatusRole(m_targetStatusLabel, StatusRole::Error);
                }
                updateNavigationState();
                return;
            }
            // 本地夹一遍上界，不满足就当场拒绝且不发 IOCTL：这是四个入口里
            // 唯一一个能防住「地址抄错一位」的入口，夹不住就白选了。
            if (choice.imageSize == 0 || offset >= choice.imageSize)
            {
                m_plan.resolved = false;
                m_plan.offset = offset;
                updateTargetReadout();
                if (m_targetStatusLabel != nullptr)
                {
                    m_targetStatusLabel->setText(ks::i18n::sourceText(
                        QStringLiteral("偏移 %1 超出了模块 %2 的映像大小 %3，已在本地拒绝，没有发起翻译。"))
                        .arg(hexText(offset))
                        .arg(choice.name)
                        .arg(hexText(choice.imageSize)));
                    ApplyStatusRole(m_targetStatusLabel, StatusRole::Error);
                }
                updateNavigationState();
                return;
            }
            m_plan.moduleName = choice.name;
            m_plan.moduleBase = choice.baseAddress;
            m_plan.imageSize = choice.imageSize;
            m_plan.offset = offset;
            virtualAddress = choice.baseAddress + offset;
            break;
        }
        case HvmHookTargetSource::KernelVa:
        {
            const QString text =
                (m_kernelVaEdit != nullptr) ? m_kernelVaEdit->text() : QString();
            if (!parseHexQuint64(text, &virtualAddress))
            {
                m_plan.resolved = false;
                updateTargetReadout();
                if (m_targetStatusLabel != nullptr)
                {
                    m_targetStatusLabel->setText(ks::i18n::sourceText(
                        QStringLiteral("内核虚拟地址不是合法的十六进制数。")));
                    ApplyStatusRole(m_targetStatusLabel, StatusRole::Error);
                }
                updateNavigationState();
                return;
            }
            break;
        }
        case HvmHookTargetSource::RawPa:
        {
            const QString text =
                (m_rawPaEdit != nullptr) ? m_rawPaEdit->text() : QString();
            if (!parseHexQuint64(text, &rawPhysicalAddress))
            {
                m_plan.resolved = false;
                updateTargetReadout();
                if (m_targetStatusLabel != nullptr)
                {
                    m_targetStatusLabel->setText(ks::i18n::sourceText(
                        QStringLiteral("物理地址不是合法的十六进制数。")));
                    ApplyStatusRole(m_targetStatusLabel, StatusRole::Error);
                }
                updateNavigationState();
                return;
            }
            break;
        }
        case HvmHookTargetSource::Rehearsal:
        {
            if (m_rehearsalPage == nullptr)
            {
                m_plan.resolved = false;
                updateTargetReadout();
                if (m_targetStatusLabel != nullptr)
                {
                    m_targetStatusLabel->setText(ks::i18n::sourceText(
                        QStringLiteral("还没有分配排练页。")));
                    ApplyStatusRole(m_targetStatusLabel, StatusRole::Idle);
                }
                updateNavigationState();
                return;
            }
            virtualAddress =
                static_cast<quint64>(reinterpret_cast<quintptr>(m_rehearsalPage));
            break;
        }
        default:
            break;
        }

        std::shared_ptr<HvmRehearsalResource::Reservation> rehearsalAccess;
        if (!retainRehearsalAccess(rehearsalAccess)) return;
        m_plan.virtualAddress = virtualAddress;
        m_targetResolveInFlight = true;
        ++m_targetResolveSequence;
        const quint64 sequence = m_targetResolveSequence;
        if (m_targetStatusLabel != nullptr)
        {
            // 等待期间也要有一帧可用的界面：只换文字，不禁用输入框，
            // 否则用户会在自己敲字的过程中被反复夺走焦点。
            m_targetStatusLabel->setText(ks::i18n::sourceText(
                QStringLiteral("正在翻译目标地址...")));
            ApplyStatusRole(m_targetStatusLabel, StatusRole::Info);
        }

        QPointer<HvmHookWizard> safeThis(this);
        std::thread([safeThis, sequence, source, virtualAddress,
                     rawPhysicalAddress, rehearsalAccess]() {
            const HvmHookTargetResolution resolution = resolveTargetBlocking(
                source, virtualAddress, rawPhysicalAddress);
            if (safeThis == nullptr)
            {
                return;
            }
            QMetaObject::invokeMethod(
                safeThis,
                [safeThis, sequence, resolution]() {
                    if (safeThis == nullptr)
                    {
                        return;
                    }
                    safeThis->applyTargetResolve(sequence, resolution);
                },
                Qt::QueuedConnection);
        }).detach();
    }

    void HvmHookWizard::applyTargetResolve(
        const quint64 sequence,
        const HvmHookTargetResolution& resolution)
    {
        // 单飞标志要先清：同一时刻最多只有一条在飞，所以任何一次回来都对应它。
        // 放在序号判断之后清的话，一次被作废的结果会把这个标志永远留在真，
        // 之后所有翻译都发不出去。
        m_targetResolveInFlight = false;
        if (sequence != m_targetResolveSequence)
        {
            // 已经被后续输入作废的旧地址。落地它会让页几何与输入框对不上，
            // 而那正是这条流程要消灭的那类错误。
            return;
        }

        const quint64 previousPageBase = m_plan.pageBasePhysical;
        const quint64 previousDisplayBase = m_plan.hasVirtualAddress()
            ? (m_plan.virtualAddress & ~0xFFFULL) : previousPageBase;
        m_plan.virtualAddress = resolution.virtualAddress;
        m_plan.fullPhysicalAddress = resolution.fullPhysicalAddress;
        m_plan.pageBasePhysical = resolution.pageBasePhysical;
        m_plan.pageOffset = resolution.pageOffset;
        m_plan.resolved = resolution.ok;
        const quint64 displayBase = m_plan.hasVirtualAddress()
            ? (m_plan.virtualAddress & ~0xFFFULL) : m_plan.pageBasePhysical;
        if (m_plan.pageBasePhysical != previousPageBase || displayBase != previousDisplayBase)
        {
            // 换了页就换了基线。留着上一页的字节，第 2 步会拿它当底稿去拼影子页，
            // 而那一页正是被处理器执行的那一份。
            m_plan.baselinePage.clear();
            m_plan.patchBytes.clear();
            if (m_patchEditor != nullptr)
            {
                m_patchEditor->clear();
            }
        }

        updateTargetReadout();
        if (m_targetStatusLabel != nullptr)
        {
            m_targetStatusLabel->setText(resolution.message);
            ApplyStatusRole(
                m_targetStatusLabel,
                resolution.ok ? StatusRole::Success : StatusRole::Error);
        }
        updateNavigationState();
    }

    HvmHookTargetResolution HvmHookWizard::resolveTargetBlocking(
        const HvmHookTargetSource source,
        const quint64 virtualAddress,
        const quint64 rawPhysicalAddress)
    {
        HvmHookTargetResolution resolution;

        if (source == HvmHookTargetSource::RawPa)
        {
            // 这条路径没有虚拟地址，也没有翻译这一步：用户给的就是物理地址。
            resolution.virtualAddress = 0;
            resolution.fullPhysicalAddress = rawPhysicalAddress;
            resolution.pageBasePhysical = rawPhysicalAddress & ~0xFFFULL;
            resolution.pageOffset =
                static_cast<quint32>(rawPhysicalAddress & 0xFFFULL);
            if (resolution.pageBasePhysical >= kMaxTargetPhysical)
            {
                resolution.ok = false;
                resolution.message = ks::i18n::sourceText(
                    QStringLiteral("页基址 %1 不小于 64 TiB，驱动会直接拒绝这一条。"))
                    .arg(hexText(resolution.pageBasePhysical));
                return resolution;
            }
            resolution.ok = true;
            resolution.message = ks::i18n::sourceText(
                QStringLiteral("已按裸物理地址取页几何，没有做任何翻译，也没有校验这一页是不是 RAM、归谁。"));
            return resolution;
        }

        if (virtualAddress == 0ULL)
        {
            resolution.ok = false;
            resolution.message = ks::i18n::sourceText(
                QStringLiteral("还没有得到有效的虚拟地址。"));
            return resolution;
        }

        // 页目录基址恒传 0：驱动会用 __readcr3()，内核地址在任何进程页表里都能
        // 解析，排练页则本来就在调用线程所在的这个进程里。
        const ksword::hvm::HvmMemoryResult translated =
            ksword::hvm::translate(0ULL, virtualAddress);
        resolution.virtualAddress = virtualAddress;
        resolution.usedDirectWindow = translated.usedDirectWindow;
        if (!translated.ok)
        {
            resolution.ok = false;
            resolution.message = translated.message;
            return resolution;
        }

        resolution.fullPhysicalAddress = translated.physicalAddress;
        resolution.pageBasePhysical = translated.physicalAddress & ~0xFFFULL;
        resolution.pageOffset =
            static_cast<quint32>(translated.physicalAddress & 0xFFFULL);

        // 自洽性检查：页内偏移在翻译前后必须一致。不一致说明翻译自相矛盾，
        // 这时候拿到的页基址不可信，宁可当场拒绝也不要往下走。
        const quint32 virtualPageOffset =
            static_cast<quint32>(virtualAddress & 0xFFFULL);
        if (resolution.pageOffset != virtualPageOffset)
        {
            resolution.ok = false;
            resolution.message = ks::i18n::sourceText(
                QStringLiteral("翻译自相矛盾：虚拟地址的页内偏移是 %1，返回的物理地址的页内偏移却是 %2，这一条已拒绝。"))
                .arg(hexText(virtualPageOffset))
                .arg(hexText(resolution.pageOffset));
            return resolution;
        }
        if (resolution.pageBasePhysical >= kMaxTargetPhysical)
        {
            resolution.ok = false;
            resolution.message = ks::i18n::sourceText(
                QStringLiteral("页基址 %1 不小于 64 TiB，驱动会直接拒绝这一条。"))
                .arg(hexText(resolution.pageBasePhysical));
            return resolution;
        }

        resolution.ok = true;
        resolution.message = resolution.usedDirectWindow
            ? ks::i18n::sourceText(
                QStringLiteral("翻译成功，走的是私有页表窗口。"))
            : ks::i18n::sourceText(
                QStringLiteral("翻译成功，但退化到了 MmCopyMemory 路径：仍然能翻译，只是不再规避内核层 Hook。这是一个读数，不是失败。"));
        return resolution;
    }

    void HvmHookWizard::refreshModuleList()
    {
        if (m_moduleQueryInFlight)
        {
            return;
        }
        m_moduleQueryInFlight = true;
        ++m_moduleQuerySequence;
        const quint64 sequence = m_moduleQuerySequence;
        if (m_moduleReloadButton != nullptr)
        {
            m_moduleReloadButton->setEnabled(false);
        }

        QPointer<HvmHookWizard> safeThis(this);
        std::thread([safeThis, sequence]() {
            // 走 R3 的 NtQuerySystemInformation，不依赖驱动，可在任意线程调用。
            KernelThreadAuditTab::ModuleQueryStatus status =
                KernelThreadAuditTab::ModuleQueryStatus::Ok;
            long nativeStatus = 0;
            unsigned long requiredBytes = 0;
            const std::vector<KernelThreadAuditTab::ModuleRecord> records =
                KernelThreadAuditTab::queryKernelModules(
                    &status, &nativeStatus, &requiredBytes);

            // 在后台线程里就投影成值层结构，UI 线程只搬一份可拷贝的数据。
            QVector<HvmHookModuleChoice> choices;
            choices.reserve(static_cast<qsizetype>(records.size()));
            for (const auto& record : records)
            {
                if (record.baseAddress == 0)
                {
                    continue;
                }
                HvmHookModuleChoice choice;
                choice.name = record.name;
                choice.path = record.path;
                choice.baseAddress = static_cast<quint64>(record.baseAddress);
                // imageSize 在这里就升到 64 位：「基址 + 偏移」用 32 位去比会把
                // 一个越界的偏移算成看起来合法的地址。
                choice.imageSize = static_cast<quint64>(record.imageSize);
                choice.kernelImage = record.kernelImage;
                choices.append(choice);
            }
            const bool ok =
                status == KernelThreadAuditTab::ModuleQueryStatus::Ok;

            if (safeThis == nullptr)
            {
                return;
            }
            QMetaObject::invokeMethod(
                safeThis,
                [safeThis, sequence, choices, ok]() {
                    if (safeThis == nullptr)
                    {
                        return;
                    }
                    // 同上：单飞标志先清，否则一次被作废的枚举会把它锁在真。
                    safeThis->m_moduleQueryInFlight = false;
                    if (sequence != safeThis->m_moduleQuerySequence)
                    {
                        return;
                    }
                    if (safeThis->m_moduleReloadButton != nullptr)
                    {
                        safeThis->m_moduleReloadButton->setEnabled(
                            !safeThis->m_busy);
                    }
                    safeThis->m_modules = choices;
                    if (safeThis->m_moduleBox != nullptr)
                    {
                        const QSignalBlocker blocker(safeThis->m_moduleBox);
                        safeThis->m_moduleBox->clear();
                        for (const auto& choice : safeThis->m_modules)
                        {
                            safeThis->m_moduleBox->addItem(
                                QStringLiteral("%1  %2")
                                    .arg(choice.name)
                                    .arg(hexText(choice.baseAddress)));
                        }
                    }
                    if (safeThis->m_moduleRangeLabel != nullptr)
                    {
                        safeThis->m_moduleRangeLabel->setText(ok
                            ? ks::i18n::sourceText(
                                QStringLiteral("已枚举 %1 个内核模块。"))
                                .arg(choices.size())
                            : ks::i18n::sourceText(
                                QStringLiteral("内核模块枚举失败，暂时无法列出模块。")));
                        ApplyStatusRole(
                            safeThis->m_moduleRangeLabel,
                            ok ? StatusRole::Info : StatusRole::Error);
                    }
                    if (safeThis->m_plan.targetSource
                        == HvmHookTargetSource::ModuleOffset)
                    {
                        safeThis->scheduleTargetResolve();
                    }
                },
                Qt::QueuedConnection);
        }).detach();
    }

    void HvmHookWizard::updateTargetReadout()
    {
        if (m_readoutVaLabel != nullptr)
        {
            m_readoutVaLabel->setText(
                m_plan.targetSource == HvmHookTargetSource::RawPa
                    ? ks::i18n::sourceText(
                        QStringLiteral("本入口没有虚拟地址"))
                    : hexText(m_plan.virtualAddress));
        }
        if (m_readoutFullPaLabel != nullptr)
        {
            m_readoutFullPaLabel->setText(hexText(m_plan.fullPhysicalAddress));
        }
        if (m_readoutPageBaseLabel != nullptr)
        {
            m_readoutPageBaseLabel->setText(hexText(m_plan.pageBasePhysical));
        }
        if (m_readoutPageOffsetLabel != nullptr)
        {
            m_readoutPageOffsetLabel->setText(
                QStringLiteral("%1 (%2)")
                    .arg(hexText(m_plan.pageOffset))
                    .arg(m_plan.pageOffset));
        }
        if (m_moduleRangeLabel != nullptr
            && m_plan.targetSource == HvmHookTargetSource::ModuleOffset
            && m_plan.imageSize != 0)
        {
            m_moduleRangeLabel->setText(ks::i18n::sourceText(
                QStringLiteral("模块 %1 的地址区间是 %2 .. %3，偏移必须小于 %4。"))
                .arg(m_plan.moduleName)
                .arg(hexText(m_plan.moduleBase))
                .arg(hexText(m_plan.moduleBase + m_plan.imageSize))
                .arg(hexText(m_plan.imageSize)));
            ApplyStatusRole(m_moduleRangeLabel, StatusRole::Info);
        }
    }

    bool HvmHookWizard::allocateRehearsalPage()
    {
        if (m_rehearsalPage != nullptr)
        {
            return true;
        }
        // Admission is registered before allocating or accepting any worker.
        // A shutdown-raced null job is an abandoned epoch, never reopened.
        static_assert(KSWORD_ARK_HVM_MAX_VIEWS == 32, "rehearsal view capacity");
        auto resource = std::make_shared<HvmRehearsalResource>(
            [](const unsigned long viewId) { return ksword::hvm::removeView(viewId).ok; },
            [](void* const allocation) {
                (void)::VirtualUnlock(allocation, static_cast<SIZE_T>(kPageBytes));
                return ::VirtualFree(allocation, 0, MEM_RELEASE) != FALSE;
            });
        auto cleanup = RetainedCleanupJob::create(
            [resource]() { return resource->cleanup(); }, 0,
            [resource]() { resource->close(); },
            [resource]() { return resource->isIdle(); });
        if (!cleanup) return false;
        m_rehearsalResource = std::move(resource);
        m_rehearsalCleanup = std::move(cleanup);
        // VirtualAlloc 给出的地址天然 4 KiB 对齐，所以排练入口不需要额外做页对齐。
        BOOL locked = FALSE;
        DWORD allocationError = ERROR_SHUTDOWN_IN_PROGRESS;
        DWORD lockError = ERROR_SUCCESS;
        void* const page = m_rehearsalResource->allocatePage([&]() -> void* {
            void* const allocation = ::VirtualAlloc(nullptr,
                static_cast<SIZE_T>(kPageBytes), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (allocation == nullptr) { allocationError = ::GetLastError(); return nullptr; }
            static_cast<volatile unsigned char*>(allocation)[0] = kRehearsalMarkerByte;
            locked = ::VirtualLock(allocation, static_cast<SIZE_T>(kPageBytes));
            lockError = ::GetLastError();
            return allocation;
        });
        if (page == nullptr)
        {
            if (m_rehearsalLabel != nullptr)
            {
                m_rehearsalLabel->setText(ks::i18n::sourceText(
                    QStringLiteral("排练页分配失败：Win32 错误 %1。"))
                    .arg(allocationError));
                ApplyStatusRole(m_rehearsalLabel, StatusRole::Error);
            }
            return false;
        }

        // 顺序不可换：先写一个字节让页真正落到一个物理帧上，再 VirtualLock
        // 把它钉住。没有驻留的页翻译出来的帧随时会换人，而接下来要往那个帧上
        // 挂 EPT 视图 —— 帧换了人，视图就挂在别人身上了。
        m_rehearsalPage = page;

        if (m_rehearsalLabel != nullptr)
        {
            const quint64 address =
                static_cast<quint64>(reinterpret_cast<quintptr>(page));
            m_rehearsalLabel->setText(locked
                ? ks::i18n::sourceText(
                    QStringLiteral("排练页已分配并锁定：虚拟地址 %1，偏移 0 处写入了标记字节 0xA5，其余字节由 VirtualAlloc 清零。"))
                    .arg(hexText(address))
                : ks::i18n::sourceText(
                    QStringLiteral("排练页已分配，但 VirtualLock 失败（Win32 错误 %1）：这一页的物理帧随时可能换人，翻译到的页基址不可信。"))
                    .arg(lockError));
            ApplyStatusRole(
                m_rehearsalLabel,
                locked ? StatusRole::Success : StatusRole::Warning);
        }
        if (m_rehearsalAllocButton != nullptr)
        {
            m_rehearsalAllocButton->setEnabled(false);
        }
        return true;
    }

    void HvmHookWizard::releaseRehearsalPage()
    {
        if (m_rehearsalPage == nullptr)
        {
            return;
        }
        if (m_rehearsalCleanup) m_rehearsalCleanup->requestCleanup();
        m_rehearsalPage = nullptr;
        m_rehearsalCleanup.reset();
        m_rehearsalResource.reset();
    }

    bool HvmHookWizard::retainRehearsalAccess(std::shared_ptr<HvmRehearsalResource::Reservation>& reservation)
    {
        if (m_plan.targetSource != HvmHookTargetSource::Rehearsal) return true;
        if (!m_rehearsalResource) return false;
        reservation = m_rehearsalResource->reserve(m_rehearsalCleanup);
        return static_cast<bool>(reservation);
    }

    // =====================================================================
    // 第 4 步：安装
    // =====================================================================

    QWidget* HvmHookWizard::buildInstallPage()
    {
        QWidget* const page = new QWidget(this);
        QVBoxLayout* const pageLayout = new QVBoxLayout(page);
        pageLayout->setContentsMargins(0, 0, 0, 0);
        pageLayout->setSpacing(12);

        m_installSummaryView = new StructuredFieldView(page);
        pageLayout->addWidget(m_installSummaryView, 1);

        QLabel* const riskLabel = new QLabel(
            ks::i18n::sourceText(QStringLiteral("HOOK 不能当作安全防护：对这一页的读写访问真页，不会触发事件。翻转瞬间的访问、与已有翻转重叠、指令跨页，都可能导致退出虚拟化。")),
            page);
        riskLabel->setWordWrap(true);
        ApplyStatusRole(riskLabel, StatusRole::Error);
        pageLayout->addWidget(riskLabel);

        QLabel* const windowLabel = new QLabel(
            ks::i18n::sourceText(QStringLiteral("安装前会重读一次目标页做 TOCTOU 比对，这把窗口收窄到了一次 IOCTL，但不为零 —— 对一页活着的内核代码，这个窗口关不掉。")),
            page);
        windowLabel->setWordWrap(true);
        ApplyStatusRole(windowLabel, StatusRole::Warning);
        pageLayout->addWidget(windowLabel);

        m_installButton = new QPushButton(
            ks::i18n::sourceText(QStringLiteral("确认并安装这条 HOOK 视图")),
            page);
        NormalizeToolbarControl(m_installButton);
        pageLayout->addWidget(m_installButton);

        m_installStatusLabel = new QLabel(QString(), page);
        m_installStatusLabel->setWordWrap(true);
        pageLayout->addWidget(m_installStatusLabel);

        connect(m_installButton, &QPushButton::clicked, this, [this]() {
            startInstall();
        });
        return page;
    }

    FieldDocument HvmHookWizard::buildInstallSummaryDocument() const
    {
        FieldDocument document;
        document.section(QStringLiteral("目标"));
        document.field(QStringLiteral("视图类型"), QStringLiteral("HOOK（协议值 2）"));
        document.note(QStringLiteral("视图类型：HOOK（协议值 2）—— 读写走真实页，执行走影子页。"));
        document.field(QStringLiteral("目标入口"), describeHookTargetSource(m_plan.targetSource));
        if (m_plan.targetSource == HvmHookTargetSource::ModuleOffset)
        {
            document.field(QStringLiteral("模块"), m_plan.moduleName);
            document.field(QStringLiteral("模块基址"), hexText(m_plan.moduleBase));
            document.field(QStringLiteral("映像大小"), hexText(m_plan.imageSize));
            document.field(QStringLiteral("模块内偏移"), hexText(m_plan.offset));
        }
        document.field(QStringLiteral("虚拟地址"), m_plan.targetSource == HvmHookTargetSource::RawPa
            ? ks::i18n::sourceText(QStringLiteral("本入口没有虚拟地址")) : hexText(m_plan.virtualAddress));
        document.field(QStringLiteral("完整物理地址（含页内偏移）"), hexText(m_plan.fullPhysicalAddress));
        document.field(QStringLiteral("目标物理页（安装用的就是它）"), hexText(m_plan.pageBasePhysical));
        document.field(QStringLiteral("页内偏移"), hexText(m_plan.pageOffset));
        document.section(QStringLiteral("补丁"));
        document.field(QStringLiteral("影子来源"), ks::i18n::sourceText(
            QStringLiteral("影子来源：调用方提供的整页内容（Explicit，恰好 %1 字节）")).arg(kPageBytes));
        document.field(QStringLiteral("补丁起点"), hexText(m_plan.pageOffset));
        document.field(QStringLiteral("补丁长度"), QString::number(m_plan.patchLength()));
        document.field(QStringLiteral("补丁终点"), hexText(m_plan.patchEndOffset()));
        document.field(QStringLiteral("补丁几何"), m_plan.classifyPatchGeometry()
            == Ksword::Evidence::CrossPageClassification::InPage
            ? QStringLiteral("完全落在这一页内") : QStringLiteral("越过了页尾，必须拒绝"), true);
        document.section(QStringLiteral("执行方式"));
        document.note(QStringLiteral("稳态叶权限：真页 | 读 | 写，不可执行；对这一页的读写不产生 violation。"));
        document.note(QStringLiteral("翻转态叶权限：影子页 | 执行；处理器缺 execute-only 能力时驱动会静默补上读权限。"));
        document.note(QStringLiteral("HOOK 不是安全边界，失败即放行：翻转窗口里指令长度为 0 时处理器会重执行并读到真页。"));
        return document;
    }

    void HvmHookWizard::startInstall()
    {
        if (m_busy || m_installInFlight)
        {
            return;
        }
        if (!m_plan.resolved)
        {
            failBackTo(
                Step::Target,
                ks::i18n::sourceText(
                    QStringLiteral("目标还没有归一化成功，没有可装的页基址。")),
                0,
                0);
            return;
        }
        if (!m_plan.baselineIsComplete() || m_plan.patchIsEmpty())
        {
            failBackTo(
                Step::Patch,
                ks::i18n::sourceText(
                    QStringLiteral("基线不完整或补丁为空，成品影子页拼不出来。")),
                0,
                0);
            return;
        }

        QString composeFailure;
        const QByteArray shadowPage =
            m_plan.composedShadowPage(&composeFailure);
        if (shadowPage.size() != kPageBytes)
        {
            // 半成品页不能往下走：seed 是 Explicit，驱动会把这一页整份拷进影子帧，
            // 而影子帧正是被执行的那一份。
            failBackTo(
                Step::Patch,
                composeFailure.isEmpty()
                    ? ks::i18n::sourceText(
                        QStringLiteral("成品影子页拼不出完整的一页，已中止安装。"))
                    : composeFailure,
                0,
                0);
            return;
        }

        // 确认在 UI 线程弹，弹完才起后台线程。
        const QString actionTitle = ks::i18n::sourceText(
            QStringLiteral("安装一条 HOOK EPT 分离视图"));
        const QString targetDescription = ks::i18n::sourceText(
            QStringLiteral("目标物理页 %1（入口：%2），影子页由基线页 %3 字节加上 %4 字节补丁现拼，补丁从页内偏移 %5 起。"))
            .arg(hexText(m_plan.pageBasePhysical))
            .arg(describeHookTargetSource(m_plan.targetSource))
            .arg(kPageBytes)
            .arg(m_plan.patchLength())
            .arg(hexText(m_plan.pageOffset));
        const QString riskDescription = ks::i18n::sourceText(
            QStringLiteral("这一页的执行将改用影子页（含补丁），读写仍访问真页且不产生事件。可在视图面板移除这条视图撤销。HOOK 不能当作安全防护。"));
        if (!ks::ui::confirmDestructiveAction(
                this,
                QStringLiteral("HvmHookInstall"),
                actionTitle,
                targetDescription,
                riskDescription))
        {
            setStatusText(
                ks::i18n::sourceText(QStringLiteral("已取消，没有发起安装。")),
                HvmCheckVerdict::NoReading);
            return;
        }

        std::shared_ptr<HvmRehearsalResource::Reservation> rehearsalAccess;
        if (!retainRehearsalAccess(rehearsalAccess)) return;
        m_installInFlight = true;
        setBusy(true);
        if (m_installStatusLabel != nullptr)
        {
            m_installStatusLabel->setText(ks::i18n::sourceText(
                QStringLiteral("正在重读目标页并比对基线...")));
            ApplyStatusRole(m_installStatusLabel, StatusRole::Info);
        }

        const quint64 pageBase = m_plan.pageBasePhysical;
        const QByteArray baseline = m_plan.baselinePage;
        QPointer<HvmHookWizard> safeThis(this);
        std::thread([safeThis, pageBase, baseline, shadowPage, rehearsalAccess]() {
            const InstallOutcome outcome =
                performInstallBlocking(pageBase, baseline, shadowPage, rehearsalAccess);
            if (safeThis == nullptr)
            {
                return;
            }
            QMetaObject::invokeMethod(
                safeThis,
                [safeThis, outcome]() {
                    if (safeThis == nullptr)
                    {
                        return;
                    }
                    safeThis->applyInstallOutcome(outcome);
                },
                Qt::QueuedConnection);
        }).detach();
    }

    HvmHookWizard::InstallOutcome HvmHookWizard::performInstallBlocking(
        const quint64 pageBasePhysical,
        const QByteArray& baselinePage,
        const QByteArray& shadowPage,
        const std::shared_ptr<HvmRehearsalResource::Reservation>& rehearsalAccess)
    {
        InstallOutcome outcome;

        // 1) 重读目标页。从第 2 步抓基线到这里可能过了几分钟。
        outcome.freshPage = readTargetPage(pageBasePhysical, &outcome.rereadFailure);
        outcome.rereadOk =
            outcome.freshPage.size() == kPageBytes;
        if (!outcome.rereadOk)
        {
            return outcome;
        }

        // 2) 与冻结的基线逐字节比对。不同就停下 —— 我们拼出来的影子页里含的是
        //    过期的原字节，而影子页正是被执行的那一份。
        outcome.baselineMatches = (outcome.freshPage == baselinePage);
        if (!outcome.baselineMatches)
        {
            return outcome;
        }

        // 3) 比对通过意味着重读回来的字节与基线逐位相同，所以「把补丁应用到刚读
        //    回来的字节上」与调用方传进来的这一页是同一份，不需要再拼一次。
        outcome.addAttempted = true;
        outcome.addResult = ksword::hvm::addView(
            KSWORD_ARK_HVM_VIEW_KIND_HOOK,
            pageBasePhysical,
            ksword::hvm::HvmViewShadowSeed::Explicit,
            shadowPage);
        if (!outcome.addResult.ok)
        {
            return outcome;
        }

        // Publish ownership before any subsequent query or GUI delivery. Closing
        // during addView cannot lose a successfully accepted rehearsal view.
        if (rehearsalAccess) rehearsalAccess->recordInstalledView(outcome.addResult.viewId);

        // 4) 立刻回读一次：ADD 的响应里没有 shadowPhysicalAddress。
        outcome.listAfter = ksword::hvm::listViews();
        return outcome;
    }

    void HvmHookWizard::applyInstallOutcome(const InstallOutcome& outcome)
    {
        m_installInFlight = false;
        setBusy(false);

        if (!outcome.rereadOk)
        {
            failBackTo(
                Step::Patch,
                ks::i18n::sourceText(
                    QStringLiteral("安装前重读目标页失败，没有发起安装：%1"))
                    .arg(outcome.rereadFailure),
                0,
                0);
            return;
        }

        if (!outcome.baselineMatches)
        {
            // 列出变了的偏移。只说「变了」等于让人自己再去查一遍。
            QStringList changed;
            // 用 qMin 而不是 std::min：Windows.h 在某些包含顺序下会带进 min 宏，
            // 那个宏会把 std::min( 展开成一段语法上不成立的东西。
            const qsizetype length =
                qMin(outcome.freshPage.size(), m_plan.baselinePage.size());
            for (qsizetype index = 0; index < length; ++index)
            {
                if (outcome.freshPage.at(index) != m_plan.baselinePage.at(index))
                {
                    if (changed.size() >= 32)
                    {
                        changed << ks::i18n::sourceText(
                            QStringLiteral("...（还有更多，只列前 32 处）"));
                        break;
                    }
                    const uint oldByte = static_cast<uint>(
                        static_cast<quint8>(m_plan.baselinePage.at(index)));
                    const uint newByte = static_cast<uint>(
                        static_cast<quint8>(outcome.freshPage.at(index)));
                    changed << QStringLiteral("+0x%1: %2 -> %3")
                        .arg(static_cast<quint64>(index), 3, 16,
                             QLatin1Char('0'))
                        .arg(oldByte, 2, 16, QLatin1Char('0'))
                        .arg(newByte, 2, 16, QLatin1Char('0'));
                }
            }
            if (m_installSummaryView != nullptr)
            {
                m_installSummaryView->setDocument(FieldDocument{}.note(
                    ks::i18n::sourceText(
                        QStringLiteral("目标页在抓基线之后被改过，已中止安装。变化的页内偏移："))
                    + QStringLiteral("\n")
                    + changed.join(QStringLiteral("\n"))));
            }
            // 拿重读回来的这一页当新基线，用户回第 2 步重编补丁即可，
            // 不必从第 1 步重来，也不用再读一遍。
            m_plan.baselinePage = outcome.freshPage;
            if (m_shadowEditor != nullptr)
            {
                revertPatch();
            }
            failBackTo(
                Step::Patch,
                ks::i18n::sourceText(
                    QStringLiteral("目标页在抓基线之后被改过，已中止安装：影子页里含的会是过期的原字节，而影子页正是被执行的那一份。")),
                0,
                0);
            return;
        }

        if (!outcome.addAttempted)
        {
            failBackTo(
                Step::Preflight,
                ks::i18n::sourceText(
                    QStringLiteral("安装请求没有发出，卡在重读或比对这一步。")),
                0,
                0);
            return;
        }

        if (!outcome.addResult.ok)
        {
            const Step target = stepForViewFailure(
                outcome.addResult.protocolStatus,
                outcome.addResult.lastStatus);
            failBackTo(
                target,
                outcome.addResult.message,
                outcome.addResult.protocolStatus,
                outcome.addResult.lastStatus);
            return;
        }

        m_plan.installedViewId = outcome.addResult.viewId;
        m_plan.installed = true;
        m_plan.shadowPhysicalAddress = 0;
        for (const auto& entry : outcome.listAfter.views)
        {
            if (entry.viewId == m_plan.installedViewId)
            {
                m_plan.shadowPhysicalAddress = entry.shadowPhysicalAddress;
                break;
            }
        }

        const QString summary = ks::i18n::sourceText(
            QStringLiteral("已安装视图 %1：目标物理页 %2，影子物理页 %3。这只说明驱动接受了请求，是否生效请看第 5 步的读数。"))
            .arg(m_plan.installedViewId)
            .arg(hexText(m_plan.pageBasePhysical))
            .arg(m_plan.shadowPhysicalAddress != 0
                ? hexText(m_plan.shadowPhysicalAddress)
                : ks::i18n::sourceText(QStringLiteral("未读到")));
        if (m_installStatusLabel != nullptr)
        {
            m_installStatusLabel->setText(summary);
            ApplyStatusRole(m_installStatusLabel, StatusRole::Success);
        }
        // 与 failBackTo 同一个理由：先切页再写状态行，否则第 5 步的取数会把
        // 这条摘要当场盖掉。
        goToStep(Step::Verify);
        setStatusText(summary, HvmCheckVerdict::Pass);
    }
}
