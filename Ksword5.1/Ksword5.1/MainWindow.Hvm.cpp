// MainWindow.Hvm.cpp
//
// 标题栏权限按钮排里 HVM（KSwordVM，R-1 层）按钮的全部行为。
//
// 拆分理由与 KernelHvmTab 分片一致：MainWindow.cpp 已经承担了窗口、Dock、
// 权限、驱动服务等多条主线，HVM 的状态机、菜单与后台查询自成一块，混进去只会
// 让两边都更难读。
//
// 三条硬性约束：
// - 状态查询与所有控制命令都是阻塞 IOCTL，一律走后台线程，UI 线程只做展示；
// - 进入 VMX non-root 会改变全机 CPU 状态，属于高风险操作，必须走统一确认；
// - 写权限默认关闭。关闭时 HVM 只做观测，任何 R-1 改写入口都不出现在菜单里。

#include "MainWindow.h"

// Framework.h：全局任务进度管理器 kPro（标题栏 HVM 长操作的任务卡片）。
#include "Framework.h"
#include "Framework/DestructiveActionConfirmation.h"
// HvmPrepareOptions：准备前选项的文字、检查与确认，菜单与「虚拟化」页共用。
#include "HvmDock/HvmPrepareOptions.h"
#include "Internationalization/LanguageManager.h"
#include "MemoryDock/MemoryAccessBackend.h"
#include "UI/HvmControl.h"
#include "UI/TermGlossary.h"
#include "UI/HvmCrPolicyDialog.h"
#include "UI/HvmEventDialog.h"
#include "UI/HvmMemoryDialog.h"
#include "UI/HvmMsrPolicyDialog.h"
#include "UI/HvmDomainDialog.h"
#include "UI/HvmHookWizard.h"
#include "UI/HvmProcessDialog.h"
#include "UI/HvmViewDialog.h"
#include "theme.h"

#include <QAction>
#include <QDialog>
#include <QMenu>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>

#include <thread>
#include <exception>
#include <utility>

namespace
{
    /*
     * HVM 按钮的显示状态：**一个**有序状态，不是两个独立布尔量。
     *
     * 原先背景色编码"常驻是否激活"、边框与文字色编码"能力是否可用"，两个通道
     * 各自独立取值，于是能画出自相矛盾的组合——出故障时背景说"正在跑"、边框
     * 说"不可用"；更糟的是 NotPrepared 被算成"可用"，一个还没准备的驱动被画成
     * 有能力的样子，而提示文字同时在说它没准备。看的人只能二选一地相信。
     *
     * 改成单一状态之后，"按钮长什么样"与"现在能不能点、点了会发生什么"是同一
     * 件事的两种说法，不可能互相打架。
     */
    enum class HvmButtonState
    {
        Unavailable,   // 硬件门没过、驱动没起、或外层 hypervisor 占着。
        Faulted,       // 有故障或待回滚，点之前必须先重置。
        NotPrepared,   // 能力齐备但资源没准备，点一下会先准备再常驻。
        Ready,         // 已准备、未常驻，点一下启动常驻。
        Resident       // 正在常驻，点一下停止。
    };

    /*
     * 已常驻时优先表达停止入口；故障/准入拒绝不能遮住部分常驻的退出路径。
     * 未常驻时才按故障、硬件和准备模式判定能否进入。
     */
    HvmButtonState resolveHvmButtonState(
        const ksword::hvm::HvmAvailability availability,
        const bool residentActive,
        const bool faulted,
        const bool admissionReady)
    {
        // Retained residency must remain stoppable even after a capability or power refusal.
        if (residentActive) { return HvmButtonState::Resident; }
        if (availability != ksword::hvm::HvmAvailability::Available &&
            availability != ksword::hvm::HvmAvailability::NotPrepared &&
            availability != ksword::hvm::HvmAvailability::Faulted)
        {
            return HvmButtonState::Unavailable;
        }
        if (faulted || availability == ksword::hvm::HvmAvailability::Faulted)
        {
            return HvmButtonState::Faulted;
        }
        if (!admissionReady) { return HvmButtonState::Unavailable; }
        if (availability == ksword::hvm::HvmAvailability::NotPrepared)
        {
            return HvmButtonState::NotPrepared;
        }
        return HvmButtonState::Ready;
    }

    QString buildHvmButtonStyle(const HvmButtonState state)
    {
        const bool residentActive = state == HvmButtonState::Resident;
        // 只有 Ready 与 Resident 是"这一刻真的可以按预期工作"。
        // NotPrepared 画成弱可用：能点，但点了要先走一步准备。
        const bool available = state == HvmButtonState::Ready ||
            state == HvmButtonState::Resident ||
            state == HvmButtonState::NotPrepared;
        const QString backgroundColor = residentActive
            ? KswordTheme::PrimaryBlueHex
            : KswordTheme::SurfaceHex();
        /*
         * 故障单独一种颜色，不与"不可用"合流。
         *
         * 两者要人做的事完全不同：故障是点一下重置就能继续，不可用是这台机器
         * 或这套配置根本走不通。画成同一个灰色，一次可恢复的故障会被读成"换台
         * 机器吧"，而那正好是最贵的误读。
         */
        const bool faulted = state == HvmButtonState::Faulted;
        // 非激活态的强调色文字要先对 Surface 校准，否则高亮度强调色会糊在底上。
        const QString textColor = residentActive
            ? KswordTheme::OnAccentHex()
            : (faulted
                ? KswordTheme::WarningHex()
                : (available
                    ? KswordTheme::AccentButtonTextHex()
                    : KswordTheme::TextSecondaryHex()));
        const QString borderColor = faulted
            ? KswordTheme::WarningHex()
            : (available
                ? KswordTheme::PrimaryBlueBorderHex
                : KswordTheme::BorderHex());
        const QString hoverColor = residentActive
            ? KswordTheme::PrimaryBlueSolidHoverHex()
            : KswordTheme::PrimaryBlueSubtleHex();
        const QString hoverTextColor = residentActive
            ? KswordTheme::OnAccentHex()
            : KswordTheme::TextPrimaryColorHex();
        return QStringLiteral(
            "QPushButton {"
            "  background:%1;"
            "  color:%2;"
            "  border:1px solid %3;"
            "  border-radius:3px;"
            "  padding:2px 8px;"
            "  font-weight:600;"
            "}"
            "QPushButton:hover {"
            "  background:%4;"
            "  color:%5;"
            "  border:1px solid %4;"
            "}"
            "QPushButton:pressed {"
            "  background:%6;"
            "  color:%5;"
            "}"
            "QPushButton:disabled {"
            "  color:%7;"
            "}")
            .arg(backgroundColor)
            .arg(textColor)
            .arg(borderColor)
            .arg(hoverColor)
            .arg(hoverTextColor)
            .arg(KswordTheme::PrimaryBluePressedHex)
            .arg(KswordTheme::TextSecondaryHex());
    }

    // beginHvmProgressTask 作用：为标题栏发起的 HVM 长操作登记一张任务卡片，并立即显示忙碌滑块。
    // 调用方式：确认通过、后台线程启动前在 UI 线程调用；返回的任务号交给完成回调。
    // 传入：owner 为主窗口（窗口销毁时卡片自动移除）；taskSource/stepSource 为中文源文，卡片显示时翻译。
    // 传出：任务号；驱动命令没有中间进度，因此不提供确定比例。
    int beginHvmProgressTask(QObject* owner, const char* taskSource, const char* stepSource)
    {
        const int progressPid = kPro.add(owner, taskSource, stepSource);
        kPro.set(progressPid, stepSource, 0, kProgress::kIndeterminateProgress);
        return progressPid;
    }

    // finishHvmProgressTask 作用：按命令结果结束任务卡片。
    // 调用方式：完成回调回到 UI 线程后调用；任务号为 0 时不做任何事。
    // 传入：progressPid 为 beginHvmProgressTask 返回的任务号；succeeded 为命令是否成功。
    void finishHvmProgressTask(const int progressPid, const bool succeeded)
    {
        if (progressPid == 0)
        {
            return;
        }
        kPro.finish(progressPid,
            succeeded ? kProgressState::Success : kProgressState::Failure,
            succeeded ? "已完成" : "失败");
    }
}

HvmDock* MainWindow::createHvmDockContent()
{
    auto* const dockContent = new HvmDock(this);
    dockContent->setActionHandler([this](const HvmDock::Action action) {
        handleHvmDockAction(action);
    });
    dockContent->setCommandOperationHandler([this](bool running) {
        m_hvmOperationRunning = running;
        applyHvmButtonState();
        if (!running) { refreshHvmStatusAsync(); }
    });
    // 「准备前选项」复选框：请求落到与右键菜单同一个实现（互斥、写权限前置、
    // 高危确认都在里面），结束后刷新标题栏按钮与状态快照。复选框的勾选由
    // HvmDock 在回调返回后按真实设置重画。
    dockContent->setPrepareOptionHandler(
        [this](const ks::ui::HvmPrepareOption option, const bool checked) {
            (void)ks::ui::requestHvmPrepareOption(this, option, checked, m_hvmBackend);
            applyHvmButtonState();
            refreshHvmStatusAsync();
        });
    return dockContent;
}

void MainWindow::handleHvmDockAction(const HvmDock::Action action)
{
    // 这一层只做分派。每一条都落到右键菜单用的同一个实现上，包括那几处
    // confirmDestructiveAction 高危确认——两个入口因此不可能走出两套口径。
    const auto showHvmDialog = [](QDialog* const dialog) {
        // 无父窗口模态：R-1 面板要能和主界面并排使用，与右键菜单一致。
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->show();
    };

    switch (action)
    {
    case HvmDock::Action::ToggleResident:
        handleHvmStatusButtonClicked();
        return;
    case HvmDock::Action::SelfTest:
        if (m_hvmWidget != nullptr) { m_hvmWidget->testPreparedBackend(); }
        return;
    case HvmDock::Action::Soak:
        runHvmSoak(5000);
        return;
    case HvmDock::Action::PrepareResources:
        runHvmPrepare();
        return;
    case HvmDock::Action::ReleaseResources:
        runHvmRelease();
        return;
    case HvmDock::Action::ResetFault:
        runHvmFaultReset();
        return;
    case HvmDock::Action::OpenHookWizard:
        // 向导自己管非模态生命周期与 WA_DeleteOnClose（openWizard 的契约），
        // 所以这一条不走 showHvmDialog —— 走了会重复设置属性并多一层 show。
        ks::ui::HvmHookWizard::openWizard(this);
        return;
    case HvmDock::Action::OpenViewDialog:
        showHvmDialog(new HvmViewDialog(this));
        return;
    case HvmDock::Action::OpenDomainDialog:
        showHvmDialog(new HvmDomainDialog(this));
        return;
    case HvmDock::Action::OpenMsrPolicyDialog:
        showHvmDialog(new HvmMsrPolicyDialog(this));
        return;
    case HvmDock::Action::OpenCrPolicyDialog:
        showHvmDialog(new HvmCrPolicyDialog(this));
        return;
    case HvmDock::Action::OpenMemoryDialog:
        showHvmDialog(new HvmMemoryDialog(this));
        return;
    case HvmDock::Action::OpenEventDialog:
        showHvmDialog(new HvmEventDialog(this));
        return;
    case HvmDock::Action::OpenProcessDialog:
        showHvmDialog(new HvmProcessDialog(this));
        return;
    }
}

void MainWindow::applyHvmButtonState()
{
    // HVM 页的状态轮询看不到"命令正在跑"这件事：命令期间驱动侧状态锁被独占，
    // 查询只会排在它后面。只能由发起命令的这一侧推过去。
    if (m_hvmWidget != nullptr)
    {
        m_hvmWidget->setOperationRunning(m_hvmOperationRunning);
    }
    if (m_hvmStatusButton == nullptr)
    {
        return;
    }
    // 周期状态仍查询，实际状态/主题不变时不重复制造 StyleChange 和图标重建。
    const QString hvmStyle = buildHvmButtonStyle(resolveHvmButtonState(
        m_hvmAvailability,
        m_hvmResidentActive,
        m_hvmFaulted,
        m_hvmAvailable));
    if (m_hvmStatusButton->styleSheet() != hvmStyle)
    {
        m_hvmStatusButton->setStyleSheet(hvmStyle);
    }
    // 操作进行中禁用按钮：常驻切换与保持自检都会独占驱动侧状态锁。
    if (m_hvmStatusButton->isEnabled() != !m_hvmOperationRunning)
    {
        m_hvmStatusButton->setEnabled(!m_hvmOperationRunning);
    }
    /*
     * 提示文字跟随显示名。
     *
     * 这里原先写死 "HVM"，于是设置里把显示名换成 HVM 或 R-1 之后，按钮文字改了
     * 而提示还在自称 HVM——同一个控件的两处文本各叫各的名字。
     */
    const QString hvmName = ks::settings::hvmDisplayNameLabel(
        m_currentAppearanceSettings.hvmDisplayName);
    if (m_hvmOperationRunning)
    {
        m_hvmStatusButton->setToolTip(
            ks::i18n::sourceText(QStringLiteral("%1 操作进行中...")).arg(hvmName));
        return;
    }
    // 默认提示自带释义；驱动回报的状态详情前面补一行术语释义，悬停时先知道这个按钮是什么。
    if (m_hvmTooltip.isEmpty())
    {
        m_hvmStatusButton->setToolTip(
            ks::i18n::sourceText(QStringLiteral("%1：KSwordVM 硬件虚拟化（R-1）常驻状态。左键启动或停止常驻，右键打开 R-1 能力菜单。")).arg(hvmName));
        return;
    }
    m_hvmStatusButton->setToolTip(ks::ui::TermDefinition(QStringLiteral("hvm")) + QStringLiteral("\n") + m_hvmTooltip);
}

void MainWindow::bindMemoryHvmAvailabilityConsumer()
{
    if (!m_memoryWidget) { return; }
    const QPointer<MainWindow> owner(this);
    const QPointer<MemoryDock> consumer(m_memoryWidget);
    const std::weak_ptr<std::atomic_bool> weakLifetime = m_r0NotificationLifetime;
    consumer->requestHvmMemoryAvailability = [owner, consumer, weakLifetime]() {
        const std::shared_ptr<std::atomic_bool> lifetime = weakLifetime.lock();
        if (!owner || !consumer || !lifetime || !lifetime->load(std::memory_order_acquire)
            || owner->m_memoryWidget != consumer
            || !consumer->needsHvmMemoryAvailability())
        {
            return;
        }
        if (!owner->m_r0DriverServiceRunning)
        {
            consumer->applyHvmMemoryAvailability(consumer->hvmMemoryAvailabilityEpoch(), false,
                QStringLiteral("KswordARK 驱动未运行。请先点击 R0 启动驱动服务。"));
            return;
        }
        if (!owner->canRefreshHvmMemoryAvailability()) { return; }
        owner->refreshHvmStatusAsync();
    };
}

void MainWindow::refreshHvmStatusAsync()
{
    const QPointer<MemoryDock> memoryConsumer(m_memoryWidget);
    const bool queryMemory = canRefreshHvmMemoryAvailability() && memoryConsumer
        && memoryConsumer->needsHvmMemoryAvailability();
    const quint64 memoryEpoch = queryMemory ? memoryConsumer->hvmMemoryAvailabilityEpoch() : 0;
    // 合并并发查询：权限按钮刷新是周期性的，堆积请求只会拖慢驱动。
    if (m_hvmQueryInFlight || m_hvmOperationRunning)
    {
        if (queryMemory && (!m_hvmQueryIncludesMemoryAvailability
            || m_hvmMemoryAvailabilityQueryEpoch != memoryEpoch))
        {
            m_hvmMemoryAvailabilityFollowupPending = true;
        }
        return;
    }
    m_hvmQueryInFlight = true;
    m_hvmQueryIncludesMemoryAvailability = queryMemory;
    m_hvmMemoryAvailabilityQueryEpoch = memoryEpoch;
    m_hvmMemoryAvailabilityFollowupPending = false;
    const quint64 memoryGeneration = m_hvmMemoryAvailabilityGeneration;
    const std::weak_ptr<std::atomic_bool> weakLifetime = m_r0NotificationLifetime;
    QPointer<MainWindow> safeThis(this);
    std::thread([safeThis, weakLifetime, memoryConsumer, queryMemory, memoryEpoch, memoryGeneration]() {
        const ksword::hvm::HvmState state = ksword::hvm::queryState();
        QString memoryReason;
        // The private memory window has its own readiness, independent of resident admission.
        bool memoryUsable = false;
        if (queryMemory)
        {
            try
            {
                memoryUsable = ksword::memory_backend::isHvmMemoryUsable(&memoryReason);
            }
            catch (const std::exception& error)
            {
                memoryReason = QStringLiteral("查询 R-1 内存窗口失败：%1")
                    .arg(QString::fromUtf8(error.what()));
            }
            catch (...)
            {
                memoryReason = QStringLiteral("查询 R-1 内存窗口失败：%1")
                    .arg(QStringLiteral("后台任务发生异常。"));
            }
        }
        if (safeThis == nullptr)
        {
            return;
        }
        QMetaObject::invokeMethod(
            safeThis,
            [safeThis, weakLifetime, state, memoryConsumer, queryMemory, memoryEpoch,
                memoryGeneration, memoryUsable, memoryReason]() {
                if (safeThis == nullptr)
                {
                    return;
                }
                safeThis->m_hvmQueryInFlight = false;
                safeThis->m_hvmQueryIncludesMemoryAvailability = false;
                const bool memoryFollowup = std::exchange(
                    safeThis->m_hvmMemoryAvailabilityFollowupPending, false);
                const std::shared_ptr<std::atomic_bool> lifetime = weakLifetime.lock();
                if (!lifetime || !lifetime->load(std::memory_order_acquire))
                {
                    return;
                }
                safeThis->m_hvmResidentActive = state.residentActive;
                /*
                 * 保留完整的可用性取值，不再压成一个布尔量。
                 *
                 * 压扁是矛盾的来源：NotPrepared 被并进"可用"，于是没准备过的
                 * 驱动画成有能力的样子；Faulted 被并进"不可用"，于是一次可重置
                 * 的故障和"这机器不支持"长得一样。按钮状态现在从这个原值算。
                 */
                safeThis->m_hvmAvailability = state.availability;
                safeThis->m_hvmAvailable = state.residentAdmission && state.configurationReason.isEmpty();
                safeThis->m_hvmFaulted = state.faulted;
                safeThis->m_hvmGeneration = state.generation;
                safeThis->m_hvmBackend = state.backend;
                safeThis->m_hvmNestedSupported = state.nestedSupported;
                safeThis->m_hvmTooltip = state.detail;
                safeThis->applyHvmButtonState();
                if (!safeThis) { return; }
                if (queryMemory && memoryConsumer && safeThis->m_memoryWidget == memoryConsumer
                    && safeThis->canRefreshHvmMemoryAvailability()
                    && safeThis->m_hvmMemoryAvailabilityGeneration == memoryGeneration
                    && memoryConsumer->needsHvmMemoryAvailability()
                    && memoryConsumer->hvmMemoryAvailabilityEpoch() == memoryEpoch)
                {
                    memoryConsumer->applyHvmMemoryAvailability(memoryEpoch, memoryUsable, memoryReason);
                }
                // A show/target request during an unrelated query needs one fresh worker.
                if (safeThis && memoryFollowup && safeThis->canRefreshHvmMemoryAvailability()
                    && safeThis->m_memoryWidget
                    && safeThis->m_memoryWidget->needsHvmMemoryAvailability())
                {
                    safeThis->refreshHvmStatusAsync();
                }
            },
            Qt::QueuedConnection);
    }).detach();
}

void MainWindow::handleHvmStatusButtonClicked()
{
    if (m_hvmOperationRunning)
    {
        return;
    }
    if (!m_r0DriverServiceRunning)
    {
        QMessageBox::information(
            this,
            QStringLiteral("HVM"),
            ks::i18n::sourceText(QStringLiteral(
                "KswordARK 驱动未运行。请先点击 R0 启动驱动服务。")));
        return;
    }
    if (m_hvmFaulted && !m_hvmResidentActive)
    {
        QMessageBox::warning(
            this,
            QStringLiteral("HVM"),
            ks::i18n::sourceText(QStringLiteral(
                "HVM 处于故障或待回滚状态。请先在右键菜单中执行“重置故障状态”。")));
        return;
    }
    if (!m_hvmResidentActive && !m_hvmAvailable)
    {
        // 不可用的具体原因由后台快照写进 tooltip，这里原样呈现而不是给通用文案。
        QMessageBox::information(
            this,
            QStringLiteral("HVM"),
            m_hvmTooltip.isEmpty()
                ? ks::i18n::sourceText(QStringLiteral("当前硬件或系统状态不支持 HVM 常驻。"))
                : m_hvmTooltip);
        return;
    }

    const bool stopping = m_hvmResidentActive;
    if (!stopping)
    {
        // 进入 VMX non-root 会改变全部逻辑处理器的运行模式，走统一高风险确认。
        const bool confirmed = ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("HvmStartResident"),
            ks::i18n::sourceText(QStringLiteral("启动 KSwordVM 常驻")),
            ks::i18n::sourceText(QStringLiteral("本机全部逻辑处理器")),
            ks::i18n::sourceText(QStringLiteral("全部逻辑处理器将使用 Intel VMX/EPT 或 AMD SVM/NPT 进入来宾态。必须通过全核自检与生命周期保护；AMD 嵌套仍为实验性。硬件、驱动或电源转换异常可能导致系统不稳定或蓝屏。")));
        if (!confirmed)
        {
            return;
        }
    }

    m_hvmOperationRunning = true;
    applyHvmButtonState();
    // 任务卡片：启动要逐核准备与自检，停止要等全部处理器退出，均可能持续数秒。
    const int progressPid = stopping
        ? beginHvmProgressTask(this, "停止 KSwordVM 常驻", "正在让全部处理器退出常驻")
        : beginHvmProgressTask(this, "启动 KSwordVM 常驻", "正在准备并启动全部处理器");
    QPointer<MainWindow> safeThis(this);
    const unsigned long generation = m_hvmGeneration;
    std::thread([safeThis, stopping, generation, progressPid]() {
        const ksword::hvm::HvmCommandResult result = stopping
            ? ksword::hvm::stopResident(generation)
            : ksword::hvm::startResident(generation);
        if (safeThis == nullptr)
        {
            return;
        }
        QMetaObject::invokeMethod(
            safeThis,
            [safeThis, result, progressPid]() {
                if (safeThis == nullptr)
                {
                    return;
                }
                // 先结束任务卡片，再恢复按钮与弹出结果。
                finishHvmProgressTask(progressPid, result.ok);
                safeThis->m_hvmOperationRunning = false;
                safeThis->applyHvmButtonState();
                if (!result.ok)
                {
                    QMessageBox::warning(
                        safeThis,
                        QStringLiteral("HVM"),
                        result.message);
                }
                safeThis->refreshHvmStatusAsync();
            },
            Qt::QueuedConnection);
    }).detach();
}

void MainWindow::runHvmSoak(const unsigned long milliseconds)
{
    if (m_hvmOperationRunning)
    {
        return;
    }
    // 自检期间同样会让全部处理器进入 non-root，风险与直接启动常驻一致。
    const bool confirmed = ks::ui::confirmDestructiveAction(
        this,
        QStringLiteral("HvmSoak"),
        ks::i18n::sourceText(QStringLiteral("KSwordVM 常驻保持自检")),
        ks::i18n::sourceText(QStringLiteral("本机全部逻辑处理器")),
        ks::i18n::sourceText(QStringLiteral("全部逻辑处理器会进入 VMX non-root 并保持数秒后自动退出。期间任何未被处理的 VM-exit 都会被记录为掉核，与 Hyper-V/VBS 冲突时可能导致系统不稳定。")));
    if (!confirmed)
    {
        return;
    }

    m_hvmOperationRunning = true;
    applyHvmButtonState();
    // 任务卡片：保持自检会持续数秒，驱动不报告中间进度，显示忙碌滑块。
    const int progressPid = beginHvmProgressTask(this, "KSwordVM 常驻保持自检", "正在保持自检");
    QPointer<MainWindow> safeThis(this);
    const unsigned long generation = m_hvmGeneration;
    std::thread([safeThis, generation, milliseconds, progressPid]() {
        const ksword::hvm::HvmCommandResult result =
            ksword::hvm::runSoak(generation, milliseconds);
        if (safeThis == nullptr)
        {
            return;
        }
        QMetaObject::invokeMethod(
            safeThis,
            [safeThis, result, progressPid]() {
                if (safeThis == nullptr)
                {
                    return;
                }
                // 先结束任务卡片，再恢复按钮与弹出自检结论。
                finishHvmProgressTask(progressPid, result.ok);
                safeThis->m_hvmOperationRunning = false;
                safeThis->applyHvmButtonState();
                // 自检结论无论成败都要呈现：它是常驻可用性的唯一直接证据。
                if (result.ok)
                {
                    QMessageBox::information(
                        safeThis,
                        QStringLiteral("HVM"),
                        result.message);
                }
                else
                {
                    QMessageBox::warning(
                        safeThis,
                        QStringLiteral("HVM"),
                        result.message);
                }
                safeThis->refreshHvmStatusAsync();
            },
            Qt::QueuedConnection);
    }).detach();
}

void MainWindow::runHvmPrepare()
{
    if (m_hvmOperationRunning)
    {
        return;
    }
    m_hvmOperationRunning = true;
    applyHvmButtonState();
    // 任务卡片：准备资源并逐核自检可能持续数秒，显示忙碌滑块。
    const int progressPid = beginHvmProgressTask(this, "准备 KSwordVM 资源", "正在准备资源并逐核自检");
    QPointer<MainWindow> safeThis(this);
    std::thread([safeThis, progressPid]() {
        // ensurePrepared 会按需 PREPARE + SELF_TEST，已就绪时直接返回成功。
        // 它**不**进入常驻 —— 那正是这个入口存在的理由。
        const ksword::hvm::HvmCommandResult result =
            ksword::hvm::ensurePrepared();
        if (safeThis == nullptr)
        {
            return;
        }
        QMetaObject::invokeMethod(
            safeThis,
            [safeThis, result, progressPid]() {
                if (safeThis == nullptr)
                {
                    return;
                }
                // 先结束任务卡片，再恢复按钮与弹出结果。
                finishHvmProgressTask(progressPid, result.ok);
                safeThis->m_hvmOperationRunning = false;
                safeThis->applyHvmButtonState();
                if (!result.ok)
                {
                    QMessageBox::warning(
                        safeThis,
                        QStringLiteral("HVM"),
                        result.message);
                }
                else
                {
                    QMessageBox::information(
                        safeThis,
                        QStringLiteral("HVM"),
                        ks::i18n::sourceText(QStringLiteral("资源与全核自检已就绪，尚未常驻。Intel 可配置视图、策略与域；AMD 按准备时选择的 SVM 模式启动常驻。")));
                }
                safeThis->refreshHvmStatusAsync();
            },
            Qt::QueuedConnection);
    }).detach();
}

void MainWindow::runHvmRelease()
{
    if (m_hvmOperationRunning)
    {
        return;
    }
    // 释放资源会丢掉已装的视图/策略/域，所以走高危确认。
    const bool confirmed = ks::ui::confirmDestructiveAction(
        this,
        QStringLiteral("HvmReleaseResources"),
        ks::i18n::sourceText(QStringLiteral("释放 HVM 资源")),
        ks::i18n::sourceText(QStringLiteral("本机全部逻辑处理器")),
        ks::i18n::sourceText(QStringLiteral("将释放全部每处理器资源与 EPT/NPT 层次，并清除准备和自检证据。Intel 视图、策略与域会一并消失；修改 AMD 嵌套模式后也需要释放并重新准备。")));
    if (!confirmed)
    {
        return;
    }
    m_hvmOperationRunning = true;
    applyHvmButtonState();
    QPointer<MainWindow> safeThis(this);
    const unsigned long generation = m_hvmGeneration;
    std::thread([safeThis, generation]() {
        const ksword::hvm::HvmCommandResult result =
            ksword::hvm::releaseResources(generation);
        if (safeThis == nullptr)
        {
            return;
        }
        QMetaObject::invokeMethod(
            safeThis,
            [safeThis, result]() {
                if (safeThis == nullptr)
                {
                    return;
                }
                safeThis->m_hvmOperationRunning = false;
                safeThis->applyHvmButtonState();
                if (!result.ok)
                {
                    QMessageBox::warning(
                        safeThis,
                        QStringLiteral("HVM"),
                        result.message);
                }
                safeThis->refreshHvmStatusAsync();
            },
            Qt::QueuedConnection);
    }).detach();
}

void MainWindow::runHvmFaultReset()
{
    if (m_hvmOperationRunning)
    {
        return;
    }
    m_hvmOperationRunning = true;
    applyHvmButtonState();
    QPointer<MainWindow> safeThis(this);
    const unsigned long generation = m_hvmGeneration;
    std::thread([safeThis, generation]() {
        const ksword::hvm::HvmCommandResult result =
            ksword::hvm::resetFault(generation);
        if (safeThis == nullptr)
        {
            return;
        }
        QMetaObject::invokeMethod(
            safeThis,
            [safeThis, result]() {
                if (safeThis == nullptr)
                {
                    return;
                }
                safeThis->m_hvmOperationRunning = false;
                safeThis->applyHvmButtonState();
                if (!result.ok)
                {
                    QMessageBox::warning(
                        safeThis,
                        QStringLiteral("HVM"),
                        result.message);
                }
                safeThis->refreshHvmStatusAsync();
            },
            Qt::QueuedConnection);
    }).detach();
}

void MainWindow::showHvmMenu(const QPoint& globalPosition)
{
    QMenu menu(this);
    // 菜单项的悬停说明写了各项的前提和灰显原因；QMenu 默认不显示动作提示，必须打开。
    menu.setToolTipsVisible(true);
    const bool backendKnown = m_hvmBackend == KSWORD_ARK_HVM_BACKEND_VMX || m_hvmBackend == KSWORD_ARK_HVM_BACKEND_SVM;

    // 常驻开关与左键一致，放进菜单只是为了让能力集中可见。
    QAction* const toggleAction = menu.addAction(m_hvmResidentActive
        ? ks::i18n::sourceText(QStringLiteral("停止常驻"))
        : ks::i18n::sourceText(QStringLiteral("启动常驻")));
    toggleAction->setEnabled(!m_hvmOperationRunning &&
        (m_hvmResidentActive || m_hvmAvailable));
    connect(toggleAction, &QAction::triggered, this, [this]() {
        handleHvmStatusButtonClicked();
    });

    // 保持自检是唯一能证明"常驻活得下来"的手段：进出一次只证明转换本身没问题。
    QAction* const soakAction = menu.addAction(
        ks::i18n::sourceText(QStringLiteral("常驻保持自检（5 秒）")));
    soakAction->setEnabled(!m_hvmOperationRunning &&
        !m_hvmResidentActive &&
        m_hvmAvailable);
    connect(soakAction, &QAction::triggered, this, [this]() {
        runHvmSoak(5000);
    });

    menu.addSeparator();

    // 「准备资源」与「释放资源」必须在这里，否则这个菜单有一条必然踩中的死路。
    //
    // 视图 / MSR / CR / 域四个面板都要求资源已准备。而这个菜单原本能做的只有
    // 「启动常驻」—— 它会在同一次调用里准备完资源**紧接着进入常驻**，于是四个
    // 面板立刻从「尚未准备」变成「常驻期间不能改」。中间那个唯一可用的窗口期
    // 在这里按不出来，用户只能在另一个 Dock 的另一个页里找到它，而两边此前
    // 没有任何交叉引用。
    //
    // 「释放资源」同时是让后端开关生效的唯一途径：后端在 PREPARE 时选定，
    // 而 ensurePrepared 在资源已就绪时不会重发 PREPARE。
    QAction* const prepareAction = menu.addAction(
        ks::i18n::sourceText(QStringLiteral("准备资源（不进入常驻）")));
    prepareAction->setEnabled(!m_hvmOperationRunning &&
        !m_hvmResidentActive &&
        m_hvmAvailable);
    // 一条 sourceText 必须是**一个不拆行的字面量**：相邻字符串拼接会被
    // i18n 提取器当成多个独立词条，于是语言包里多出几条永远匹配不上的碎片。
    prepareAction->setToolTip(m_hvmBackend == KSWORD_ARK_HVM_BACKEND_SVM
        ? ks::i18n::sourceText(QStringLiteral("准备 AMD SVM/VMCB/NPT 资源，不进入常驻；嵌套模式在此确定，随后执行全核自检。"))
        : ks::i18n::sourceText(QStringLiteral("分配每处理器资源并建立 EPT，但不进入常驻。分离视图、MSR 策略、CR 策略与执行域都必须在这一步之后、启动常驻之前安装 —— 常驻期间这几张表都是不可变的。")));
    connect(prepareAction, &QAction::triggered, this, [this]() {
        runHvmPrepare();
    });

    QAction* const releaseAction = menu.addAction(
        ks::i18n::sourceText(QStringLiteral("释放资源")));
    releaseAction->setEnabled(!m_hvmOperationRunning && !m_hvmResidentActive &&
        m_r0DriverServiceRunning && backendKnown);
    releaseAction->setToolTip(m_hvmBackend == KSWORD_ARK_HVM_BACKEND_SVM
        ? ks::i18n::sourceText(QStringLiteral("释放 SVM/VMCB/NPT 资源；更改嵌套模式后必须释放并重新准备。"))
        : ks::i18n::sourceText(QStringLiteral("释放全部可逆资源，回到未准备状态。改过分离视图后端或每处理器私有 EPT 之后必须走这一步 —— 那两个选择只在准备资源时被消费，已准备的运行时改开关不会生效。")));
    connect(releaseAction, &QAction::triggered, this, [this]() {
        runHvmRelease();
    });

    menu.addSeparator();

    // 准备前选项：文字、提示和点击后的互斥检查、写权限前置与高危确认都在
    // HvmPrepareOptions 里，与「虚拟化」页控制子页的「准备前选项」复选框是同一份
    // 实现。这里只决定每一项能不能点、显示不显示，判据与原来逐项一致。
    //
    // addPrepareOptionAction：建一个可勾选菜单项并接上共用的请求入口。
    // - 传入 option：哪一项；返回：建好的菜单项，调用方再按需设置可用性。
    const auto addPrepareOptionAction =
        [this, &menu](const ks::ui::HvmPrepareOption option) -> QAction* {
        QAction* const action = menu.addAction(
            ks::ui::hvmPrepareOptionText(option, m_hvmBackend));
        action->setCheckable(true);
        action->setChecked(ks::ui::isHvmPrepareOptionChecked(option));
        // toolTip：该项说明，没有说明时保持菜单项默认提示。
        const QString toolTip = ks::ui::hvmPrepareOptionToolTip(option, m_hvmBackend);
        if (!toolTip.isEmpty())
        {
            action->setToolTip(toolTip);
        }
        connect(action, &QAction::triggered, this, [this, action, option](const bool checked) {
            // 被互斥拦下或用户取消时，返回值是原值，勾选按它改回去。
            action->setChecked(
                ks::ui::requestHvmPrepareOption(this, option, checked, m_hvmBackend));
            applyHvmButtonState();
            refreshHvmStatusAsync();
        });
        return action;
    };

    // 嵌套模式：外层有 hypervisor 时（虚拟机内、或裸机开着 VBS/HVCI）唯一能跑起来的
    // 方式。不改写任何系统状态，所以不走高风险确认，但要说清代价。
    QAction* const nestedAction =
        addPrepareOptionAction(ks::ui::HvmPrepareOption::NestedAllowed);
    nestedAction->setEnabled(backendKnown && !m_hvmOperationRunning && !m_hvmResidentActive);

    /*
     * 嵌套派发：与上面那一项**方向相反**，所以紧挨着放。
     *
     * 上面说的是「允许我们跑在别人底下」，我们是来宾；这一项说的是「允许别人
     * 跑在我们底下」，我们是宿主。两句话都叫"嵌套"，但打开的是完全不同的东西。
     *
     * 在这一项存在之前，整个嵌套派发只有 KernelDock 的嵌套页能打开，而那一页
     * 把它绑死在"当前在哪个功能页"上——也就是说没有开关，去到那一页就必然开，
     * 不去那一页就必然不开。一项已经端到端验证过的能力，在主界面上不存在。
     */
    // 文字在 AMD 上换成「允许来宾嵌套 SVM（实验性）」，由 hvmPrepareOptionText 按后端给出。
    QAction* const nestedDispatchAction =
        addPrepareOptionAction(ks::ui::HvmPrepareOption::NestedDispatch);
    nestedDispatchAction->setEnabled(!m_hvmOperationRunning && !m_hvmResidentActive && m_hvmNestedSupported);

    menu.addSeparator();

    // 隐藏身份只在嵌套派发开着时有意义，未开或常驻期间不可点。
    QAction* const hideHypervisorAction =
        addPrepareOptionAction(ks::ui::HvmPrepareOption::HideHypervisor);
    hideHypervisorAction->setEnabled(!m_hvmResidentActive && !m_hvmOperationRunning && ksword::hvm::isNestedDispatchEnabled());

    // 私有 EPT：不放开能力，只是让已有的视图/授权在多核上安全，所以不走
    // 高风险确认——真正危险的是视图本身，那由写权限门管。三条互斥在共用实现里。
    QAction* const localEptAction =
        addPrepareOptionAction(ks::ui::HvmPrepareOption::LocalEpt);

    // EPTP 切换后端：这一项选的不是"要不要一个能力"，而是"用哪套机器装视图"。
    // 关掉时行为与默认后端逐字节相同，所以不走高风险确认。选它的唯一理由是
    // 默认后端要 Monitor Trap Flag，而嵌套 Hyper-V 客户机拿不到 MTF。
    QAction* const eptpSwitchAction =
        addPrepareOptionAction(ks::ui::HvmPrepareOption::EptpSwitch);

    // 写权限门：关闭时 HVM 只做观测，所有 R-1 改写能力都不可用。
    // 打开时的确认文案与 suppressionKey 只在 HvmWriteAccessGate 一处，共用实现直接调用它。
    addPrepareOptionAction(ks::ui::HvmPrepareOption::WriteAccess);

    // #VE 反射：本模块唯一一个「配错就是当场蓝屏」的开关，门禁因此比写权限更多。
    // guest 就是正在跑的这台 Windows，它的 IDT[20] 没有 #VE 处理程序。
    // 四道门禁（嵌套模式、写权限、高危确认、默认取消的最后确认）都在共用实现里。
    QAction* const veAction =
        addPrepareOptionAction(ks::ui::HvmPrepareOption::Ve);

    // VMFUNC：不会蓝屏，但会把 EPTP list 里的每个域发布给任意 ring 3 线程。
    // 两条互斥、写权限前置与高危确认都在共用实现里。
    QAction* const vmFuncAction =
        addPrepareOptionAction(ks::ui::HvmPrepareOption::VmFunc);

    menu.addSeparator();

    // R-1 内存面板不要求常驻：私有页表窗口在驱动加载时就已建立。
    QAction* const memoryAction = menu.addAction(
        ks::i18n::sourceText(QStringLiteral("R-1 内存操作...")));
    memoryAction->setEnabled(m_r0DriverServiceRunning && backendKnown);
    connect(memoryAction, &QAction::triggered, this, [this]() {
        // 无父窗口模态：内存面板要能和主界面并排使用。
        HvmMemoryDialog* const dialog = new HvmMemoryDialog(this);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->show();
    });

    // EPT 视图同样不要求常驻：它是安装在 EPT 上的，常驻期间反而不能改。
    QAction* const viewAction = menu.addAction(
        ks::i18n::sourceText(QStringLiteral("EPT 分离视图（隐蔽 Hook / 内存隐藏）...")));
    viewAction->setEnabled(m_r0DriverServiceRunning);
    connect(viewAction, &QAction::triggered, this, [this]() {
        HvmViewDialog* const dialog = new HvmViewDialog(this);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->show();
    });

    // 执行域面板：域是默认视图的分叉，只能被拿掉权限，不能被加权限。
    QAction* const domainAction = menu.addAction(
        ks::i18n::sourceText(QStringLiteral("EPT 执行域（VMFUNC 可切换）...")));
    domainAction->setEnabled(m_r0DriverServiceRunning);
    connect(domainAction, &QAction::triggered, this, [this]() {
        HvmDomainDialog* const dialog = new HvmDomainDialog(this);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->show();
    });

    // MSR 策略同样在未常驻时配置：位图是活的硬件状态，常驻期间不能改。
    QAction* const msrAction = menu.addAction(
        ks::i18n::sourceText(QStringLiteral("MSR 策略...")));
    msrAction->setEnabled(m_r0DriverServiceRunning);
    connect(msrAction, &QAction::triggered, this, [this]() {
        HvmMsrPolicyDialog* const dialog = new HvmMsrPolicyDialog(this);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->show();
    });

    // 控制寄存器策略同样在建 VMCS 时消费，必须在常驻启动前配置。
    QAction* const crAction = menu.addAction(
        ks::i18n::sourceText(QStringLiteral("控制寄存器策略...")));
    crAction->setEnabled(m_r0DriverServiceRunning);
    connect(crAction, &QAction::triggered, this, [this]() {
        HvmCrPolicyDialog* const dialog = new HvmCrPolicyDialog(this);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->show();
    });

    // 事件流是只读的，任何时候都能看——它是上面几项能力唯一的实时证据。
    QAction* const eventAction = menu.addAction(
        ks::i18n::sourceText(QStringLiteral("事件流...")));
    eventAction->setEnabled(m_r0DriverServiceRunning && backendKnown);
    connect(eventAction, &QAction::triggered, this, [this]() {
        HvmEventDialog* const dialog = new HvmEventDialog(this);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->show();
    });

    // R-1 进程处置与注入。这一项此前只能经「完整命令面板」下达，而那条路是把
    // 主程序当 hvm_ctl 子进程拉起来的探针通路，已整条摘除；能力本身有专属
    // IOCTL，所以在这里补一个与其它面板同形状的入口。
    QAction* const processAction = menu.addAction(
        ks::i18n::sourceText(QStringLiteral("R-1 进程处置与注入...")));
    processAction->setEnabled(m_r0DriverServiceRunning);
    connect(processAction, &QAction::triggered, this, [this]() {
        HvmProcessDialog* const dialog = new HvmProcessDialog(this);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->show();
    });

    menu.addSeparator();

    // 故障重置只清可恢复标记，常驻中会被驱动拒绝。
    QAction* const resetAction = menu.addAction(
        ks::i18n::sourceText(QStringLiteral("重置故障状态")));
    resetAction->setEnabled(!m_hvmOperationRunning && m_hvmFaulted);
    connect(resetAction, &QAction::triggered, this, [this]() {
        runHvmFaultReset();
    });

    // AMD 后端：把建立在 EPT 分离视图或 VMCS 字段上的入口灰掉。
    //
    // 与 HvmDock 上那组门同一个判据、同一句说明——这两处各判各的，用户会在一个
    // 入口里按不动、在另一个入口里按了没反应。
    //
    // Intel 专属偏好保留，并仅在 Intel 后端显示和应用。
    const bool intelBackend = m_hvmBackend == KSWORD_ARK_HVM_BACKEND_VMX;
    for (QAction* const action : { viewAction, domainAction, msrAction, crAction, processAction,
                                  soakAction, localEptAction, eptpSwitchAction, veAction, vmFuncAction, hideHypervisorAction })
    {
        action->setVisible(intelBackend);
    }
    if (m_hvmBackend == KSWORD_ARK_HVM_BACKEND_NONE)
    {
        nestedDispatchAction->setEnabled(false);
    }

    menu.exec(globalPosition);
}
