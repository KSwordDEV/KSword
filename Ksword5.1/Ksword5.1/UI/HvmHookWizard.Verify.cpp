// HvmHookWizard.Verify.cpp：第 3 步（预检）与第 5 步（装后校验）。
//
// 这两步是同一件事的两端：装之前把驱动会拒绝的理由逐条摆出来，装之后把「到底
// 生效了没有」这个问题拆成几条各自能被证伪的读数。它们共用一张四列表
// （判据 / 当前读数 / 结论 / 修复），列语义因此不会走散：
// 第 2 列只许写读到了什么（带数字与状态位），第 3 列才是结论。
//
// 为什么每条判据都是三态：
//   「目标函数在观察窗口内没被执行过」既不是通过也不是失败；「EPTP 切换后端下
//   flipCount 恒为 0」也不是失败。只有两态的话这些读数会被强行涂成红或绿，
//   而两种涂法都是在说谎。所以 NoReading 取中性色，并且必须说清为什么没有读数。
//
// 【本文件不写 m_plan】计划的每一段各有唯一的写者（见 HvmHookPlan.h 的分节），
// 这里只读。

#include "HvmHookWizard.h"

#include "HvmControl.h"
#include "HvmEptLeafProbe.h"
#include "HvmViewDialog.h"
#include "HvmWriteAccessGate.h"
#include "ThemeStatusRole.h"
#include "../Framework/BackgroundTaskRegistry.h" // 登记“每秒观察”轮询定时器。
#include "../Internationalization/LanguageManager.h"

#include <QAbstractItemView>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>

#include <thread>

namespace
{
    // 驱动接受的物理地址上界：KSW_HVM_MAX_MAPPED_PHYSICAL
    // = 512 GiB * 128 个 PML4 项 = 64 TiB（hvm_internal.h），
    // 安装时与页对齐一起被查（hvm_ept_view.c:288-295）。
    // 客户端复述它是为了把拒绝提前到预检，而不是等驱动回一个 INVALID_REQUEST。
    constexpr quint64 kMaxMappedPhysical = 0x400000000000ULL;

    // 常驻观察的轮询间隔。1 秒既跟得上人手动触发目标函数，
    // 又不至于把驱动侧状态锁打满。
    constexpr int kResidentPollIntervalMs = 1000;

    // hex64：地址一律按 0x 十六进制回显。这是数值格式不是译文，不进词条。
    QString hex64(const quint64 value)
    {
        return QStringLiteral("0x%1").arg(value, 0, 16);
    }

    // flagText：状态位按它在协议里的名字回显 true/false。
    // 刻意不译成「是/否」：读数列要能和驱动侧字段名逐字对上。
    QString flagText(const bool value)
    {
        return value ? QStringLiteral("true") : QStringLiteral("false");
    }

    // makeRow：拼一行四列。参数顺序与列序一致，避免在调用点写错列。
    ks::ui::HvmCheckRow makeRow(
        const int criterionId,
        const QString& criterion,
        const QString& reading,
        const ks::ui::HvmCheckVerdict verdict,
        const QString& conclusion,
        const ks::ui::HvmCheckRemedy remedy,
        const QString& remedyLabel,
        const bool blocking)
    {
        ks::ui::HvmCheckRow row;
        row.criterionId = criterionId;
        row.criterion = criterion;
        row.reading = reading;
        row.verdict = verdict;
        row.conclusion = conclusion;
        row.remedy = remedy;
        row.remedyLabel = remedyLabel;
        row.blocking = blocking;
        return row;
    }

    // findInstalledView：在一次 LIST 结果里按 viewId 找那条视图。
    // 找不到返回 nullptr —— 调用点必须区分「表里没有」和「表读失败」，
    // 前者是 Fail，后者是 NoReading。
    const ksword::hvm::HvmViewEntry* findInstalledView(
        const ksword::hvm::HvmViewResult& views,
        const unsigned long viewId)
    {
        if (viewId == 0UL)
        {
            return nullptr;
        }
        for (const ksword::hvm::HvmViewEntry& entry : views.views)
        {
            if (entry.viewId == viewId)
            {
                return &entry;
            }
        }
        return nullptr;
    }

    // firstDifferenceOffset：两页字节的第一处差异下标；完全相同返回 -1。
    // 长度不同也算差异，返回较短的那个长度处。
    qsizetype firstDifferenceOffset(
        const QByteArray& left,
        const QByteArray& right)
    {
        const qsizetype shared = qMin(left.size(), right.size());
        for (qsizetype index = 0; index < shared; ++index)
        {
            if (left.at(index) != right.at(index))
            {
                return index;
            }
        }
        return left.size() == right.size() ? -1 : shared;
    }
}

namespace ks::ui
{
    QString describeCheckVerdict(const HvmCheckVerdict verdict)
    {
        switch (verdict)
        {
        case HvmCheckVerdict::Pass:
            return ks::i18n::sourceText(QStringLiteral("通过"));
        case HvmCheckVerdict::Fail:
            return ks::i18n::sourceText(QStringLiteral("未通过"));
        case HvmCheckVerdict::NoReading:
            break;
        }
        // 「无读数」必须与「未通过」在字面上就分得开：它是一个独立的结论，
        // 不是失败的委婉说法。
        return ks::i18n::sourceText(QStringLiteral("无读数"));
    }

    StatusRole checkVerdictStatusRole(const HvmCheckVerdict verdict)
    {
        switch (verdict)
        {
        case HvmCheckVerdict::Pass:
            return StatusRole::Success;
        case HvmCheckVerdict::Fail:
            return StatusRole::Error;
        case HvmCheckVerdict::NoReading:
            break;
        }
        // 中性色是硬约定：涂红会让一条「没有读数」看起来像失败，
        // 涂绿会让它看起来像通过，而它两者都不是。
        return StatusRole::Idle;
    }

    // =====================================================================
    // 第 3 步：预检
    // =====================================================================

    QWidget* HvmHookWizard::buildPreflightPage()
    {
        QWidget* const page = new QWidget(this);
        QVBoxLayout* const layout = new QVBoxLayout(page);

        QLabel* const hintLabel = new QLabel(
            ks::i18n::sourceText(QStringLiteral("这一页把驱动安装视图时逐条检查的前置条件读回来。第 2 列是实测读数，第 3 列才是结论；带修复按钮的那几条能就地处理，没有按钮的那几条只能解释，本向导不提供任何绕过驱动前置检查的路径。")),
            page);
        hintLabel->setWordWrap(true);
        layout->addWidget(hintLabel);

        m_preflightTable = new QTableWidget(0, 4, page);
        m_preflightTable->setHorizontalHeaderLabels(QStringList()
            << ks::i18n::sourceText(QStringLiteral("检查项"))
            << ks::i18n::sourceText(QStringLiteral("当前读数"))
            << ks::i18n::sourceText(QStringLiteral("结论"))
            << ks::i18n::sourceText(QStringLiteral("修复")));
        m_preflightTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_preflightTable->setSelectionMode(QAbstractItemView::SingleSelection);
        m_preflightTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_preflightTable->verticalHeader()->setVisible(false);
        m_preflightTable->horizontalHeader()->setSectionResizeMode(
            1,
            QHeaderView::Stretch);
        layout->addWidget(m_preflightTable, 1);

        QHBoxLayout* const buttonLayout = new QHBoxLayout();
        m_preflightRefreshButton = new QPushButton(
            ks::i18n::sourceText(QStringLiteral("重新预检")),
            page);
        buttonLayout->addWidget(m_preflightRefreshButton);
        buttonLayout->addStretch(1);
        layout->addLayout(buttonLayout);

        m_preflightStatusLabel = new QLabel(QString(), page);
        m_preflightStatusLabel->setWordWrap(true);
        layout->addWidget(m_preflightStatusLabel);

        connect(m_preflightRefreshButton, &QPushButton::clicked, this, [this]() {
            startPreflightRefresh();
        });
        // 防抖定时器由骨架持有。它可能还没被建出来（构造顺序由 [W] 决定），
        // 所以这里只在存在时接线，schedulePreflightRefresh 里另有退化分支。
        if (m_preflightDebounce != nullptr)
        {
            m_preflightDebounce->setSingleShot(true);
            connect(m_preflightDebounce, &QTimer::timeout, this, [this]() {
                startPreflightRefresh();
            });
        }
        return page;
    }

    void HvmHookWizard::schedulePreflightRefresh()
    {
        if (m_preflightDebounce == nullptr)
        {
            // 没有定时器时退化成立即刷新：宁可多发一次 IOCTL，
            // 也不要出现一个点了没反应的按钮。
            startPreflightRefresh();
            return;
        }
        m_preflightDebounce->setSingleShot(true);
        m_preflightDebounce->start(kInputDebounceMilliseconds);
    }

    void HvmHookWizard::startPreflightRefresh()
    {
        if (m_preflightInFlight)
        {
            return;
        }
        m_preflightInFlight = true;
        // 序号必须在发起时就取：回来的顺序不保证与发出的顺序一致。
        const quint64 sequence = ++m_preflightSequence;
        setBusy(true);
        if (m_preflightStatusLabel != nullptr)
        {
            m_preflightStatusLabel->setText(ks::i18n::sourceText(
                QStringLiteral("正在读取驱动状态与已装视图……")));
            ApplyStatusRole(m_preflightStatusLabel, StatusRole::Info);
        }

        QPointer<HvmHookWizard> safeThis(this);
        std::thread([safeThis, sequence]() {
            // QUERY + LIST 都是阻塞 IOCTL，必须在这条后台线程里跑完。
            const PreflightSnapshot snapshot = collectPreflightSnapshot();
            if (safeThis == nullptr)
            {
                return;
            }
            QMetaObject::invokeMethod(
                safeThis,
                [safeThis, sequence, snapshot]() {
                    if (safeThis == nullptr)
                    {
                        return;
                    }
                    safeThis->applyPreflightResult(sequence, snapshot);
                },
                Qt::QueuedConnection);
        }).detach();
    }

    void HvmHookWizard::applyPreflightResult(
        const quint64 sequence,
        const PreflightSnapshot& snapshot)
    {
        // 单飞标志无论序号是否过期都要清，否则一次被丢弃的读数会把入口永久卡住。
        m_preflightInFlight = false;
        setBusy(false);
        if (sequence != m_preflightSequence)
        {
            // 已经被后续刷新作废的旧读数：落地它会让表格与当前计划对不上。
            return;
        }

        m_preflightRows = buildPreflightRows(snapshot, m_plan);
        fillCheckTable(m_preflightTable, m_preflightRows);

        int failCount = 0;
        int noReadingCount = 0;
        for (const HvmCheckRow& row : m_preflightRows)
        {
            if (row.verdict == HvmCheckVerdict::Fail)
            {
                ++failCount;
            }
            else if (row.verdict == HvmCheckVerdict::NoReading)
            {
                ++noReadingCount;
            }
        }
        if (m_preflightStatusLabel != nullptr)
        {
            const bool blocked = hasBlockingPreflightFailure();
            m_preflightStatusLabel->setText(
                ks::i18n::sourceText(QStringLiteral("共 %1 项检查：未通过 %2 项，无读数 %3 项。%4"))
                    .arg(m_preflightRows.size())
                    .arg(failCount)
                    .arg(noReadingCount)
                    .arg(blocked
                        ? ks::i18n::sourceText(QStringLiteral("仍有阻塞项没有通过，现在不能进入安装步骤。"))
                        : ks::i18n::sourceText(QStringLiteral("阻塞项都已通过，可以进入安装步骤。"))));
            ApplyStatusRole(
                m_preflightStatusLabel,
                blocked ? StatusRole::Warning : StatusRole::Success);
        }
        // 阻塞状态变了，下一步按钮要跟着变。
        updateNavigationState();
    }

    HvmHookWizard::PreflightSnapshot HvmHookWizard::collectPreflightSnapshot()
    {
        PreflightSnapshot snapshot;
        // 两个读数必须来自同一时刻：分两次取会出现「状态说未常驻、视图表却是
        // 常驻期间的旧值」这种自相矛盾的一屏。
        snapshot.state = ksword::hvm::queryState();
        // queryState 永远返回一个结构体，驱动没跑时由 availability 承载这件事，
        // 所以 stateValid 记录的是「这次调用回来了」，不是「驱动可用」。
        snapshot.stateValid = true;

        const ksword::hvm::HvmViewResult views = ksword::hvm::listViews();
        snapshot.viewsOk = views.ok;
        snapshot.viewCount = views.ok ? views.viewCount : 0UL;
        snapshot.viewsMessage = views.message;
        return snapshot;
    }

    QVector<HvmCheckRow> HvmHookWizard::buildPreflightRows(
        const PreflightSnapshot& snapshot,
        const HvmHookPlan& plan)
    {
        QVector<HvmCheckRow> rows;
        rows.reserve(static_cast<int>(HvmHookPreflightCriterion::Count));

        const ksword::hvm::HvmState& state = snapshot.state;

        // ---- 0. R-1 写权限门 ----
        const bool writeAllowed = ksword::hvm::isWriteAccessEnabled();
        rows.append(makeRow(
            static_cast<int>(HvmHookPreflightCriterion::WriteAccessGate),
            ks::i18n::sourceText(QStringLiteral("R-1 写权限门已开启")),
            ks::i18n::sourceText(QStringLiteral("写权限门（客户端侧）= %1"))
                .arg(flagText(writeAllowed)),
            writeAllowed ? HvmCheckVerdict::Pass : HvmCheckVerdict::Fail,
            writeAllowed
                ? ks::i18n::sourceText(QStringLiteral("客户端侧这道门是开的。驱动侧另外还要确认令牌与 FILE_WRITE_ACCESS，那两道不在这里判。"))
                : ks::i18n::sourceText(QStringLiteral("关闭时安装视图的请求在客户端就被拒，根本不会发出 IOCTL。")),
            writeAllowed ? HvmCheckRemedy::None : HvmCheckRemedy::EnableWriteAccess,
            ks::i18n::sourceText(QStringLiteral("开启写权限")),
            true));

        // ---- 1. 资源已准备 ----
        // 「驱动在不在跑」由 availability 承载，和 resourcesReady 摆在同一行：
        // 分两行会让用户在驱动没起来时看到两条互相重复的红。
        const bool driverRunning =
            state.availability != ksword::hvm::HvmAvailability::DriverNotRunning;
        rows.append(makeRow(
            static_cast<int>(HvmHookPreflightCriterion::ResourcesPrepared),
            ks::i18n::sourceText(QStringLiteral("驱动在跑且资源已准备（PREPARE 已执行、未 TEARDOWN）")),
            ks::i18n::sourceText(QStringLiteral("availability=%1；resourcesReady=%2；generation=%3；faulted=%4"))
                .arg(ksword::hvm::describeAvailability(state.availability))
                .arg(flagText(state.resourcesReady))
                .arg(state.generation)
                .arg(flagText(state.faulted)),
            state.resourcesReady ? HvmCheckVerdict::Pass : HvmCheckVerdict::Fail,
            state.resourcesReady
                ? ks::i18n::sourceText(QStringLiteral("资源在位。现在正是安装分离视图的窗口期——启动常驻之后视图表就不可变了。"))
                : (driverRunning
                    ? ks::i18n::sourceText(QStringLiteral("资源未准备，驱动会直接拒绝安装。准备资源要在标题栏 HVM 菜单里做，本向导不自己发 PREPARE。"))
                    : ks::i18n::sourceText(QStringLiteral("KswordARK 驱动未运行。请先点 R0 启动驱动服务，否则其余检查项都读不到数据。"))),
            state.resourcesReady ? HvmCheckRemedy::None : HvmCheckRemedy::PrepareResources,
            ks::i18n::sourceText(QStringLiteral("去 HVM 菜单准备资源")),
            true));

        // ---- 2. 未常驻 ----
        rows.append(makeRow(
            static_cast<int>(HvmHookPreflightCriterion::NotResident),
            ks::i18n::sourceText(QStringLiteral("未常驻：常驻期间驱动拒绝改动视图表")),
            ks::i18n::sourceText(QStringLiteral("residentActive=%1；residentProcessorCount=%2 / 逻辑处理器 %3；nestedResident=%4"))
                .arg(flagText(state.residentActive))
                .arg(state.residentProcessorCount)
                .arg(state.processorCount)
                .arg(flagText(state.nestedResident)),
            state.residentActive ? HvmCheckVerdict::Fail : HvmCheckVerdict::Pass,
            state.residentActive
                ? ks::i18n::sourceText(QStringLiteral("常驻运行时驱动会锁定视图表，不能安装视图。请先在标题栏 HVM 菜单或内核 Dock 的 HVM 页停止常驻。"))
                : ks::i18n::sourceText(QStringLiteral("没有处理器处于 non-root，视图表此刻可改。")),
            state.residentActive ? HvmCheckRemedy::StopResident : HvmCheckRemedy::None,
            ks::i18n::sourceText(QStringLiteral("去 HVM 菜单停止常驻")),
            true));

        // ---- 3. EPT 层次已建好 ----
        rows.append(makeRow(
            static_cast<int>(HvmHookPreflightCriterion::EptReady),
            ks::i18n::sourceText(QStringLiteral("EPT 层次已建好（安装视图的第一道硬门）")),
            ks::i18n::sourceText(QStringLiteral("eptReady=%1；eptPointer=%2；eptRulesReady=%3；eptRuleCount=%4"))
                .arg(flagText(state.eptReady))
                .arg(hex64(state.eptPointer))
                .arg(flagText(state.eptRulesReady))
                .arg(state.eptRuleCount),
            state.eptReady ? HvmCheckVerdict::Pass : HvmCheckVerdict::Fail,
            state.eptReady
                ? ks::i18n::sourceText(QStringLiteral("EPT 层次已建好，这一项检查会通过。"))
                : ks::i18n::sourceText(QStringLiteral("EPT 层次未建好，驱动会拒绝安装（NOT_PREPARED）。请在 HVM 菜单准备资源。")),
            state.eptReady ? HvmCheckRemedy::None : HvmCheckRemedy::PrepareResources,
            ks::i18n::sourceText(QStringLiteral("去 HVM 菜单准备资源")),
            true));

        // ---- 4. 拓扑：单核或私有 EPT 已武装 ----
        //
        // 这一条在多核机上**没有出路**，所以它挂的按钮只解释不修复。
        const bool localEptRequested = ksword::hvm::isLocalEptEnabled();
        const bool topologyOk = state.processorCount == 1UL || state.localEptArmed;
        QString topologyConclusion;
        if (topologyOk)
        {
            topologyConclusion = state.localEptArmed
                ? ks::i18n::sourceText(QStringLiteral("私有 EPT 已武装：翻转只落在取到 exit 的那个处理器上，多核也能安装。"))
                : ks::i18n::sourceText(QStringLiteral("单处理器：翻转只发生在这一个处理器上，这一项检查会通过。"));
            if (localEptRequested && !state.localEptArmed)
            {
                // 单核也会被这条链路打死：startResident 把 isLocalEptEnabled()
                // 原样传进 START_RESIDENT（HvmControl.cpp:523），
                // 而 LocalEptArmed 恒假会让驱动以「处理器不支持」拒绝启动。
                topologyConclusion += QStringLiteral(" ");
                topologyConclusion += ks::i18n::sourceText(QStringLiteral("注意：私有 EPT 开关已打开但未武装，启动常驻时驱动会以“处理器不支持”拒绝，单核机也一样。第 5 步 B 段要观察翻转，请先在 HVM 菜单关闭此开关。"));
            }
        }
        else
        {
            topologyConclusion = ks::i18n::sourceText(QStringLiteral("多核且私有 EPT 未武装，驱动会拒绝安装（MULTIPROCESSOR_UNSAFE）。当前版本驱动无法通过准备资源武装私有 EPT，多核机上这一项暂时无法通过。"));
        }
        rows.append(makeRow(
            static_cast<int>(HvmHookPreflightCriterion::Topology),
            ks::i18n::sourceText(QStringLiteral("拓扑：单处理器，或每处理器私有 EPT 已武装")),
            ks::i18n::sourceText(QStringLiteral("逻辑处理器 %1；localEptArmed=%2；私有 EPT 持久化开关=%3；eptpSwitchArmed=%4"))
                .arg(state.processorCount)
                .arg(flagText(state.localEptArmed))
                .arg(flagText(localEptRequested))
                .arg(flagText(state.eptpSwitchArmed)),
            topologyOk ? HvmCheckVerdict::Pass : HvmCheckVerdict::Fail,
            topologyConclusion,
            topologyOk
                ? HvmCheckRemedy::None
                : HvmCheckRemedy::ExplainLocalEptUnreachable,
            ks::i18n::sourceText(QStringLiteral("为什么多核上没有出路")),
            true));

        // ---- 5. 单上下文 INVEPT ----
        rows.append(makeRow(
            static_cast<int>(HvmHookPreflightCriterion::InveptSingle),
            ks::i18n::sourceText(QStringLiteral("处理器支持单上下文 INVEPT（两套后端都要）")),
            ks::i18n::sourceText(QStringLiteral("inveptSingleReady=%1"))
                .arg(flagText(state.inveptSingleReady)),
            state.inveptSingleReady ? HvmCheckVerdict::Pass : HvmCheckVerdict::Fail,
            state.inveptSingleReady
                ? ks::i18n::sourceText(QStringLiteral("无论写回叶项还是切 EPTP，都得把按旧值建出来的翻译丢掉，这条能力在位。"))
                : ks::i18n::sourceText(QStringLiteral("这是处理器能力，客户端修不了：这台机器装不了分离视图。")),
            HvmCheckRemedy::None,
            QString(),
            true));

        // ---- 6. 后端能力 ----
        //
        // 必须先看 eptpSwitchArmed 再决定看哪一位：单看 monitorTrapFlagReady
        // 会把嵌套 Hyper-V 客户机误判成无解，而那恰恰是切换后端存在的理由。
        HvmCheckVerdict backendVerdict = HvmCheckVerdict::Pass;
        QString backendConclusion;
        HvmCheckRemedy backendRemedy = HvmCheckRemedy::None;
        if (state.eptpSwitchArmed)
        {
            backendConclusion = ks::i18n::sourceText(QStringLiteral("已武装 EPTP 切换后端，不需要 Monitor Trap Flag。该后端还要求处理器支持 execute-only EPT，这一项要到安装时由驱动检查。"));
        }
        else if (state.monitorTrapFlagReady)
        {
            backendConclusion = ks::i18n::sourceText(QStringLiteral("默认后端（写叶 + Monitor Trap Flag 单步一条指令 + 写回），MTF 在位。"));
        }
        else
        {
            backendVerdict = HvmCheckVerdict::Fail;
            if (state.eptpSwitchingAvailable)
            {
                backendConclusion = ks::i18n::sourceText(QStringLiteral("这台机器没有 Monitor Trap Flag（嵌套 Hyper-V 客户机常见），默认后端不可用。处理器支持 VM function 0，可改用 EPTP 切换后端：在 HVM 菜单打开开关后，释放资源并重新准备。"));
                backendRemedy = HvmCheckRemedy::SwitchToEptpBackend;
            }
            else
            {
                backendConclusion = ks::i18n::sourceText(QStringLiteral("这台机器既没有 Monitor Trap Flag，也不支持 VM function 0，两种后端都不可用。这是硬件限制。"));
            }
        }
        rows.append(makeRow(
            static_cast<int>(HvmHookPreflightCriterion::Backend),
            ks::i18n::sourceText(QStringLiteral("后端能力：默认后端看 Monitor Trap Flag，EPTP 切换后端看 execute-only")),
            ks::i18n::sourceText(QStringLiteral("eptpSwitchArmed=%1；monitorTrapFlagReady=%2；eptpSwitchingAvailable=%3"))
                .arg(flagText(state.eptpSwitchArmed))
                .arg(flagText(state.monitorTrapFlagReady))
                .arg(flagText(state.eptpSwitchingAvailable)),
            backendVerdict,
            backendConclusion,
            backendRemedy,
            ks::i18n::sourceText(QStringLiteral("改用 EPTP 切换后端")),
            true));

        // ---- 7. 视图表容量 ----
        //
        // 【只是部分可预检】这里只数得到条数：本步的快照没有带回条目清单，
        // 所以「目标页是不是已经被某条已装视图占用」在这一层判不了。那类冲突
        // 与「目标页被某条 EPT 规则区间覆盖」一样（HvmControl 也没有列举规则的
        // 接口），都要到安装时才会以 LEAF_CONFLICT 暴露出来。
        HvmCheckVerdict capacityVerdict = HvmCheckVerdict::Pass;
        QString capacityConclusion;
        HvmCheckRemedy capacityRemedy = HvmCheckRemedy::None;
        if (!snapshot.viewsOk)
        {
            capacityVerdict = HvmCheckVerdict::NoReading;
            capacityConclusion = ks::i18n::sourceText(QStringLiteral("读不到视图表，无法确认是否还有空位。确认前不能进入下一步。"));
        }
        else if (snapshot.viewCount >= KSWORD_ARK_HVM_MAX_VIEWS)
        {
            capacityVerdict = HvmCheckVerdict::Fail;
            capacityConclusion = ks::i18n::sourceText(QStringLiteral("视图表已满，必须先移除一条才能再装。"));
            capacityRemedy = HvmCheckRemedy::OpenViewPanel;
        }
        else
        {
            capacityConclusion = ks::i18n::sourceText(QStringLiteral("视图表还有空位。目标页是否已被其他视图或 EPT 规则占用，要到安装时才能发现（LEAF_CONFLICT）。"));
        }
        rows.append(makeRow(
            static_cast<int>(HvmHookPreflightCriterion::ViewTableCapacity),
            ks::i18n::sourceText(QStringLiteral("视图表还有位置（上限 32 条）")),
            ks::i18n::sourceText(QStringLiteral("已装视图 %1 条 / 上限 %2；LIST 结果=%3%4"))
                .arg(snapshot.viewCount)
                .arg(static_cast<unsigned long>(KSWORD_ARK_HVM_MAX_VIEWS))
                .arg(flagText(snapshot.viewsOk))
                .arg(snapshot.viewsMessage.isEmpty()
                    ? QString()
                    : QStringLiteral("；%1").arg(snapshot.viewsMessage)),
            capacityVerdict,
            capacityConclusion,
            capacityRemedy,
            ks::i18n::sourceText(QStringLiteral("打开视图面板")),
            true));

        // ---- 8. 目标页几何 ----
        HvmCheckVerdict geometryVerdict = HvmCheckVerdict::Pass;
        QString geometryConclusion;
        if (!plan.resolved)
        {
            geometryVerdict = HvmCheckVerdict::NoReading;
            geometryConclusion = ks::i18n::sourceText(QStringLiteral("目标还没有解析成功，pageBasePhysical 不可信。回第 1 步把目标定下来。"));
        }
        else if (!plan.pageIsAligned())
        {
            geometryVerdict = HvmCheckVerdict::Fail;
            geometryConclusion = ks::i18n::sourceText(QStringLiteral("目标物理页未按页对齐，驱动会拒绝（INVALID_REQUEST）。"));
        }
        else if (plan.pageBasePhysical >= kMaxMappedPhysical)
        {
            geometryVerdict = HvmCheckVerdict::Fail;
            geometryConclusion = ks::i18n::sourceText(QStringLiteral("目标物理页超出 EPT 后端支持的 64 TiB 范围，驱动会拒绝（INVALID_REQUEST）。"));
        }
        else
        {
            geometryConclusion = ks::i18n::sourceText(QStringLiteral("页对齐且在 64 TiB 范围内。驱动只检查这两项，不检查目标页是否为 RAM、属于谁；地址算错会把 HOOK 装到无关内存上，且不会报错。"));
        }
        rows.append(makeRow(
            static_cast<int>(HvmHookPreflightCriterion::TargetPageGeometry),
            ks::i18n::sourceText(QStringLiteral("目标页几何：页对齐且小于 64 TiB")),
            ks::i18n::sourceText(QStringLiteral("resolved=%1；virtualAddress=%2；fullPhysicalAddress=%3；pageBasePhysical=%4；pageOffset=%5"))
                .arg(flagText(plan.resolved))
                .arg(hex64(plan.virtualAddress))
                .arg(hex64(plan.fullPhysicalAddress))
                .arg(hex64(plan.pageBasePhysical))
                .arg(hex64(plan.pageOffset)),
            geometryVerdict,
            geometryConclusion,
            geometryVerdict == HvmCheckVerdict::Pass
                ? HvmCheckRemedy::None
                : HvmCheckRemedy::ReturnToTargetStep,
            ks::i18n::sourceText(QStringLiteral("回第 1 步改目标")),
            true));

        // ---- 9. 补丁几何 ----
        const Ksword::Evidence::CrossPageClassification classification =
            plan.classifyPatchGeometry();
        const bool crossesPage =
            classification == Ksword::Evidence::CrossPageClassification::CrossesPage;
        HvmCheckVerdict patchVerdict = HvmCheckVerdict::Pass;
        QString patchConclusion;
        if (plan.patchIsEmpty())
        {
            patchVerdict = HvmCheckVerdict::Fail;
            patchConclusion = ks::i18n::sourceText(QStringLiteral("补丁为空。装上后影子页与原页完全相同，不会产生任何效果。"));
        }
        else if (crossesPage)
        {
            patchVerdict = HvmCheckVerdict::Fail;
            patchConclusion = ks::i18n::sourceText(QStringLiteral("补丁越过了页尾。一条视图只覆盖一页，跨页补丁会被拒绝。请缩短补丁，或换一个完整落在页内的位置。"));
        }
        else
        {
            patchConclusion = ks::i18n::sourceText(QStringLiteral("补丁完整落在这一页内。"));
        }
        rows.append(makeRow(
            static_cast<int>(HvmHookPreflightCriterion::PatchGeometry),
            ks::i18n::sourceText(QStringLiteral("补丁几何：非空且完整落在这一页内")),
            ks::i18n::sourceText(QStringLiteral("页内起点=%1；长度=%2 字节；终点=%3；跨页判定=%4"))
                .arg(hex64(plan.pageOffset))
                .arg(plan.patchLength())
                .arg(hex64(plan.patchEndOffset()))
                .arg(crossesPage
                    ? ks::i18n::sourceText(QStringLiteral("跨页"))
                    : ks::i18n::sourceText(QStringLiteral("页内"))),
            patchVerdict,
            patchConclusion,
            patchVerdict == HvmCheckVerdict::Pass
                ? HvmCheckRemedy::None
                : HvmCheckRemedy::ReturnToPatchStep,
            ks::i18n::sourceText(QStringLiteral("回第 2 步改补丁")),
            true));

        // ---- 10. 基线页完整 ----
        const bool baselineOk = plan.baselineIsComplete();
        rows.append(makeRow(
            static_cast<int>(HvmHookPreflightCriterion::BaselineComplete),
            ks::i18n::sourceText(QStringLiteral("基线页完整：恰好 4096 字节")),
            ks::i18n::sourceText(QStringLiteral("基线页 %1 字节 / %2"))
                .arg(plan.baselinePage.size())
                .arg(static_cast<int>(Ksword::Evidence::kPatchPageBytes)),
            baselineOk ? HvmCheckVerdict::Pass : HvmCheckVerdict::Fail,
            baselineOk
                ? ks::i18n::sourceText(QStringLiteral("整页都在。影子页的底稿与第 4 步的 TOCTOU 比对用的都是它。"))
                : ks::i18n::sourceText(QStringLiteral("基线不足一整页。缺失部分会在影子页中变成零字节，而影子页会被执行。请重新抓取基线。")),
            baselineOk ? HvmCheckRemedy::None : HvmCheckRemedy::RecaptureBaseline,
            ks::i18n::sourceText(QStringLiteral("重新抓基线")),
            true));

        return rows;
    }

    void HvmHookWizard::runPreflightRemedy(const HvmCheckRemedy remedy)
    {
        switch (remedy)
        {
        case HvmCheckRemedy::None:
            return;

        case HvmCheckRemedy::EnableWriteAccess:
            // 统一入口：确认文案与 suppressionKey 只存在于 HvmWriteAccessGate 一份。
            (void)ks::ui::requestHvmWriteAccess(this);
            schedulePreflightRefresh();
            return;

        case HvmCheckRemedy::PrepareResources:
            // 刻意不在这里直接调 ensurePrepared：主窗口用自己的一把操作互斥
            // 串行化全部 HVM 控制命令，对话框绕过它就会出现 dock 与 dialog
            // 同时对驱动状态锁下命令。这里只把人送到那个入口。
            QMessageBox::information(
                this,
                ks::i18n::sourceText(QStringLiteral("准备 HVM 资源")),
                ks::i18n::sourceText(QStringLiteral("请在标题栏 HVM 按钮的右键菜单中执行「准备资源」，完成后回到此页点「重新预检」。")));
            schedulePreflightRefresh();
            return;

        case HvmCheckRemedy::StopResident:
            QMessageBox::information(
                this,
                ks::i18n::sourceText(QStringLiteral("停止 HVM 常驻")),
                ks::i18n::sourceText(QStringLiteral("请在标题栏 HVM 按钮或内核 Dock 的 HVM 页停止常驻，完成后回到此页点「重新预检」。")));
            schedulePreflightRefresh();
            return;

        case HvmCheckRemedy::SwitchToEptpBackend:
            QMessageBox::information(
                this,
                ks::i18n::sourceText(QStringLiteral("改用 EPTP 切换后端")),
                ks::i18n::sourceText(QStringLiteral("后端在准备资源时选定，需要三步：在标题栏 HVM 菜单打开「EPTP 切换后端」，执行「释放资源」，再执行「准备资源」。只改开关不重新准备不会生效。")));
            schedulePreflightRefresh();
            return;

        case HvmCheckRemedy::OpenViewPanel:
        {
            // 视图面板是移除已装视图的现成入口，不在向导里重造一个。
            HvmViewDialog* const dialog = new HvmViewDialog(this);
            dialog->setAttribute(Qt::WA_DeleteOnClose);
            dialog->show();
            return;
        }

        case HvmCheckRemedy::ReturnToTargetStep:
            goToStep(Step::Target);
            return;

        case HvmCheckRemedy::ReturnToPatchStep:
            goToStep(Step::Patch);
            return;

        case HvmCheckRemedy::RecaptureBaseline:
            goToStep(Step::Patch);
            // 显式再抓一次：进入第 2 步的自动抓取是有条件的，而点这个按钮
            // 的人要的就是「无条件重来一次」。抓取自身是单飞的，不会叠发。
            startBaselineCapture();
            return;

        case HvmCheckRemedy::ExplainLocalEptUnreachable:
            // 只解释，不修复。放一个点了没用的「启用私有 EPT」按钮比不放更坏。
            QMessageBox::information(
                this,
                ks::i18n::sourceText(QStringLiteral("多核上为什么装不了分离视图")),
                ks::i18n::sourceText(QStringLiteral("驱动要求单处理器，或已武装每处理器私有 EPT。当前版本驱动的准备资源请求不接受武装私有 EPT 的标志，多核机上无法满足这一条。要走完流程，可改用排练目标，在单处理器环境验证。")));
            return;

        case HvmCheckRemedy::ExplainNotMeasured:
            QMessageBox::information(
                this,
                ks::i18n::sourceText(QStringLiteral("这一条为什么恒为「无读数」")),
                ks::i18n::sourceText(QStringLiteral("「执行被重定向到影子页」尚未经过实测验证，这一项只能显示无读数。另请注意：CLOAK/HOOK 不能当作安全防护，出错时处理器会读到真页。")));
            return;
        }
    }

    bool HvmHookWizard::hasBlockingPreflightFailure() const
    {
        if (m_preflightRows.isEmpty())
        {
            // 还没有跑过预检 = 没有读数 = 不知道。「不知道」不是「可以装」。
            return true;
        }
        for (const HvmCheckRow& row : m_preflightRows)
        {
            // NoReading 同样挡住：blocking 的判据没有读数时，我们并不知道
            // 驱动会不会拒绝，而这正是不能往下走的理由。
            if (row.blocking && row.verdict != HvmCheckVerdict::Pass)
            {
                return true;
            }
        }
        return false;
    }

    // =====================================================================
    // 第 5 步：装后校验
    // =====================================================================

    QWidget* HvmHookWizard::buildVerifyPage()
    {
        QWidget* const page = new QWidget(this);
        QVBoxLayout* const layout = new QVBoxLayout(page);

        QLabel* const hintLabel = new QLabel(
            ks::i18n::sourceText(QStringLiteral("A 段四项无需常驻即可读取。只有「基座 EPT 叶」一项能确认 EPT 层面已生效，其余三项只说明驱动已接受并记录这条视图。")),
            page);
        hintLabel->setWordWrap(true);
        layout->addWidget(hintLabel);

        m_verifyStaticTable = new QTableWidget(0, 4, page);
        m_verifyStaticTable->setHorizontalHeaderLabels(QStringList()
            << ks::i18n::sourceText(QStringLiteral("检查项"))
            << ks::i18n::sourceText(QStringLiteral("当前读数"))
            << ks::i18n::sourceText(QStringLiteral("结论"))
            << ks::i18n::sourceText(QStringLiteral("修复")));
        m_verifyStaticTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_verifyStaticTable->setSelectionMode(QAbstractItemView::SingleSelection);
        m_verifyStaticTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_verifyStaticTable->verticalHeader()->setVisible(false);
        m_verifyStaticTable->horizontalHeader()->setSectionResizeMode(
            1,
            QHeaderView::Stretch);
        layout->addWidget(m_verifyStaticTable, 1);

        QHBoxLayout* const staticButtonLayout = new QHBoxLayout();
        m_verifyRefreshButton = new QPushButton(
            ks::i18n::sourceText(QStringLiteral("重新校验 A 段")),
            page);
        staticButtonLayout->addWidget(m_verifyRefreshButton);
        staticButtonLayout->addStretch(1);
        layout->addLayout(staticButtonLayout);

        // ---- B 段：默认折叠 ----
        m_verifyResidentGroup = new QGroupBox(
            ks::i18n::sourceText(QStringLiteral("B 段：启动常驻并观察（可选，勾选展开）")),
            page);
        m_verifyResidentGroup->setCheckable(true);
        m_verifyResidentGroup->setChecked(false);
        QVBoxLayout* const groupLayout = new QVBoxLayout(m_verifyResidentGroup);

        // 折叠靠隐藏这一层容器：勾选框本身只负责禁用子控件，
        // 而 B 段默认摊开只会制造焦虑——三条里有两条在常见配置下注定没有读数。
        QWidget* const residentBody = new QWidget(m_verifyResidentGroup);
        QVBoxLayout* const bodyLayout = new QVBoxLayout(residentBody);
        bodyLayout->setContentsMargins(0, 0, 0, 0);

        QLabel* const residentWarningLabel = new QLabel(
            ks::i18n::sourceText(QStringLiteral("常驻期间不要在其他面板读取这一页（内核基线比对、反汇编、内存 Dock 等），否则可能触发保护性退出虚拟化。")),
            residentBody);
        residentWarningLabel->setWordWrap(true);
        ApplyStatusRole(residentWarningLabel, StatusRole::Warning);
        bodyLayout->addWidget(residentWarningLabel);

        QLabel* const residentHintLabel = new QLabel(
            ks::i18n::sourceText(QStringLiteral("请在标题栏 HVM 按钮启动常驻，再自行触发目标函数，此页每秒读取一次计数与事件环。向导不提供自动触发：从用户态触发会导致蓝屏。")),
            residentBody);
        residentHintLabel->setWordWrap(true);
        bodyLayout->addWidget(residentHintLabel);

        m_verifyResidentTable = new QTableWidget(0, 4, residentBody);
        m_verifyResidentTable->setHorizontalHeaderLabels(QStringList()
            << ks::i18n::sourceText(QStringLiteral("检查项"))
            << ks::i18n::sourceText(QStringLiteral("当前读数"))
            << ks::i18n::sourceText(QStringLiteral("结论"))
            << ks::i18n::sourceText(QStringLiteral("修复")));
        m_verifyResidentTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_verifyResidentTable->setSelectionMode(QAbstractItemView::SingleSelection);
        m_verifyResidentTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_verifyResidentTable->verticalHeader()->setVisible(false);
        m_verifyResidentTable->horizontalHeader()->setSectionResizeMode(
            1,
            QHeaderView::Stretch);
        bodyLayout->addWidget(m_verifyResidentTable, 1);

        m_verifyResidentButton = new QPushButton(
            ks::i18n::sourceText(QStringLiteral("开始每秒观察")),
            residentBody);
        m_verifyResidentButton->setCheckable(true);
        bodyLayout->addWidget(m_verifyResidentButton);

        groupLayout->addWidget(residentBody);
        residentBody->setVisible(false);
        layout->addWidget(m_verifyResidentGroup);

        m_verifyStatusLabel = new QLabel(QString(), page);
        m_verifyStatusLabel->setWordWrap(true);
        layout->addWidget(m_verifyStatusLabel);

        // 轮询定时器不进头文件：它的起停点全在下面这三个 lambda 里，
        // 而它作为本页的子对象随对话框一起析构。
        QTimer* const pollTimer = new QTimer(this);
        pollTimer->setInterval(kResidentPollIntervalMs);
        connect(pollTimer, &QTimer::timeout, this, [this]() {
            startVerifyResident();
        });
        // 后台任务登记：点“开始每秒观察”后一直轮询计数与事件环，窗口被遮挡也不停。
        // 每次打开向导都是新窗口，按临时实例登记；任务中心暂停只停后续读取，不改常驻状态。
        ks::ui::BackgroundTaskRegistry::Policy observePolicy; // observePolicy：每秒观察的控制策略。
        observePolicy.canPause = true;
        observePolicy.canChangeInterval = true;
        observePolicy.allowMultipleInstances = true;
        observePolicy.minimumIntervalMs = 250;
        observePolicy.restriction = QStringLiteral("临时实例的间隔只在本次运行生效。");
        ks::ui::BackgroundTaskRegistry::instance().addTimer(QStringLiteral("hvm.hook_wizard_observe"),
            QStringLiteral("Hook 向导每秒观察"), QStringLiteral("虚拟化"), pollTimer, std::move(observePolicy));

        connect(m_verifyRefreshButton, &QPushButton::clicked, this, [this]() {
            startVerifyStatic();
        });
        connect(
            m_verifyResidentButton,
            &QPushButton::toggled,
            this,
            [this, pollTimer](const bool observing) {
                if (observing)
                {
                    m_verifyResidentButton->setText(ks::i18n::sourceText(
                        QStringLiteral("停止观察")));
                    pollTimer->start();
                    // 立刻取一次，不让人对着一张空表等满一秒。
                    startVerifyResident();
                    return;
                }
                m_verifyResidentButton->setText(ks::i18n::sourceText(
                    QStringLiteral("开始每秒观察")));
                pollTimer->stop();
            });
        connect(
            m_verifyResidentGroup,
            &QGroupBox::toggled,
            this,
            [this, residentBody, pollTimer](const bool expanded) {
                residentBody->setVisible(expanded);
                if (expanded) presentResidentEvidence();
                if (!expanded)
                {
                    // 收起来就必须停：折叠着的分组在背后打 IOCTL 是最难查的
                    // 一类「机器怎么自己动了」。
                    pollTimer->stop();
                    if (m_verifyResidentButton != nullptr)
                    {
                        m_verifyResidentButton->setChecked(false);
                    }
                }
            });
        return page;
    }

    void HvmHookWizard::startVerifyStatic()
    {
        if (m_verifyStaticInFlight)
        {
            return;
        }
        if (!m_plan.installed)
        {
            if (m_verifyStatusLabel != nullptr)
            {
                m_verifyStatusLabel->setText(ks::i18n::sourceText(
                    QStringLiteral("还没有装上视图，A 段没有可读的对象。")));
                ApplyStatusRole(m_verifyStatusLabel, StatusRole::Idle);
            }
            return;
        }
        std::shared_ptr<HvmRehearsalResource::Reservation> rehearsalAccess;
        if (!retainRehearsalAccess(rehearsalAccess)) return;
        m_verifyStaticInFlight = true;
        const quint64 sequence = ++m_verifyStaticSequence;
        const quint64 pageBase = m_plan.pageBasePhysical;
        setBusy(true);
        if (m_verifyStatusLabel != nullptr)
        {
            m_verifyStatusLabel->setText(ks::i18n::sourceText(
                QStringLiteral("正在读取状态、视图表、目标页与基座 EPT 叶……")));
            ApplyStatusRole(m_verifyStatusLabel, StatusRole::Info);
        }

        QPointer<HvmHookWizard> safeThis(this);
        std::thread([safeThis, sequence, pageBase, rehearsalAccess]() {
            const VerifyStaticSnapshot snapshot =
                collectVerifyStaticSnapshot(pageBase);
            if (safeThis == nullptr)
            {
                return;
            }
            QMetaObject::invokeMethod(
                safeThis,
                [safeThis, sequence, snapshot]() {
                    if (safeThis == nullptr)
                    {
                        return;
                    }
                    safeThis->applyVerifyStatic(sequence, snapshot);
                },
                Qt::QueuedConnection);
        }).detach();
    }

    void HvmHookWizard::applyVerifyStatic(
        const quint64 sequence,
        const VerifyStaticSnapshot& snapshot)
    {
        m_verifyStaticInFlight = false;
        setBusy(false);
        if (sequence != m_verifyStaticSequence)
        {
            return;
        }

        m_verifyStaticRows = buildVerifyStaticRows(snapshot, m_plan);
        fillCheckTable(m_verifyStaticTable, m_verifyStaticRows);

        int failCount = 0;
        int noReadingCount = 0;
        for (const HvmCheckRow& row : m_verifyStaticRows)
        {
            if (row.verdict == HvmCheckVerdict::Fail)
            {
                ++failCount;
            }
            else if (row.verdict == HvmCheckVerdict::NoReading)
            {
                ++noReadingCount;
            }
        }
        if (m_verifyStatusLabel != nullptr)
        {
            m_verifyStatusLabel->setText(
                ks::i18n::sourceText(QStringLiteral("A 段 %1 项：未通过 %2 项，无读数 %3 项。这些读数不能证明执行已重定向到影子页。"))
                    .arg(m_verifyStaticRows.size())
                    .arg(failCount)
                    .arg(noReadingCount));
            ApplyStatusRole(
                m_verifyStatusLabel,
                failCount > 0 ? StatusRole::Error : StatusRole::Info);
        }
    }

    HvmHookWizard::VerifyStaticSnapshot HvmHookWizard::collectVerifyStaticSnapshot(
        const quint64 pageBasePhysical)
    {
        VerifyStaticSnapshot snapshot;
        snapshot.state = ksword::hvm::queryState();
        snapshot.stateValid = true;
        snapshot.views = ksword::hvm::listViews();
        // 真页重读走的是与抓基线同一个函数，两边因此不会出现两套分片逻辑。
        QString failure;
        snapshot.rereadPage = readTargetPage(pageBasePhysical, &failure);
        snapshot.rereadFailure = failure;
        // 叶回读放在最后：它自己会再取一次 QUERY 拿 eptPointer，
        // 那一次比上面这次晚，盲区标注取它自己带回来的两位。
        snapshot.leaf = readBaseEptLeaf(pageBasePhysical);
        return snapshot;
    }

    QVector<HvmCheckRow> HvmHookWizard::buildVerifyStaticRows(
        const VerifyStaticSnapshot& snapshot,
        const HvmHookPlan& plan)
    {
        QVector<HvmCheckRow> rows;
        rows.reserve(static_cast<int>(HvmHookVerifyCriterion::Count));

        const ksword::hvm::HvmViewEntry* const entry =
            findInstalledView(snapshot.views, plan.installedViewId);

        // ---- 0. 视图在表里 ----
        HvmCheckVerdict presentVerdict = HvmCheckVerdict::Pass;
        QString presentConclusion;
        if (!snapshot.views.ok)
        {
            presentVerdict = HvmCheckVerdict::NoReading;
            presentConclusion = ks::i18n::sourceText(QStringLiteral("读不到视图表，无法确认这条视图是否还在。"));
        }
        else if (entry == nullptr)
        {
            presentVerdict = HvmCheckVerdict::Fail;
            presentConclusion = ks::i18n::sourceText(QStringLiteral("表里没有这个编号：视图已经不在了（可能被别的面板移除，或资源被释放过）。"));
        }
        else if (entry->kind != KSWORD_ARK_HVM_VIEW_KIND_HOOK
            || entry->physicalAddress != plan.pageBasePhysical)
        {
            presentVerdict = HvmCheckVerdict::Fail;
            presentConclusion = ks::i18n::sourceText(QStringLiteral("编号相同，但类型或目标物理页与本次安装不一致，这个编号已对应另一条视图。"));
        }
        else
        {
            presentConclusion = ks::i18n::sourceText(QStringLiteral("驱动已接受并记录这条视图。这只说明安装请求成功，EPT 层面是否生效要看下面的「基座 EPT 叶」一项。"));
        }
        rows.append(makeRow(
            static_cast<int>(HvmHookVerifyCriterion::ViewPresent),
            ks::i18n::sourceText(QStringLiteral("视图在表里，且类型与目标物理页一致")),
            ks::i18n::sourceText(QStringLiteral("期望 viewId=%1，kind=%2（HOOK），physicalAddress=%3；表里读到 %4；LIST 结果=%5"))
                .arg(plan.installedViewId)
                .arg(static_cast<unsigned long>(KSWORD_ARK_HVM_VIEW_KIND_HOOK))
                .arg(hex64(plan.pageBasePhysical))
                .arg(entry == nullptr
                    ? ks::i18n::sourceText(QStringLiteral("（没有这个编号）"))
                    : ks::i18n::sourceText(QStringLiteral("kind=%1，physicalAddress=%2，shadowPhysicalAddress=%3，flipCount=%4"))
                        .arg(entry->kind)
                        .arg(hex64(entry->physicalAddress))
                        .arg(hex64(entry->shadowPhysicalAddress))
                        .arg(entry->flipCount))
                .arg(flagText(snapshot.views.ok)),
            presentVerdict,
            presentConclusion,
            HvmCheckRemedy::None,
            QString(),
            false));

        // ---- 1. 影子页与真页是两个帧 ----
        const quint64 shadowPhysical = entry != nullptr
            ? entry->shadowPhysicalAddress
            : plan.shadowPhysicalAddress;
        HvmCheckVerdict shadowVerdict = HvmCheckVerdict::Pass;
        QString shadowConclusion;
        if (!snapshot.views.ok || entry == nullptr)
        {
            shadowVerdict = HvmCheckVerdict::NoReading;
            shadowConclusion = ks::i18n::sourceText(QStringLiteral("表里没有这条视图，影子页地址无从核对。"));
        }
        else if (shadowPhysical == 0ULL || shadowPhysical == plan.pageBasePhysical)
        {
            shadowVerdict = HvmCheckVerdict::Fail;
            shadowConclusion = ks::i18n::sourceText(QStringLiteral("影子页地址为零或与真页相同：那样翻转过去执行的还是原来那一页，补丁不可能生效。"));
        }
        else
        {
            shadowConclusion = ks::i18n::sourceText(QStringLiteral("驱动为这条视图分配了独立的物理帧。此项只核对地址，影子页内容是否与提交的补丁一致未经验证。"));
        }
        rows.append(makeRow(
            static_cast<int>(HvmHookVerifyCriterion::ShadowDistinct),
            ks::i18n::sourceText(QStringLiteral("影子页地址非零且不等于真页")),
            ks::i18n::sourceText(QStringLiteral("shadowPhysicalAddress=%1；真页 pageBasePhysical=%2；安装时记下的影子地址=%3"))
                .arg(hex64(shadowPhysical))
                .arg(hex64(plan.pageBasePhysical))
                .arg(hex64(plan.shadowPhysicalAddress)),
            shadowVerdict,
            shadowConclusion,
            HvmCheckRemedy::None,
            QString(),
            false));

        // ---- 2. 真页未被改动 ----
        HvmCheckVerdict realVerdict = HvmCheckVerdict::Pass;
        QString realReadingDetail;
        QString realConclusion;
        if (snapshot.rereadPage.isEmpty())
        {
            realVerdict = HvmCheckVerdict::NoReading;
            realReadingDetail = snapshot.rereadFailure.isEmpty()
                ? ks::i18n::sourceText(QStringLiteral("（重读没有返回任何字节）"))
                : snapshot.rereadFailure;
            realConclusion = ks::i18n::sourceText(QStringLiteral("这次读不到目标页，无法确认它是否被改过。"));
        }
        else if (!plan.baselineIsComplete())
        {
            realVerdict = HvmCheckVerdict::NoReading;
            realReadingDetail = ks::i18n::sourceText(QStringLiteral("（基线页不完整，没有可比对的基准）"));
            realConclusion = ks::i18n::sourceText(QStringLiteral("基线不是完整一页，比对没有基准。"));
        }
        else
        {
            const qsizetype difference =
                firstDifferenceOffset(snapshot.rereadPage, plan.baselinePage);
            if (difference < 0)
            {
                realReadingDetail = ks::i18n::sourceText(QStringLiteral("与基线逐字节相同"));
                realConclusion = ks::i18n::sourceText(QStringLiteral("真页没有被改动，符合预期（HOOK 只写影子页）。这一项为移除视图后核对真页能否复原提供依据。"));
            }
            else
            {
                realVerdict = HvmCheckVerdict::Fail;
                realReadingDetail = ks::i18n::sourceText(QStringLiteral("第一处不同在页内偏移 %1"))
                    .arg(hex64(static_cast<quint64>(difference)));
                realConclusion = ks::i18n::sourceText(QStringLiteral("真页与基线不一致，可能被其他程序修改过。影子页中的原字节可能已过期，查明原因前不要继续。"));
            }
        }
        rows.append(makeRow(
            static_cast<int>(HvmHookVerifyCriterion::RealPageUnchanged),
            ks::i18n::sourceText(QStringLiteral("真页与基线逐字节相同")),
            ks::i18n::sourceText(QStringLiteral("重读 %1 字节；基线 %2 字节；比对结果=%3"))
                .arg(snapshot.rereadPage.size())
                .arg(plan.baselinePage.size())
                .arg(realReadingDetail),
            realVerdict,
            realConclusion,
            realVerdict == HvmCheckVerdict::Fail
                ? HvmCheckRemedy::RecaptureBaseline
                : HvmCheckRemedy::None,
            ks::i18n::sourceText(QStringLiteral("重新抓基线")),
            false));

        // ---- 3. 基座 EPT 叶回读 ----
        //
        // 稳态 primary 叶 = 真页 | READ | WRITE，**不给 X**（hvm_ept_view.c:178-180）。
        //
        // 判据是四项一起比：reachedLeaf、R=1、W=1、X=0，外加**帧地址 == 目标页基址**。
        // 只比 X 是不够的 —— primary 是一个完整的常量值，比其中一位等于允许其余几位
        // 任意取值；而权限三位全对、帧却指向别处时，那三位是一个关于错误对象的正确读数。
        // 极性一旦在某个后端上反转（primary 改泊影子侧），这里期望的**帧**和**三位**
        // 要一起改，别再只改一个 X。
        const EptLeafProbeResult& leaf = snapshot.leaf;
        const QString leafReading =
            ks::i18n::sourceText(QStringLiteral("eptPointer=%1；走到第 %2 级（%3）；叶项=%4；R=%5 W=%6 X=%7；帧=%8；largePage=%9；suppressVe=%10；localEptArmed=%11；eptpSwitchArmed=%12"))
                .arg(hex64(leaf.eptPointer))
                .arg(leaf.walkedLevels)
                .arg(leaf.leafLevel >= 0
                    ? eptLeafLevelName(leaf.leafLevel)
                    : ks::i18n::sourceText(QStringLiteral("未走到叶")))
                .arg(hex64(leaf.leafEntry))
                .arg(leaf.readable ? 1 : 0)
                .arg(leaf.writable ? 1 : 0)
                .arg(leaf.executable ? 1 : 0)
                .arg(hex64(leaf.leafFrameAddress))
                .arg(flagText(leaf.largePage))
                .arg(flagText(leaf.suppressVe))
                .arg(flagText(leaf.localEptArmed))
                .arg(flagText(leaf.eptpSwitchArmed));

        HvmCheckVerdict leafVerdict = HvmCheckVerdict::Pass;
        QString leafConclusion;
        // 只有**私有 EPT** 会让基座读数失去意义，EPTP 切换不会。
        //
        // 这一条早先把两个后端一起挡掉了，是个真缺陷：靶机上唯一能用的后端正是
        // EPTP 切换，于是四条判据里唯一能证伪「叶写对了却不生效」的那一条被关掉了。
        // 2026-09-07 在靶机上实测推翻了那个假设 —— 装一条 CLOAK 之后基座叶读回
        // `0x80000000F1353034  R=0 W=0 X=1`，正是 CLOAK 的主值。
        //
        // 依据在设计文档里写死：EPTP 切换的**索引 0 = 基座，每一叶都取主值，
        // 也就是今天的稳态**；索引 k 只放宽第 k-1 号叶（KswordArkHvmEptSwitch.h
        // 的层次编号一节）。所以基座叶恰恰就是稳态主值，读它是有效判据。
        // 它读不到的是「索引 k 那份放宽后的叶」，那属于翻转态，不属于本判据。
        //
        // 私有 EPT 则不同：每个处理器各有一棵从基座分叉出去的树，基座不是正在
        // 装载的那一份，所以那种情形仍然只能是无读数。
        // 两份状态位取并集：探针自带的那位与本次快照的那位来自两次 QUERY。
        if (leaf.localEptArmed || snapshot.state.localEptArmed)
        {
            // 盲区必须随读数一起呈现，否则这条判据会变成又一条假判据。
            leafVerdict = HvmCheckVerdict::NoReading;
            leafConclusion = ks::i18n::sourceText(QStringLiteral("已武装每处理器私有 EPT：各处理器使用各自的 EPT 层次，此探针只能读到基座，无法判断通过与否。"));
        }
        else if (!leaf.ok)
        {
            leafVerdict = HvmCheckVerdict::NoReading;
            leafConclusion = leaf.message.isEmpty()
                ? ks::i18n::sourceText(QStringLiteral("走表没有完成，拿不到叶项。"))
                : leaf.message;
        }
        else if (leaf.unmapped || !leaf.reachedLeaf)
        {
            leafVerdict = HvmCheckVerdict::Fail;
            leafConclusion = ks::i18n::sourceText(QStringLiteral("基座中这一页没有映射到叶项。已装 HOOK 的页必须有可翻转的叶项，走表中断说明目标地址可能有误。"));
        }
        else if (leaf.executable || !leaf.readable || !leaf.writable)
        {
            // 三位一起判，不是只判 X。
            //
            // 判据名写的是「R=1 W=1 X=0」，早先的实现却只断言了 X —— 一张
            // R=0 W=0 X=0 的叶（比如被别的机制改成了全禁）会从这里拿到绿勾。
            // 三位是一个整体：primary 值是 真页|READ|WRITE 这**一个**常量，
            // 任何一位对不上都说明落在叶上的不是它。
            leafVerdict = HvmCheckVerdict::Fail;
            leafConclusion = ks::i18n::sourceText(QStringLiteral("叶项权限与 HOOK 稳态不符：期望 R=1 W=1 X=0（真页可读写、不可执行），实际值见「当前读数」。"));
        }
        else if (leaf.leafFrameAddress != plan.pageBasePhysical)
        {
            // 权限对了不等于指向对了。
            //
            // HOOK 的 primary 值里那一帧是**真页**，addView 全程不改真页
            // （hvm_ept_view.c:360-418 只碰影子）。所以帧地址必须仍然等于目标页基址。
            // 不等于说明这张叶已经被翻到别处，或者我们走表走到了另一页 ——
            // 两种都会让上面那三位变成一个关于错误对象的正确读数。
            leafVerdict = HvmCheckVerdict::Fail;
            leafConclusion = ks::i18n::sourceText(QStringLiteral("叶项权限正确，但指向的物理帧不是目标页。安装过程不会改写真页，帧地址应等于目标页基址；不一致说明这张叶对应的不是目标页。"));
        }
        else
        {
            leafConclusion = ks::i18n::sourceText(QStringLiteral("叶项为真页、可读写、不可执行，帧地址仍是目标页基址，与 HOOK 稳态一致。执行是否会落到影子页上尚未经过实测验证。"));
        }
        // EPTP 切换后端下补一句边界：本判据读的是基座，而基座按设计承载每一叶的
        // 主值，所以它对稳态是有效判据；它不描述索引 k 那份放宽后的叶（翻转态）。
        if (leafVerdict != HvmCheckVerdict::NoReading
            && (leaf.eptpSwitchArmed || snapshot.state.eptpSwitchArmed))
        {
            leafConclusion += QStringLiteral(" ");
            leafConclusion += ks::i18n::sourceText(QStringLiteral("后端为 EPTP 切换：此读数取自基座层次，可反映稳态；翻转时切换到的层次不在此读数范围内。"));
        }
        if (leaf.largePage && leafVerdict != HvmCheckVerdict::NoReading)
        {
            leafConclusion += QStringLiteral(" ");
            leafConclusion += ks::i18n::sourceText(QStringLiteral("另外这张叶是大页，它管的不止目标这一页，改它会影响整段范围。"));
        }
        rows.append(makeRow(
            static_cast<int>(HvmHookVerifyCriterion::BaseEptLeafNotExecutable),
            ks::i18n::sourceText(QStringLiteral("基座 EPT 叶：R=1 W=1 X=0")),
            leafReading,
            leafVerdict,
            leafConclusion,
            HvmCheckRemedy::None,
            QString(),
            false));

        return rows;
    }

    void HvmHookWizard::startVerifyResident()
    {
        if (m_verifyResidentInFlight || m_busy)
        {
            return;
        }
        if (!m_plan.installed)
        {
            return;
        }
        m_verifyResidentInFlight = true;
        const quint64 sequence = ++m_verifyResidentSequence;
        const unsigned long long cursor = m_eventCursor;

        // 这条路径每秒跑一次，刻意不进忙碌态：把导航按钮每秒禁用一次
        // 会让整个对话框在观察期间没法用。
        QPointer<HvmHookWizard> safeThis(this);
        std::thread([safeThis, sequence, cursor]() {
            const VerifyResidentSnapshot snapshot =
                collectVerifyResidentSnapshot(cursor);
            if (safeThis == nullptr)
            {
                return;
            }
            QMetaObject::invokeMethod(
                safeThis,
                [safeThis, sequence, snapshot]() {
                    if (safeThis == nullptr)
                    {
                        return;
                    }
                    safeThis->applyVerifyResident(sequence, snapshot);
                },
                Qt::QueuedConnection);
        }).detach();
    }

    void HvmHookWizard::applyVerifyResident(
        const quint64 sequence,
        const VerifyResidentSnapshot& snapshot)
    {
        m_verifyResidentInFlight = false;
        if (sequence != m_verifyResidentSequence)
        {
            return;
        }

        // 事件是消费型读数：游标推进之后，上一轮读到的那几条再也读不回来。
        if (snapshot.events.ok && snapshot.events.newestSequence > m_eventCursor)
        {
            m_eventCursor = snapshot.events.newestSequence;
        }

        QVector<HvmCheckRow> rows = buildVerifyResidentRows(snapshot, m_plan);
        const int eventIndex =
            static_cast<int>(HvmHookResidentCriterion::FlipEventObserved);
        if (eventIndex < rows.size()
            && eventIndex < m_verifyResidentRows.size()
            && m_verifyResidentRows.at(eventIndex).verdict == HvmCheckVerdict::Pass
            && rows.at(eventIndex).verdict != HvmCheckVerdict::Pass)
        {
            // 上一轮已经看到过这条视图的翻转事件。因为游标已经推过去了，
            // 这一轮读不到它并不代表它没发生过——保留上一轮的结论，
            // 否则一条真实的读数会在下一秒被自己抹掉。
            HvmCheckRow sticky = m_verifyResidentRows.at(eventIndex);
            const QString suffix = ks::i18n::sourceText(QStringLiteral("（来自本次观察中较早的一次读取，之后的读取不会再返回这条事件。）"));
            if (!sticky.conclusion.endsWith(suffix)) sticky.conclusion += QStringLiteral(" ") + suffix;
            rows[eventIndex] = sticky;
        }
        m_verifyResidentRows = rows;
        m_residentSnapshot = snapshot;
        m_residentProjectionDirty = true;
        presentResidentEvidence();
    }

    void HvmHookWizard::presentResidentEvidence()
    {
        if (!m_residentProjectionDirty || !isVisible() || isMinimized()
            || m_currentStep != Step::Verify || !m_verifyResidentGroup->isChecked()) return;
        m_residentProjectionDirty = false;
        const auto& snapshot = m_residentSnapshot;
        fillCheckTable(m_verifyResidentTable, m_verifyResidentRows);
        if (m_verifyStatusLabel != nullptr)
        {
            const ksword::hvm::HvmState& state = snapshot.state;
            QString text =
                ks::i18n::sourceText(QStringLiteral("常驻存活：residentActive=%1；residentProcessorCount=%2 / 逻辑处理器 %3；vmExitCount=%4"))
                    .arg(flagText(state.residentActive))
                    .arg(state.residentProcessorCount)
                    .arg(state.processorCount)
                    .arg(state.vmExitCount);
            StatusRole role = state.residentActive
                ? StatusRole::Info
                : StatusRole::Idle;
            if (!state.residentActive || state.residentProcessorCount == 0UL)
            {
                role = StatusRole::Warning;
                text += QStringLiteral(" ");
                text += ks::i18n::sourceText(QStringLiteral("如果刚才还在常驻，说明已发生保护性退出虚拟化。常见原因：上次翻转尚未恢复又触发翻转、访问方向与视图不符，或切换后端不支持这条视图。向导不会自动重装，以免覆盖现场。"));
            }
            if (m_verifyStatusLabel->text() != text) m_verifyStatusLabel->setText(text);
            ApplyStatusRole(m_verifyStatusLabel, role);
        }
    }

    HvmHookWizard::VerifyResidentSnapshot HvmHookWizard::collectVerifyResidentSnapshot(
        const unsigned long long afterSequence)
    {
        VerifyResidentSnapshot snapshot;
        snapshot.state = ksword::hvm::queryState();
        snapshot.stateValid = true;
        snapshot.views = ksword::hvm::listViews();
        // clear 传 false：清环会把别的面板正在消费的事件一起抹掉。
        snapshot.events = ksword::hvm::readEvents(afterSequence, false);
        return snapshot;
    }

    QVector<HvmCheckRow> HvmHookWizard::buildVerifyResidentRows(
        const VerifyResidentSnapshot& snapshot,
        const HvmHookPlan& plan)
    {
        QVector<HvmCheckRow> rows;
        rows.reserve(static_cast<int>(HvmHookResidentCriterion::Count));

        const ksword::hvm::HvmViewEntry* const entry =
            findInstalledView(snapshot.views, plan.installedViewId);
        const unsigned long long flipCount =
            entry != nullptr ? entry->flipCount : 0ULL;

        // ---- 0. 翻转计数 ----
        //
        // 必须先看后端：唯一的递增点在 hvm_ept_view.c:903，而 EPTP 切换后端
        // 在 :821 就提前 return 了，根本走不到那里。
        HvmCheckVerdict flipVerdict = HvmCheckVerdict::NoReading;
        QString flipReading;
        QString flipConclusion;
        if (snapshot.state.eptpSwitchArmed)
        {
            flipReading =
                ks::i18n::sourceText(QStringLiteral("eptpSwitchArmed=true（EPTP 切换后端）；flipCount=%1（本后端不产生此计数）"))
                    .arg(flipCount);
            flipConclusion = ks::i18n::sourceText(QStringLiteral("此后端不产生翻转计数，这里恒为 0，与成功或失败无关。请看下面的事件环一项。"));
        }
        else if (entry == nullptr)
        {
            flipReading = ks::i18n::sourceText(QStringLiteral("eptpSwitchArmed=false（默认后端）；表里没有 viewId=%1"))
                .arg(plan.installedViewId);
            flipConclusion = ks::i18n::sourceText(QStringLiteral("视图表里读不到这条视图，拿不到它的计数。"));
        }
        else if (flipCount > 0ULL)
        {
            flipVerdict = HvmCheckVerdict::Pass;
            flipReading = ks::i18n::sourceText(QStringLiteral("eptpSwitchArmed=false（默认后端）；flipCount=%1"))
                .arg(flipCount);
            flipConclusion = ks::i18n::sourceText(QStringLiteral("这一页至少翻转过一次，说明翻转机制在运行；执行是否落到影子页上仍未验证。"));
        }
        else
        {
            flipReading = ks::i18n::sourceText(QStringLiteral("eptpSwitchArmed=false（默认后端）；flipCount=0"));
            flipConclusion = ks::i18n::sourceText(QStringLiteral("观察期间这一页没有被访问，记为无读数：目标函数尚未执行，或常驻尚未启动。"));
        }
        rows.append(makeRow(
            static_cast<int>(HvmHookResidentCriterion::FlipCount),
            ks::i18n::sourceText(QStringLiteral("翻转计数从 0 变正（仅默认后端产生）")),
            flipReading,
            flipVerdict,
            flipConclusion,
            HvmCheckRemedy::None,
            QString(),
            false));

        // ---- 1. 事件环里出现过这条视图的翻转 ----
        int matchedEvents = 0;
        for (const ksword::hvm::HvmEventEntry& event : snapshot.events.events)
        {
            // ruleId 对视图翻转承载的就是 viewId：两者共用这一列。
            if (event.type == KSWORD_ARK_HVM_EVENT_TYPE_EPT_VIOLATION
                && event.ruleId == plan.installedViewId
                && plan.installedViewId != 0UL)
            {
                ++matchedEvents;
            }
        }
        HvmCheckVerdict eventVerdict = HvmCheckVerdict::NoReading;
        QString eventConclusion;
        if (!snapshot.events.ok)
        {
            eventConclusion = snapshot.events.message.isEmpty()
                ? ks::i18n::sourceText(QStringLiteral("读不到事件环。"))
                : snapshot.events.message;
        }
        else if (matchedEvents > 0)
        {
            eventVerdict = HvmCheckVerdict::Pass;
            eventConclusion = ks::i18n::sourceText(QStringLiteral("事件环里有这条视图的 EPT 违例：这一页在观察窗口内确实被访问并触发了翻转。它是 EPTP 切换后端下唯一的翻转证据。"));
        }
        else
        {
            eventConclusion = ks::i18n::sourceText(QStringLiteral("事件环中没有这条视图的翻转事件，记为无读数：观察期间目标函数没有执行。"));
        }
        rows.append(makeRow(
            static_cast<int>(HvmHookResidentCriterion::FlipEventObserved),
            ks::i18n::sourceText(QStringLiteral("事件环里出现过 ruleId 等于本视图编号的 EPT 违例")),
            ks::i18n::sourceText(QStringLiteral("本次读回 %1 条事件（其中匹配 viewId=%2 的 EPT 违例 %3 条）；droppedRows=%4；availableRows=%5；newestSequence=%6；读取结果=%7"))
                .arg(snapshot.events.events.size())
                .arg(plan.installedViewId)
                .arg(matchedEvents)
                .arg(snapshot.events.droppedRows)
                .arg(snapshot.events.availableRows)
                .arg(snapshot.events.newestSequence)
                .arg(flagText(snapshot.events.ok)),
            eventVerdict,
            eventConclusion,
            HvmCheckRemedy::None,
            QString(),
            false));

        // ---- 2. 执行是否真的被重定向 ----
        //
        // 恒为无读数。路线图原文如此，不许改成"已验证"。
        rows.append(makeRow(
            static_cast<int>(HvmHookResidentCriterion::ExecutionRedirected),
            ks::i18n::sourceText(QStringLiteral("执行被重定向到影子页")),
            ks::i18n::sourceText(QStringLiteral("尚未实测验证，没有读数可以回答这个问题")),
            HvmCheckVerdict::NoReading,
            ks::i18n::sourceText(QStringLiteral("目前只验证过 CLOAK（读取被重定向），HOOK（执行被重定向到影子页）尚未实测。上面两项只能说明这一页被访问并触发了翻转。")),
            HvmCheckRemedy::ExplainNotMeasured,
            ks::i18n::sourceText(QStringLiteral("为什么没有读数")),
            false));

        return rows;
    }

    void HvmHookWizard::fillCheckTable(
        QTableWidget* const table,
        const QVector<HvmCheckRow>& rows)
    {
        if (table == nullptr)
        {
            return;
        }
        bool geometryChanged = table->rowCount() != rows.size();
        table->setRowCount(rows.size());
        HvmHookWizard* const wizard = qobject_cast<HvmHookWizard*>(table->window());
        for (int row = 0; row < rows.size(); ++row)
        {
            const auto& data = rows.at(row);
            const bool sameIdentity = table->item(row, 0)
                && table->item(row, 0)->data(Qt::UserRole).toInt() == data.criterionId;
            if (!sameIdentity)
            {
                table->setCellWidget(row, 2, nullptr);
                table->setCellWidget(row, 3, nullptr);
                geometryChanged = true;
            }
            const auto updateItem = [&](int column, const QString& value) {
                auto* item = table->item(row, column);
                if (!item) { item = new QTableWidgetItem; table->setItem(row, column, item); }
                if (item->text() != value) { item->setText(value); geometryChanged = true; }
                if (item->toolTip() != value) item->setToolTip(value);
                return item;
            };
            updateItem(0, data.criterion)->setData(Qt::UserRole, data.criterionId);
            updateItem(1, data.reading);
            auto* verdictLabel = qobject_cast<QLabel*>(table->cellWidget(row, 2));
            if (!verdictLabel)
            {
                verdictLabel = new QLabel(table);
                verdictLabel->setWordWrap(true);
                verdictLabel->setMargin(4);
                table->setCellWidget(row, 2, verdictLabel);
                geometryChanged = true;
            }
            const QString verdict = describeCheckVerdict(data.verdict);
            if (verdictLabel->text() != verdict) { verdictLabel->setText(verdict); geometryChanged = true; }
            if (verdictLabel->toolTip() != data.conclusion) verdictLabel->setToolTip(data.conclusion);
            ApplyStatusRole(verdictLabel, checkVerdictStatusRole(data.verdict));
            auto* remedyButton = qobject_cast<QPushButton*>(table->cellWidget(row, 3));
            if (data.remedy == HvmCheckRemedy::None || !wizard)
            {
                if (remedyButton) { table->setCellWidget(row, 3, nullptr); geometryChanged = true; }
                continue;
            }
            if (!remedyButton || remedyButton->property("ksword_hvm_remedy").toInt() != static_cast<int>(data.remedy))
            {
                remedyButton = new QPushButton(table);
                remedyButton->setProperty("ksword_hvm_remedy", static_cast<int>(data.remedy));
                const auto remedy = data.remedy;
                connect(remedyButton, &QPushButton::clicked, wizard, [wizard, remedy]() { wizard->runPreflightRemedy(remedy); });
                table->setCellWidget(row, 3, remedyButton);
                geometryChanged = true;
            }
            if (remedyButton->text() != data.remedyLabel) { remedyButton->setText(data.remedyLabel); geometryChanged = true; }
            if (remedyButton->toolTip() != data.conclusion) remedyButton->setToolTip(data.conclusion);
        }
        if (geometryChanged) table->resizeRowsToContents();
    }
}
