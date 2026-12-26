#include "HomeHealthPanel.h"

#include "HomeFindingsModel.h"
#include "HomeHealthChecks.h"
#include "HomeHealthText.h"

#include "../Framework.h"
#include "../Framework/PrivilegeElevationPrompt.h"
#include "../Internationalization/LanguageManager.h"
#include "../MonitorDock/MonitorDock.h"
#include "../UI/AsyncOperation.h"
#include "../UI/CollectionSummaryLine.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/TableHeaderSortingSupport.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/VerdictSummaryCard.h"
#include "../UI/VisibleTableWidget.h"
#include "../ksword/process/process.h"
#include "../theme.h"

#include <QEvent>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QItemSelectionModel>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QTableView>
#include <QTimer>
#include <QVBoxLayout>

#include <exception>
#include <utility>

namespace ks::home
{
    namespace
    {
        // panelText 作用：按当前语言翻译一条源文案（不用 tr，避免与 QObject::tr 同名）。
        QString panelText(const QString& sourceText)
        {
            return ks::i18n::sourceText(sourceText);
        }

        // CategoryTarget：卡片点击时的默认去向。
        struct CategoryTarget
        {
            const char* dockKey;  // dockKey：Dock 布局键。
            const char* pageId;   // pageId：页面目录 id。
            const char* filterId; // filterId：筛选 id，空串表示不筛选。
        };

        // kCategoryTargets：按 HealthCategory 顺序排列的默认去向表。
        constexpr CategoryTarget kCategoryTargets[kHealthCategoryCount] = {
            {"process", "list", "unsigned"},
            {"process", "deep_detection", ""},
            {"startup", "startup.tab.overview", "attention"},
            {"driver", "kernel_modules", "invalid_signature"},
            {"kernel", "misc.vbs", ""},
            {"process", "cross_view", ""},
            {"kernel", "audit.inline", ""},
            {"kernel", "audit.callbacks", ""},
            {"driver", "integrity", ""},
            {"monitor", "ark-risk", ""}
        };

        // isLightCategoryIndex 作用：下标是否属于轻量类别（前五项）。
        bool isLightCategoryIndex(const int index)
        {
            return index < CategoryIndex(HealthCategory::KernelCrossView);
        }

        // findingsTableMinimumHeight：表格的最小高度，保证空态与几行结果都可读。
        constexpr int kFindingsTableMinimumHeight = 180;
        constexpr int kFindingsTableMaximumHeight = 360;
    }

    HomeHealthPanel::HomeHealthPanel(QWidget* parent)
        : QWidget(parent)
    {
        setObjectName(QStringLiteral("ksHomeHealthPanel"));
        m_operation = new ks::ui::AsyncOperation(this);
        m_operation->setStateChangedCallback([this]() {
            // 控制器空闲但仍标记“检查中”：说明请求被取消、结果被丢弃，apply/failure 都不会再来。
            // 排到下一轮事件循环再确认，避免在控制器自身回调栈内修改界面。
            QTimer::singleShot(0, this, [this]() {
                const bool busy = m_operation != nullptr && m_operation->isBusy();
                if (busy || (!m_runningLight && !m_runningDeep))
                {
                    if (m_cancelButton != nullptr)
                    {
                        m_cancelButton->setEnabled(busy);
                    }
                    return;
                }
                handleDroppedRequest();
            });
        });
        buildUi();
        refreshStaticTexts();
        refreshPresentation();
    }

    HomeHealthPanel::~HomeHealthPanel()
    {
        // 析构第一步关闭控制器，后台结果不再回投到已销毁的界面。
        if (m_operation != nullptr)
        {
            m_operation->close();
        }
    }

    void HomeHealthPanel::buildUi()
    {
        QVBoxLayout* rootLayout = new QVBoxLayout(this);
        rootLayout->setContentsMargins(0, 0, 0, 0);
        rootLayout->setSpacing(12);

        // ---- 标题行：标题 + 重新检查 / 深度体检 / 取消 ----
        QHBoxLayout* headerLayout = new QHBoxLayout();
        headerLayout->setContentsMargins(0, 0, 0, 0);
        headerLayout->setSpacing(8);
        m_titleLabel = new QLabel(this);
        ks::ui::StylePrimarySectionTitle(m_titleLabel);
        m_rerunButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_refresh.svg")), QString(), this);
        KswordTheme::ApplyStandardIconButtonMetrics(m_rerunButton);
        ks::ui::ApplyFlatButtonTheme(m_rerunButton, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
        m_deepButton = new QPushButton(QIcon(QStringLiteral(":/Icon/disk_analyze.svg")), QString(), this);
        ks::ui::ApplyFlatButtonTheme(m_deepButton, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        m_cancelButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_stop.svg")), QString(), this);
        KswordTheme::ApplyStandardIconButtonMetrics(m_cancelButton);
        ks::ui::ApplyFlatButtonTheme(m_cancelButton, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
        m_cancelButton->setEnabled(false);
        headerLayout->addWidget(m_titleLabel);
        headerLayout->addStretch(1);
        headerLayout->addWidget(m_rerunButton);
        headerLayout->addWidget(m_deepButton);
        headerLayout->addWidget(m_cancelButton);
        ks::ui::NormalizeToolbarRow(headerLayout);
        rootLayout->addLayout(headerLayout);

        // ---- 结论行：语义色由全局状态色规则决定 ----
        m_conclusionLabel = new QLabel(this);
        m_conclusionLabel->setWordWrap(true);
        // 结论字号比正文大一档；应用字体可能用像素字号，两种单位分别处理，避免取到 -1。
        QFont conclusionFont = m_conclusionLabel->font();
        if (conclusionFont.pointSizeF() > 0.0)
        {
            conclusionFont.setPointSizeF(conclusionFont.pointSizeF() + 2.0);
        }
        else if (conclusionFont.pixelSize() > 0)
        {
            conclusionFont.setPixelSize(conclusionFont.pixelSize() + 3);
        }
        m_conclusionLabel->setFont(conclusionFont);
        rootLayout->addWidget(m_conclusionLabel);

        // ---- 驱动横幅：说明深度体检缺什么，并给出“加载驱动” ----
        m_driverBanner = new QWidget(this);
        QHBoxLayout* driverLayout = new QHBoxLayout(m_driverBanner);
        driverLayout->setContentsMargins(0, 0, 0, 0);
        driverLayout->setSpacing(8);
        m_driverBannerLabel = new QLabel(m_driverBanner);
        m_driverBannerLabel->setWordWrap(true);
        ks::ui::ApplyStatusRole(m_driverBannerLabel, ks::ui::StatusRole::Info);
        m_driverEnableButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_critical.svg")), QString(), m_driverBanner);
        ks::ui::ApplyFlatButtonTheme(m_driverEnableButton, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
        driverLayout->addWidget(m_driverBannerLabel, 1);
        driverLayout->addWidget(m_driverEnableButton);
        ks::ui::NormalizeToolbarRow(driverLayout);
        rootLayout->addWidget(m_driverBanner);

        // ---- 管理员横幅：未提权时说明哪些检查受限 ----
        m_adminBanner = new QWidget(this);
        QHBoxLayout* adminLayout = new QHBoxLayout(m_adminBanner);
        adminLayout->setContentsMargins(0, 0, 0, 0);
        adminLayout->setSpacing(8);
        m_adminBannerLabel = new QLabel(m_adminBanner);
        m_adminBannerLabel->setWordWrap(true);
        ks::ui::ApplyStatusRole(m_adminBannerLabel, ks::ui::StatusRole::Warning);
        m_adminRestartButton = new QPushButton(m_adminBanner);
        ks::ui::ApplyFlatButtonTheme(m_adminRestartButton, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
        adminLayout->addWidget(m_adminBannerLabel, 1);
        adminLayout->addWidget(m_adminRestartButton);
        ks::ui::NormalizeToolbarRow(adminLayout);
        rootLayout->addWidget(m_adminBanner);
        m_adminBanner->setVisible(false);

        // ---- 两排卡片：常规检查 / 内核检查（需要驱动）；FlowLayout 让窄窗自动换行 ----
        const auto createCard = [this](const int index, QLayout* layout) {
            auto* card = new ks::ui::VerdictSummaryCard(this);
            m_cards[static_cast<std::size_t>(index)] = card;
            layout->addWidget(card);
            const HealthCategory category = static_cast<HealthCategory>(index);
            connect(card, &ks::ui::VerdictSummaryCard::activated, this, [this, category]() {
                activateCategory(category);
            });
        };
        m_lightSectionLabel = new QLabel(this);
        ks::ui::ApplyStatusRole(m_lightSectionLabel, ks::ui::StatusRole::Idle);
        rootLayout->addWidget(m_lightSectionLabel);
        QWidget* lightCards = new QWidget(this);
        auto* lightFlow = new ks::ui::FlowLayout(lightCards, 0, 10, 10);
        for (int index = 0; index < CategoryIndex(HealthCategory::KernelCrossView); ++index)
        {
            createCard(index, lightFlow);
        }
        rootLayout->addWidget(lightCards);

        QHBoxLayout* deepHeaderLayout = new QHBoxLayout();
        deepHeaderLayout->setContentsMargins(0, 0, 0, 0);
        deepHeaderLayout->setSpacing(8);
        m_deepSectionLabel = new QLabel(this);
        ks::ui::ApplyStatusRole(m_deepSectionLabel, ks::ui::StatusRole::Idle);
        m_riskCenterButton = new QPushButton(this);
        ks::ui::ApplyFlatButtonTheme(m_riskCenterButton, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Flat);
        deepHeaderLayout->addWidget(m_deepSectionLabel, 1);
        deepHeaderLayout->addWidget(m_riskCenterButton);
        ks::ui::NormalizeToolbarRow(deepHeaderLayout);
        rootLayout->addLayout(deepHeaderLayout);
        QWidget* deepCards = new QWidget(this);
        auto* deepFlow = new ks::ui::FlowLayout(deepCards, 0, 10, 10);
        for (int index = CategoryIndex(HealthCategory::KernelCrossView); index < kHealthCategoryCount; ++index)
        {
            createCard(index, deepFlow);
        }
        rootLayout->addWidget(deepCards);

        // ---- 需要关注：标题 + 查看所选；表格只读、行序按严重度固定 ----
        QHBoxLayout* findingsHeaderLayout = new QHBoxLayout();
        findingsHeaderLayout->setContentsMargins(0, 0, 0, 0);
        findingsHeaderLayout->setSpacing(8);
        m_findingsTitleLabel = new QLabel(this);
        ks::ui::StylePrimarySectionTitle(m_findingsTitleLabel);
        m_openFindingButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_details.svg")), QString(), this);
        ks::ui::ApplyFlatButtonTheme(m_openFindingButton, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
        m_openFindingButton->setEnabled(false);
        findingsHeaderLayout->addWidget(m_findingsTitleLabel, 1);
        findingsHeaderLayout->addWidget(m_openFindingButton);
        ks::ui::NormalizeToolbarRow(findingsHeaderLayout);
        rootLayout->addLayout(findingsHeaderLayout);

        auto* table = new ks::ui::TableActionTableView(this);
        m_findingsTable = table;
        m_findingsModel = new HomeFindingsModel(table);
        table->setModel(m_findingsModel);
        // 只读结果：保留复制/导出，不需要快照比对。
        ks::ui::SetTableActionBarMode(table, ks::ui::TableActionBarMode::Compact);
        ks::ui::SetTableHeaderClickSortingEnabled(table, false);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setAlternatingRowColors(true);
        table->verticalHeader()->setVisible(false);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        table->horizontalHeader()->setSectionResizeMode(HomeFindingsModel::ColumnLocation, QHeaderView::Stretch);
        table->setItemDelegateForColumn(HomeFindingsModel::ColumnVerdict, new ks::ui::VerdictBadgeDelegate(table));
        table->setMinimumHeight(kFindingsTableMinimumHeight);
        table->setMaximumHeight(kFindingsTableMaximumHeight);
        rootLayout->addWidget(table);

        m_summaryLine = new ks::ui::CollectionSummaryLine(this);
        rootLayout->addWidget(m_summaryLine);

        // ---- 信号连接 ----
        connect(m_rerunButton, &QPushButton::clicked, this, [this]() { runChecks(true, false, true); });
        connect(m_deepButton, &QPushButton::clicked, this, [this]() { runChecks(false, true, true); });
        connect(m_cancelButton, &QPushButton::clicked, this, [this]() {
            if (m_operation != nullptr) m_operation->cancel();
        });
        connect(m_driverEnableButton, &QPushButton::clicked, this, [this]() { emit driverEnableRequested(); });
        // 提权重启必须走主窗口的协调退出（等已接受的清理与驱动收尾），这里只发信号。
        connect(m_adminRestartButton, &QPushButton::clicked, this, [this]() { emit adminRestartRequested(); });
        connect(m_riskCenterButton, &QPushButton::clicked, this, [this]() {
            emit navigationRequested(QStringLiteral("monitor"), QStringLiteral("ark-risk"), QString());
        });
        connect(m_openFindingButton, &QPushButton::clicked, this, [this]() {
            const QModelIndex current = m_findingsTable->currentIndex();
            if (current.isValid()) activateFinding(current.row());
        });
        // activated 已覆盖双击与 Enter（Windows 下双击触发 activated），不再另接 doubleClicked，避免重复打开。
        connect(table, &QTableView::activated, this, [this](const QModelIndex& index) {
            if (index.isValid()) activateFinding(index.row());
        });
        connect(table->selectionModel(), &QItemSelectionModel::currentChanged, this,
            [this](const QModelIndex& current, const QModelIndex&) {
                m_openFindingButton->setEnabled(current.isValid());
            });
    }

    void HomeHealthPanel::refreshStaticTexts()
    {
        // 按钮、标题、分区等不随结果变化的文字；语言切换时重新调用。
        m_titleLabel->setText(panelText(QStringLiteral("本机体检")));
        m_rerunButton->setToolTip(panelText(QStringLiteral("重新检查进程、启动项、驱动签名和系统防护")));
        m_deepButton->setText(panelText(QStringLiteral("深度体检")));
        m_deepButton->setToolTip(panelText(QStringLiteral("用驱动检查隐藏进程、内核钩子、回调和驱动完整性")));
        m_cancelButton->setToolTip(panelText(QStringLiteral("取消正在进行的检查")));
        m_driverEnableButton->setText(panelText(QStringLiteral("加载驱动")));
        m_driverEnableButton->setToolTip(panelText(QStringLiteral("启动 KswordARK 驱动服务")));
        m_adminRestartButton->setText(panelText(QStringLiteral("以管理员重启")));
        m_adminRestartButton->setToolTip(panelText(QStringLiteral("以管理员身份重新启动 KSword，当前窗口会关闭")));
        m_adminBannerLabel->setText(panelText(QStringLiteral("未以管理员运行：部分进程和启动项无法检查。")));
        m_lightSectionLabel->setText(panelText(QStringLiteral("常规检查")));
        m_deepSectionLabel->setText(panelText(QStringLiteral("内核检查（需要驱动）")));
        m_riskCenterButton->setText(panelText(QStringLiteral("在 ARK 风险中心查看全部")));
        m_riskCenterButton->setToolTip(panelText(QStringLiteral("打开监控 › ARK 风险中心")));
        m_openFindingButton->setText(panelText(QStringLiteral("查看")));
        m_openFindingButton->setToolTip(panelText(QStringLiteral("打开所选对象所在的页面")));
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            ks::ui::VerdictSummaryCard* card = m_cards[static_cast<std::size_t>(index)];
            if (card == nullptr) continue;
            card->setTitle(HealthCategoryTitle(static_cast<HealthCategory>(index)));
            card->setToolTip(panelText(QStringLiteral("打开对应页面")));
        }
    }

    void HomeHealthPanel::startAutomaticLightCheck()
    {
        // 首页首次显示时只自动跑一次轻量检查；之后都靠用户手动触发。
        if (m_automaticStarted)
        {
            return;
        }
        m_automaticStarted = true;
        runChecks(true, false, false);
    }

    void HomeHealthPanel::notifyDriverStarted()
    {
        // 驱动已启动：横幅改为提示可以开始深度体检，深度卡片仍等用户点击才运行。
        m_driverKnownAvailable = true;
        m_driverProbed = true;
        refreshPresentation();
    }

    void HomeHealthPanel::runChecks(const bool runLight, const bool runDeep, const bool manual)
    {
        if (m_operation == nullptr || (!runLight && !runDeep))
        {
            return;
        }
        if (m_operation->isBusy())
        {
            // 已有检查在跑：不叠加新的采集，用户可以先取消再重试。
            return;
        }

        HealthCheckRequest request;
        request.runLight = runLight;
        request.runDeep = runDeep;
        // 风险条目的会话身份必须在界面线程取得，后台直接使用值。
        request.sessionBootId = MonitorDock::arkRiskCollectionSessionBootId();
        m_runningLight = runLight;
        m_runningDeep = runDeep;

        // 只有用户手动触发的检查才登记任务卡片；首次显示的自动检查保持安静。
        if (manual && m_progressTaskId == 0)
        {
            m_progressTaskId = kPro.add(this, panelText(QStringLiteral("本机体检")).toStdString(),
                panelText(QStringLiteral("正在检查")).toStdString());
        }
        refreshPresentation();

        m_operation->submit<HealthCheckRequest, HealthCheckReport>(
            request,
            [](const HealthCheckRequest& value, const ks::ui::AsyncOperationToken& token) {
                return RunHealthChecks(value, token);
            },
            [this](const HealthCheckReport& report, std::uint64_t) {
                applyReport(report);
                return true;
            },
            [this](std::exception_ptr) {
                // 后台异常：清除运行态，把正在检查的类别标为失败，保留其它类别原结果。
                for (int index = 0; index < kHealthCategoryCount; ++index)
                {
                    const bool wasRunning = isLightCategoryIndex(index) ? m_runningLight : m_runningDeep;
                    if (wasRunning) m_report.categories[static_cast<std::size_t>(index)].state = HealthState::Failed;
                }
                m_runningLight = false;
                m_runningDeep = false;
                m_hasReport = true;
                finishProgressTask(false, false);
                refreshPresentation();
            });
    }

    void HomeHealthPanel::applyReport(const HealthCheckReport& report)
    {
        // 合并规则：按类别逐个替换。本次真正查到结果的类别（不是“未检查/已取消”）才覆盖旧结果与旧发现；
        // 中途取消时没查到的类别保留上次结果，不会被清空。
        std::array<bool, kHealthCategoryCount> replaced{};
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            const bool lightIndex = isLightCategoryIndex(index);
            const bool ranSide = (lightIndex && report.ranLight) || (!lightIndex && report.ranDeep);
            const HealthCategoryResult& incoming = report.categories[static_cast<std::size_t>(index)];
            const bool hasResult = incoming.state != HealthState::NotChecked && incoming.state != HealthState::Canceled;
            if (!ranSide)
            {
                continue;
            }
            if (hasResult)
            {
                m_report.categories[static_cast<std::size_t>(index)] = incoming;
                replaced[static_cast<std::size_t>(index)] = true;
            }
            else if (m_report.categories[static_cast<std::size_t>(index)].state == HealthState::NotChecked)
            {
                // 以前也没有结果：如实显示“已取消/未检查”。
                m_report.categories[static_cast<std::size_t>(index)] = incoming;
            }
        }
        QVector<HealthFinding> merged;
        for (const HealthFinding& finding : m_report.findings)
        {
            if (!replaced[static_cast<std::size_t>(CategoryIndex(finding.category))])
            {
                merged.push_back(finding);
            }
        }
        for (const HealthFinding& finding : report.findings)
        {
            if (replaced[static_cast<std::size_t>(CategoryIndex(finding.category))])
            {
                merged.push_back(finding);
            }
        }
        SortHealthFindings(merged);
        m_report.findings = std::move(merged);
        m_report.ranLight = m_report.ranLight || report.ranLight;
        m_report.ranDeep = m_report.ranDeep || report.ranDeep;
        m_report.elevated = report.elevated;
        m_report.canceled = report.canceled;
        m_report.finishedAt = report.finishedAt;
        m_report.elapsedMs = report.elapsedMs;
        // 每份报告都带有本次静默探测的驱动状态，横幅以最近一次为准。
        m_driverKnownAvailable = report.driverAvailable;
        m_driverProbed = true;

        m_runningLight = false;
        m_runningDeep = false;
        m_hasReport = true;
        m_findingsModel->setFindings(m_report.findings);
        finishProgressTask(!report.canceled, report.canceled);
        refreshPresentation();
    }

    void HomeHealthPanel::handleDroppedRequest()
    {
        // 被取消的请求：正在检查的类别标为“已取消”，其余类别保留上次结果，任务卡片按取消结束。
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            const bool wasRunning = isLightCategoryIndex(index) ? m_runningLight : m_runningDeep;
            HealthCategoryResult& result = m_report.categories[static_cast<std::size_t>(index)];
            if (wasRunning && result.state != HealthState::Done && result.state != HealthState::Partial)
            {
                result.state = HealthState::Canceled;
            }
        }
        m_runningLight = false;
        m_runningDeep = false;
        finishProgressTask(false, true);
        refreshPresentation();
    }

    void HomeHealthPanel::finishProgressTask(const bool success, const bool canceled)
    {
        // 手动体检的任务卡片在这里显式结束：成功、失败或取消。
        if (m_progressTaskId == 0)
        {
            return;
        }
        kProgressState state = kProgressState::Failure;
        QString stepText = panelText(QStringLiteral("检查失败"));
        if (canceled)
        {
            state = kProgressState::Canceled;
            stepText = panelText(QStringLiteral("已取消"));
        }
        else if (success)
        {
            state = kProgressState::Success;
            stepText = panelText(QStringLiteral("检查完成"));
        }
        kPro.finish(m_progressTaskId, state, stepText.toStdString());
        m_progressTaskId = 0;
    }

    void HomeHealthPanel::refreshPresentation()
    {
        // ---- 卡片：每张卡片取本类别结果，结论颜色取该类别发现中的最高等级 ----
        std::array<ks::ui::VerdictLevel, kHealthCategoryCount> maxLevels{};
        maxLevels.fill(ks::ui::VerdictLevel::Trusted);
        int dangerFindings = 0;
        for (const HealthFinding& finding : m_report.findings)
        {
            auto& level = maxLevels[static_cast<std::size_t>(CategoryIndex(finding.category))];
            if (ks::ui::VerdictSeverityRank(finding.level) > ks::ui::VerdictSeverityRank(level)) level = finding.level;
            if (finding.level == ks::ui::VerdictLevel::Danger) ++dangerFindings;
        }
        int attentionTotal = 0;
        int checkedCategories = 0;
        int uncheckedDeepCategories = 0;
        int objectTotal = 0;
        bool incomplete = false;
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            const HealthCategoryResult& result = m_report.categories[static_cast<std::size_t>(index)];
            const bool running = isLightCategoryIndex(index) ? m_runningLight : m_runningDeep;
            const CategoryPresentation presentation =
                PresentHealthCategory(result, maxLevels[static_cast<std::size_t>(index)], running);
            ks::ui::VerdictSummaryCard* card = m_cards[static_cast<std::size_t>(index)];
            if (card != nullptr)
            {
                card->setContent(presentation.level, presentation.headline, presentation.detail);
            }
            if (result.state == HealthState::Done || result.state == HealthState::Partial)
            {
                ++checkedCategories;
                attentionTotal += result.attention;
                objectTotal += result.total;
            }
            if (result.state == HealthState::Partial || result.state == HealthState::Failed
                || result.state == HealthState::Canceled)
            {
                incomplete = true;
            }
            if (!isLightCategoryIndex(index)
                && result.state != HealthState::Done && result.state != HealthState::Partial)
            {
                ++uncheckedDeepCategories;
            }
        }

        // ---- 结论行：结论在前，再写覆盖范围；不写“系统安全”类结论 ----
        const bool running = m_runningLight || m_runningDeep;
        QString conclusion;
        ks::ui::StatusRole conclusionRole = ks::ui::StatusRole::Idle;
        if (running)
        {
            conclusion = panelText(QStringLiteral("正在检查…"));
            conclusionRole = ks::ui::StatusRole::Info;
        }
        else if (!m_hasReport || checkedCategories == 0)
        {
            conclusion = panelText(QStringLiteral("还没有检查结果"));
        }
        else if (attentionTotal > 0)
        {
            conclusion = panelText(QStringLiteral("发现 %1 项需要关注")).arg(attentionTotal);
            conclusionRole = dangerFindings > 0 ? ks::ui::StatusRole::Error : ks::ui::StatusRole::Warning;
        }
        else
        {
            conclusion = panelText(QStringLiteral("未发现异常"));
            conclusionRole = ks::ui::StatusRole::Success;
        }
        if (!running && checkedCategories > 0)
        {
            conclusion += QStringLiteral(" · ") + panelText(QStringLiteral("已检查 %1 类")).arg(checkedCategories);
            if (uncheckedDeepCategories > 0)
            {
                conclusion += QStringLiteral(" · ") + panelText(QStringLiteral("内核 %1 类未检查")).arg(uncheckedDeepCategories);
            }
        }
        m_conclusionLabel->setText(conclusion);
        ks::ui::ApplyStatusRole(m_conclusionLabel, conclusionRole);

        // ---- 驱动横幅：未加载时说明怎么开启；已加载时提示可以开始深度体检 ----
        if (!m_driverProbed)
        {
            m_driverBannerLabel->setText(panelText(QStringLiteral("深度体检需要 KswordARK 驱动。")));
            m_driverEnableButton->setVisible(true);
        }
        else if (m_driverKnownAvailable)
        {
            m_driverBannerLabel->setText(panelText(QStringLiteral("驱动已加载，可以开始深度体检。")));
            m_driverEnableButton->setVisible(false);
        }
        else
        {
            m_driverBannerLabel->setText(panelText(QStringLiteral("驱动未加载，内核检查无法进行。")));
            m_driverEnableButton->setVisible(true);
        }
        m_adminBanner->setVisible(m_hasReport && m_report.ranLight && !m_report.elevated);

        // ---- 按钮可用性：运行中禁用两个检查按钮，只允许取消 ----
        m_rerunButton->setEnabled(!running);
        m_deepButton->setEnabled(!running);
        m_cancelButton->setEnabled(running);

        // ---- 需要关注标题与摘要行 ----
        m_findingsTitleLabel->setText(panelText(QStringLiteral("需要关注（%1）")).arg(m_report.findings.size()));
        if (running)
        {
            m_summaryLine->setCollecting();
        }
        else if (!m_hasReport)
        {
            m_summaryLine->setIdleText(panelText(QStringLiteral("打开首页时会自动做一次常规检查。")));
        }
        else
        {
            int dangerCount = 0;
            int suspiciousCount = 0;
            int noticeCount = 0;
            for (const HealthFinding& finding : m_report.findings)
            {
                if (finding.level == ks::ui::VerdictLevel::Danger) ++dangerCount;
                else if (finding.level == ks::ui::VerdictLevel::Suspicious) ++suspiciousCount;
                else if (finding.level == ks::ui::VerdictLevel::Notice) ++noticeCount;
            }
            ks::ui::CollectionSummary summary;
            summary.total = objectTotal;
            summary.attention = attentionTotal;
            if (dangerCount > 0) summary.breakdown << panelText(QStringLiteral("高危 %1")).arg(dangerCount);
            if (suspiciousCount > 0) summary.breakdown << panelText(QStringLiteral("可疑 %1")).arg(suspiciousCount);
            if (noticeCount > 0) summary.breakdown << panelText(QStringLiteral("提示 %1")).arg(noticeCount);
            summary.sampledAt = m_report.finishedAt;
            summary.elapsedMs = m_report.elapsedMs;
            summary.partial = incomplete;
            if (incomplete)
            {
                summary.partialReason = panelText(QStringLiteral("部分类别没有查完"));
            }
            m_summaryLine->setSummary(summary);
        }
    }

    void HomeHealthPanel::activateCategory(const HealthCategory category)
    {
        // 卡片去向来自固定表；目标页不支持筛选时只跳转。
        const int index = CategoryIndex(category);
        if (index < 0 || index >= kHealthCategoryCount)
        {
            return;
        }
        const CategoryTarget& target = kCategoryTargets[index];
        emit navigationRequested(QString::fromLatin1(target.dockKey), QString::fromLatin1(target.pageId),
            QString::fromLatin1(target.filterId));
    }

    void HomeHealthPanel::activateFinding(const int row)
    {
        const HealthFinding* finding = m_findingsModel != nullptr ? m_findingsModel->findingAt(row) : nullptr;
        if (finding == nullptr)
        {
            return;
        }
        const HealthNavigationTarget target = finding->target;

        // 进程对象：先确认 PID 仍是采集时那个进程（创建时间一致），再打开进程详情。
        if (target.processId != 0 && target.processCreateTimeKnown)
        {
            std::uint64_t currentCreateTime = 0;
            const bool alive = ks::process::QueryProcessCreationTimeByPid(target.processId, &currentCreateTime);
            if (alive && currentCreateTime == target.processCreateTime100ns)
            {
                ks::ui::OpenProcessDetailByIdentity(target.processId, target.processCreateTime100ns);
                return;
            }
            // 身份不符：不交给 PID 复用后的新进程，改为打开进程列表并说明原因。
            QMessageBox::information(this, panelText(QStringLiteral("进程已变化")),
                panelText(QStringLiteral("该进程已退出或 PID 已被其它进程使用。将打开进程列表。")));
        }
        emit navigationRequested(target.dockKey, target.pageId, target.filterId);
    }

    void HomeHealthPanel::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event != nullptr && event->type() == QEvent::LanguageChange)
        {
            // 语言切换：静态文字与动态结论都按新语言重新生成，表格只刷新文字。
            refreshStaticTexts();
            refreshPresentation();
            if (m_findingsModel != nullptr) m_findingsModel->retranslate();
        }
    }
}
