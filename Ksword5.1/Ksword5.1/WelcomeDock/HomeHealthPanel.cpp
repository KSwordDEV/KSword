#include "HomeHealthPanel.h"

#include "HomeCheckRow.h"
#include "HomeHealthChecks.h"
#include "HomeHealthText.h"

#include "../Framework.h"
#include "../Internationalization/LanguageManager.h"
#include "../MonitorDock/MonitorDock.h"
#include "../UI/AsyncOperation.h"
#include "../UI/CollectionSummaryLine.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QEvent>
#include <QFrame>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QPushButton>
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

        // CategoryTarget：行被点击时的去向。
        struct CategoryTarget
        {
            const char* dockKey;  // dockKey：Dock 布局键。
            const char* pageId;   // pageId：页面目录 id。
            const char* filterId; // filterId：筛选 id，空串表示不筛选。
        };

        // kCategoryTargets：按 HealthCategory 顺序排列的去向表；列表页内有逐行说明与处置按钮。
        constexpr CategoryTarget kCategoryTargets[kHealthCategoryCount] = {
            {"process", "list", "attention"},
            {"process", "deep_detection", ""},
            {"startup", "startup.tab.overview", "attention"},
            {"driver", "kernel_modules", "attention"},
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

        // createListPanel 作用：创建一块列表内容面（共享无描边面板），返回其纵向布局。
        QVBoxLayout* createListPanel(QWidget* parent, QWidget** panelOut)
        {
            auto* panel = new QFrame(parent);
            ks::ui::StylePrimaryContentPanel(panel, false);
            auto* layout = new QVBoxLayout(panel);
            layout->setContentsMargins(4, 2, 4, 2);
            layout->setSpacing(0);
            *panelOut = panel;
            return layout;
        }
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
        rootLayout->setSpacing(8);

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
        ks::ui::ApplyFlatButtonTheme(m_deepButton, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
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

        // ---- 结论行：一行结论 + 覆盖范围，颜色走全局语义状态色 ----
        m_conclusionLabel = new QLabel(this);
        m_conclusionLabel->setWordWrap(true);
        rootLayout->addWidget(m_conclusionLabel);

        // ---- 管理员提示：未提权时说明哪些检查受限 ----
        m_adminBanner = new QWidget(this);
        QHBoxLayout* adminLayout = new QHBoxLayout(m_adminBanner);
        adminLayout->setContentsMargins(0, 0, 0, 0);
        adminLayout->setSpacing(8);
        m_adminBannerLabel = new QLabel(m_adminBanner);
        m_adminBannerLabel->setWordWrap(true);
        ks::ui::ApplyStatusRole(m_adminBannerLabel, ks::ui::StatusRole::Warning);
        m_adminRestartButton = new QPushButton(m_adminBanner);
        ks::ui::ApplyFlatButtonTheme(m_adminRestartButton, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
        adminLayout->addWidget(m_adminBannerLabel);
        adminLayout->addWidget(m_adminRestartButton);
        adminLayout->addStretch(1);
        ks::ui::NormalizeToolbarRow(adminLayout);
        rootLayout->addWidget(m_adminBanner);
        m_adminBanner->setVisible(false);

        // createRow 作用：创建一行检查行并接好点击跳转。
        const auto createRow = [this](const int index, QWidget* parentWidget, QVBoxLayout* layout) {
            auto* row = new HomeCheckRow(parentWidget);
            m_rows[static_cast<std::size_t>(index)] = row;
            layout->addWidget(row);
            const HealthCategory category = static_cast<HealthCategory>(index);
            connect(row, &HomeCheckRow::activated, this, [this, category]() {
                activateCategory(category);
            });
        };

        // ---- 常规检查：五行 ----
        m_lightSectionLabel = new QLabel(this);
        ks::ui::ApplyStatusRole(m_lightSectionLabel, ks::ui::StatusRole::Idle);
        rootLayout->addWidget(m_lightSectionLabel);
        QWidget* lightPanel = nullptr;
        QVBoxLayout* lightLayout = createListPanel(this, &lightPanel);
        for (int index = 0; index < CategoryIndex(HealthCategory::KernelCrossView); ++index)
        {
            createRow(index, lightPanel, lightLayout);
        }
        m_rows[static_cast<std::size_t>(CategoryIndex(HealthCategory::KernelCrossView) - 1)]->setSeparatorVisible(false);
        rootLayout->addWidget(lightPanel);

        // ---- 内核检查：没有驱动时一行“需要驱动”，否则五行；末尾一行跳到 ARK 风险中心 ----
        m_deepSectionLabel = new QLabel(this);
        ks::ui::ApplyStatusRole(m_deepSectionLabel, ks::ui::StatusRole::Idle);
        rootLayout->addWidget(m_deepSectionLabel);
        QWidget* deepPanel = nullptr;
        QVBoxLayout* deepLayout = createListPanel(this, &deepPanel);
        m_driverRow = new HomeCheckRow(deepPanel);
        m_driverRow->setActionable(false);
        m_driverEnableButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_critical.svg")), QString(), m_driverRow);
        ks::ui::ApplyFlatButtonTheme(m_driverEnableButton, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
        ks::ui::NormalizeToolbarControl(m_driverEnableButton);
        m_driverRow->addTrailingWidget(m_driverEnableButton);
        deepLayout->addWidget(m_driverRow);
        m_deepRowsContainer = new QWidget(deepPanel);
        QVBoxLayout* deepRowsLayout = new QVBoxLayout(m_deepRowsContainer);
        deepRowsLayout->setContentsMargins(0, 0, 0, 0);
        deepRowsLayout->setSpacing(0);
        for (int index = CategoryIndex(HealthCategory::KernelCrossView); index < kHealthCategoryCount; ++index)
        {
            createRow(index, m_deepRowsContainer, deepRowsLayout);
        }
        deepLayout->addWidget(m_deepRowsContainer);
        m_riskCenterRow = new HomeCheckRow(deepPanel);
        m_riskCenterRow->setSeparatorVisible(false);
        deepLayout->addWidget(m_riskCenterRow);
        rootLayout->addWidget(deepPanel);

        // ---- 页底采集摘要 ----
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
        connect(m_riskCenterRow, &HomeCheckRow::activated, this, [this]() {
            emit navigationRequested(QStringLiteral("monitor"), QStringLiteral("ark-risk"), QString());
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
        m_deepSectionLabel->setText(panelText(QStringLiteral("内核检查")));
        m_driverRow->setTitle(panelText(QStringLiteral("内核检查")));
        m_riskCenterRow->setTitle(panelText(QStringLiteral("ARK 风险中心")));
        m_riskCenterRow->setContent(ks::ui::VerdictLevel::NotChecked, QString(),
            panelText(QStringLiteral("按评分查看全部内核风险条目")));
        m_riskCenterRow->setToolTip(panelText(QStringLiteral("打开监控 › ARK 风险中心")));
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            HomeCheckRow* row = m_rows[static_cast<std::size_t>(index)];
            if (row == nullptr) continue;
            row->setTitle(HealthCategoryTitle(static_cast<HealthCategory>(index)));
            row->setToolTip(panelText(QStringLiteral("打开对应列表，选中一行可查看原因和处理建议")));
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
        // 驱动已启动：内核检查展开为五行，仍等用户点“深度体检”才运行。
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
        // 每份报告都带有本次静默探测的驱动状态，内核检查行以最近一次为准。
        m_driverKnownAvailable = report.driverAvailable;
        m_driverProbed = true;

        m_runningLight = false;
        m_runningDeep = false;
        m_hasReport = true;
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

    bool HomeHealthPanel::deepRowsShouldShow() const
    {
        // 驱动可用、正在跑深度检查，或任何一个深度类别已有结果（含失败/不支持）时展开五行。
        if (m_driverKnownAvailable || m_runningDeep)
        {
            return true;
        }
        for (int index = CategoryIndex(HealthCategory::KernelCrossView); index < kHealthCategoryCount; ++index)
        {
            const HealthState state = m_report.categories[static_cast<std::size_t>(index)].state;
            if (state != HealthState::NotChecked && state != HealthState::NeedsDriver && state != HealthState::Canceled)
            {
                return true;
            }
        }
        return false;
    }

    void HomeHealthPanel::refreshPresentation()
    {
        // ---- 各行：每行取本类别结果，结论颜色取该类别发现中的最高等级 ----
        std::array<ks::ui::VerdictLevel, kHealthCategoryCount> maxLevels{};
        maxLevels.fill(ks::ui::VerdictLevel::Trusted);
        int dangerFindings = 0;
        int suspiciousFindings = 0;
        for (const HealthFinding& finding : m_report.findings)
        {
            auto& level = maxLevels[static_cast<std::size_t>(CategoryIndex(finding.category))];
            if (ks::ui::VerdictSeverityRank(finding.level) > ks::ui::VerdictSeverityRank(level)) level = finding.level;
            if (finding.level == ks::ui::VerdictLevel::Danger) ++dangerFindings;
            if (finding.level == ks::ui::VerdictLevel::Suspicious) ++suspiciousFindings;
        }
        int attentionTotal = 0;
        int noticeTotal = 0;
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
            HomeCheckRow* row = m_rows[static_cast<std::size_t>(index)];
            if (row != nullptr)
            {
                row->setContent(presentation.level, presentation.headline, presentation.detail);
            }
            if (result.state == HealthState::Done || result.state == HealthState::Partial)
            {
                ++checkedCategories;
                attentionTotal += result.attention;
                noticeTotal += result.notice;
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

        // ---- 结论行：可疑与高危在前，提示单独写；不写“系统安全”类结论 ----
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
            conclusion = panelText(QStringLiteral("发现 %1 项可疑")).arg(attentionTotal);
            conclusionRole = dangerFindings > 0 ? ks::ui::StatusRole::Error : ks::ui::StatusRole::Warning;
        }
        else
        {
            conclusion = panelText(QStringLiteral("未发现可疑项"));
            conclusionRole = ks::ui::StatusRole::Success;
        }
        if (!running && checkedCategories > 0)
        {
            if (noticeTotal > 0)
            {
                conclusion += QStringLiteral(" · ") + panelText(QStringLiteral("另有 %1 项提示")).arg(noticeTotal);
            }
            conclusion += QStringLiteral(" · ") + panelText(QStringLiteral("已检查 %1 类")).arg(checkedCategories);
            if (uncheckedDeepCategories > 0)
            {
                conclusion += QStringLiteral(" · ") + panelText(QStringLiteral("内核 %1 类未检查")).arg(uncheckedDeepCategories);
            }
        }
        m_conclusionLabel->setText(conclusion);
        ks::ui::ApplyStatusRole(m_conclusionLabel, conclusionRole);

        // ---- 内核检查：没有驱动时收成一行“需要驱动”，否则展开五行 ----
        const bool showDeepRows = deepRowsShouldShow();
        m_deepRowsContainer->setVisible(showDeepRows);
        m_driverRow->setVisible(!showDeepRows);
        m_driverRow->setContent(ks::ui::VerdictLevel::Unverifiable,
            panelText(QStringLiteral("需要驱动")),
            panelText(QStringLiteral("隐藏进程/线程、内核钩子、内核回调、驱动完整性、可疑内核内存")));
        m_adminBanner->setVisible(m_hasReport && m_report.ranLight && !m_report.elevated);

        // ---- 按钮可用性：运行中禁用两个检查按钮，只允许取消 ----
        m_rerunButton->setEnabled(!running);
        m_deepButton->setEnabled(!running);
        m_cancelButton->setEnabled(running);

        // ---- 采集摘要行 ----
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
            ks::ui::CollectionSummary summary;
            summary.total = objectTotal;
            summary.attention = attentionTotal;
            if (dangerFindings > 0) summary.breakdown << panelText(QStringLiteral("高危 %1")).arg(dangerFindings);
            if (suspiciousFindings > 0) summary.breakdown << panelText(QStringLiteral("可疑 %1")).arg(suspiciousFindings);
            if (noticeTotal > 0) summary.breakdown << panelText(QStringLiteral("提示 %1")).arg(noticeTotal);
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
        // 去向来自固定表：带筛选打开列表页，选中一行即可看到原因、建议与处置按钮。
        const int index = CategoryIndex(category);
        if (index < 0 || index >= kHealthCategoryCount)
        {
            return;
        }
        // 启动项检查不完整且没有可疑项时，改去“隐藏”分类页并显示全部：
        // “无法检查”的扫描状态行在那里，选中后说明条会写明是哪一类位置没查完、怎么重新扫描。
        const HealthCategoryResult& result = m_report.categories[static_cast<std::size_t>(index)];
        if (category == HealthCategory::Startup && result.attention == 0 && result.unverifiable > 0)
        {
            emit navigationRequested(QStringLiteral("startup"), QStringLiteral("startup.tab.hidden"), QStringLiteral("all"));
            return;
        }
        const CategoryTarget& target = kCategoryTargets[index];
        emit navigationRequested(QString::fromLatin1(target.dockKey), QString::fromLatin1(target.pageId),
            QString::fromLatin1(target.filterId));
    }

    void HomeHealthPanel::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event != nullptr && event->type() == QEvent::LanguageChange)
        {
            // 语言切换：静态文字与动态结论都按新语言重新生成。
            refreshStaticTexts();
            refreshPresentation();
        }
    }
}
