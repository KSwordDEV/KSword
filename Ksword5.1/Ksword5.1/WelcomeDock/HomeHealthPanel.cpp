#include "HomeHealthPanel.h"

#include "HomeCheckRow.h"
#include "HomeHealthChecks.h"
#include "HomeHealthText.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/AsyncUiDispatcher.h"
#include "../UI/CollectionSummaryLine.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"
#include "../../../shared/evidence/ArkRiskScore.h"

#include <QEvent>
#include <QFrame>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QPushButton>
#include <QStringList>
#include <QTimer>
#include <QVBoxLayout>

#include <memory>
#include <utility>

namespace ks::home
{
    namespace
    {
        // kStreamDrainIntervalMs：逐类进度的界面合并刷新间隔，最多每 100ms 刷新一次行与结论。
        constexpr int kStreamDrainIntervalMs = 100;

        // panelText 作用：按当前语言翻译一条源文案（不用 tr，避免与 QObject::tr 同名）。
        QString panelText(const QString& sourceText)
        {
            return ks::i18n::sourceText(sourceText);
        }

        // CategoryTarget：行被点击时的去向（Dock 与页面）；筛选 id 由 categoryFilterId 按本类别结果决定。
        struct CategoryTarget
        {
            const char* dockKey;  // dockKey：Dock 布局键。
            const char* pageId;   // pageId：页面目录 id。
        };

        // kCategoryTargets：按 HealthCategory 顺序排列的去向表；列表页内选中一行可看到原因与建议。
        // 五个内核类别统一去 ARK 风险中心，由筛选 id 落到本类别的来源组，显示共享快照里最新的结果
        // （首页这次采集完整结束、之后没有新的采集时，就是同一批条目）；
        // 原来的专项页（隐藏进程/线程、钩子、回调、驱动完整性）可从风险中心行右键“转到来源页”到达。
        constexpr CategoryTarget kCategoryTargets[kHealthCategoryCount] = {
            {"process", "list"},
            {"process", "deep_detection"},
            {"startup", "startup.tab.overview"},
            {"driver", "kernel_modules"},
            {"kernel", "misc.vbs"},
            {"monitor", "ark-risk"},
            {"monitor", "ark-risk"},
            {"monitor", "ark-risk"},
            {"monitor", "ark-risk"},
            {"monitor", "ark-risk"}
        };

        // 目标页筛选 id：与进程列表/深度检测、启动项、内核模块、风险中心各页筛选标签登记的 id 一致（不是界面文字）。
        const QString kTargetFilterAll = QStringLiteral("all");                            // 全部。
        const QString kTargetFilterAttention = QStringLiteral("attention");                // 需关注（可疑或高危）。
        const QString kTargetFilterUnsigned = QStringLiteral("unsigned");                  // 进程：完全没有签名（提示）。
        const QString kTargetFilterUntrusted = QStringLiteral("untrusted");                // 进程：有签名但不可信（可疑）。
        const QString kTargetFilterInvalidSignature = QStringLiteral("invalid_signature"); // 内核模块：签名无效。
        const QString kTargetFilterUnverifiable = QStringLiteral("unverifiable");          // 内核模块：无法检查。

        // arkRiskGroupFilterId 作用：风险中心来源组的筛选 id（取自共享判定层，与风险中心分组标签登记一致）。
        // 入参 group：来源组；返回：筛选 id，如 cross_view、hooks。
        QString arkRiskGroupFilterId(const Ksword::Evidence::ArkRiskSourceGroup group)
        {
            return QString::fromLatin1(Ksword::Evidence::ArkRiskSourceGroupFilterId(group));
        }

        // categoryFilterId 作用：按本类别的结果选目标页的筛选标签，让落地标签的计数与行里写的数字一致。
        // 规则：
        // - 进程签名：有签名不可信的进程（需要关注）→ untrusted；只有完全没签名的进程（提示）→ unsigned；
        //   都没有 → all。进程页“需关注”还包含只在内核枚举出现的进程，这一行不统计它们，不落在那个标签上；
        // - 隐藏进程（快速）：总是 attention。进程“深度检测”页收到它时用首页同一组快速视图检测（没有检测在跑时），
        //   只列出缺席于某个视图的进程，与这一行同一规则、同一范围；
        // - 启动项：有需关注项 → attention（总览页“需关注”与这一行用同一判定、同一批条目）；没有 → all；
        //   只有无法检查或残留/注册表异常时改去“隐藏”分类页，见 activateCategory；
        // - 驱动签名：有签名无效的驱动 → invalid_signature；没有但有无法检查的驱动 → unverifiable；都没有 → all。
        //   内核模块页“需关注”还包含证据可疑的模块，这一行不统计它们；
        // - 五个内核类别：总是落到本类别的来源组（cross_view/hooks/callbacks/driver_integrity/memory）。
        //   分组标签与这一行按同一规则计数（不含来源状态行）；快照就是首页这一次采集时，
        //   条数等于“共 N 条记录”，其中可疑与高危条数等于这一行的高风险数；
        // - 其余类别的目标页没有判定筛选，返回空串，只跳转。
        // 入参 category：类别；result：本类别当前结果。返回：筛选 id，空串表示不筛选。
        QString categoryFilterId(const HealthCategory category, const HealthCategoryResult& result)
        {
            switch (category)
            {
            case HealthCategory::KernelCrossView:
                return arkRiskGroupFilterId(Ksword::Evidence::ArkRiskSourceGroup::CrossView);
            case HealthCategory::KernelHooks:
                return arkRiskGroupFilterId(Ksword::Evidence::ArkRiskSourceGroup::Hooks);
            case HealthCategory::KernelCallbacks:
                return arkRiskGroupFilterId(Ksword::Evidence::ArkRiskSourceGroup::Callbacks);
            case HealthCategory::DriverIntegrity:
                return arkRiskGroupFilterId(Ksword::Evidence::ArkRiskSourceGroup::DriverIntegrity);
            case HealthCategory::KernelMemory:
                return arkRiskGroupFilterId(Ksword::Evidence::ArkRiskSourceGroup::Memory);
            case HealthCategory::ProcessSignature:
                if (result.attention > 0)
                {
                    return kTargetFilterUntrusted;
                }
                if (result.notice > 0)
                {
                    return kTargetFilterUnsigned;
                }
                return kTargetFilterAll;
            case HealthCategory::HiddenProcessFast:
                return kTargetFilterAttention;
            case HealthCategory::Startup:
                if (result.attention > 0)
                {
                    return kTargetFilterAttention;
                }
                return kTargetFilterAll;
            case HealthCategory::DriverSignature:
                if (result.attention > 0)
                {
                    return kTargetFilterInvalidSignature;
                }
                if (result.unverifiable > 0)
                {
                    return kTargetFilterUnverifiable;
                }
                return kTargetFilterAll;
            default:
                return QString();
            }
        }

        // isIncompleteState 作用：类别是否“没查完”：结果不完整、检查失败或被取消。
        // “需要驱动”“驱动不支持”“未检查”不算没查完，它们在结论行里另算“内核 N 类未检查”。
        bool isIncompleteState(const HealthState state)
        {
            return state == HealthState::Partial
                || state == HealthState::Failed
                || state == HealthState::Canceled;
        }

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

        // 逐类结果与进度走独立的投递门禁；进度用 100ms 单次定时器合并刷新。
        m_streamDispatcher = std::make_shared<ks::ui::AsyncUiDispatcher>(this);
        m_progressTimer = new QTimer(this);
        m_progressTimer->setSingleShot(true);
        m_progressTimer->setInterval(kStreamDrainIntervalMs);
        connect(m_progressTimer, &QTimer::timeout, this, [this]() { drainStreamProgress(); });

        // 后台控制器：单在途 + 最新待办；状态变化时检查是否有被丢弃的运行需要收尾。
        m_operation = new ks::ui::AsyncOperation(this);
        m_operation->setStateChangedCallback([this]() {
            // 控制器空闲但运行仍未结束：说明请求被取消、结果被丢弃，apply/failure 都不会再来。
            // 排到下一轮事件循环再确认，避免在控制器自身回调栈内修改界面。
            QTimer::singleShot(0, this, [this]() {
                const bool busy = m_operation != nullptr && m_operation->isBusy();
                if (busy || !m_runActive)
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
        // 析构第一步关闭两道门禁：先关逐类投递，再关控制器，后台结果不再回投到已销毁的界面。
        if (m_streamDispatcher)
        {
            m_streamDispatcher->close();
        }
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
        // 稳定对象名：新手引导按名称定位这两个按钮与第一行检查。
        m_rerunButton->setObjectName(QStringLiteral("ksHomeHealthRerunButton"));
        KswordTheme::ApplyStandardIconButtonMetrics(m_rerunButton);
        ks::ui::ApplyFlatButtonTheme(m_rerunButton, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
        m_deepButton = new QPushButton(QIcon(QStringLiteral(":/Icon/disk_analyze.svg")), QString(), this);
        m_deepButton->setObjectName(QStringLiteral("ksHomeHealthDeepButton"));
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
        m_rows[static_cast<std::size_t>(CategoryIndex(HealthCategory::ProcessSignature))]->setObjectName(
            QStringLiteral("ksHomeCheckRowProcess"));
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
        // 风险中心行：打开风险中心并显示全部条目（含来源状态行），不沿用页内上次的筛选。
        connect(m_riskCenterRow, &HomeCheckRow::activated, this, [this]() {
            emit navigationRequested(QStringLiteral("monitor"), QStringLiteral("ark-risk"), kTargetFilterAll);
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

    bool HomeHealthPanel::isCategoryRunning(const int index) const
    {
        if (index < 0 || index >= kHealthCategoryCount)
        {
            return false;
        }
        return m_categoryRunning[static_cast<std::size_t>(index)];
    }

    bool HomeHealthPanel::anyDeepRunning() const
    {
        // 深度类别连续排在末尾，逐个检查运行标记。
        for (int index = CategoryIndex(HealthCategory::KernelCrossView); index < kHealthCategoryCount; ++index)
        {
            if (m_categoryRunning[static_cast<std::size_t>(index)])
            {
                return true;
            }
        }
        return false;
    }

    bool HomeHealthPanel::deepRowsShouldShow() const
    {
        // 驱动可用、正在跑深度检查，或任何一个深度类别已有结果（含失败/不支持）时展开五行。
        if (m_driverKnownAvailable || anyDeepRunning())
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
        int dangerFindings = 0;     // dangerFindings：高危发现数，结论行颜色与摘要分项用。
        int suspiciousFindings = 0; // suspiciousFindings：可疑发现数，摘要分项用。
        for (const HealthFinding& finding : m_report.findings)
        {
            const std::size_t findingSlot = static_cast<std::size_t>(CategoryIndex(finding.category)); // findingSlot：发现所属类别的下标。
            auto& level = maxLevels[findingSlot];
            if (ks::ui::VerdictSeverityRank(finding.level) > ks::ui::VerdictSeverityRank(level))
            {
                level = finding.level;
            }
            // 只有需要关注的发现（可疑、高危）进入分项计数，提示类发现另由各类别 notice 汇总；
            // 所属类别当前没有结论（例如后台异常后改标为失败）时不计入，分项与“需关注”总数一致。
            const HealthState findingCategoryState = m_report.categories[findingSlot].state; // findingCategoryState：所属类别当前状态。
            const bool findingCategoryHasConclusion = findingCategoryState == HealthState::Done
                || findingCategoryState == HealthState::Partial; // findingCategoryHasConclusion：所属类别是否显示结论。
            if (!ks::ui::IsAttentionVerdict(finding.level) || !findingCategoryHasConclusion)
            {
                continue;
            }
            if (finding.level == ks::ui::VerdictLevel::Danger)
            {
                ++dangerFindings;
            }
            else
            {
                ++suspiciousFindings;
            }
        }
        int attentionTotal = 0;
        int noticeTotal = 0;
        int checkedCategories = 0;
        int uncheckedDeepCategories = 0; // uncheckedDeepCategories：未检查的内核类别数（需要驱动、驱动不支持、未检查；五行收起时含已取消）。
        int objectTotal = 0;
        int runCategories = 0;          // runCategories：本次运行包含的类别数。
        int finishedRunCategories = 0;  // finishedRunCategories：本次运行中已结束的类别数。
        QStringList runningTitles;      // runningTitles：仍在检查的类别名，摘要行里列出。
        int incompleteCategories = 0;   // incompleteCategories：没查完的类别数（不完整、失败、取消），结论行写明。
        int failedCategories = 0;       // failedCategories：其中检查失败的类别数；一类结论都没有时摘要行据此写“采集失败”。
        int staleCategories = 0;        // staleCategories：仍显示被取消运行之前旧结果的类别数，结论行据此不显示绿色。
        QDateTime earliestSample;       // earliestSample：当前显示的各类结论里最早的采集时间（取自各类 sampledAt）。
        QDateTime latestSample;         // latestSample：当前显示的各类结论里最晚的采集时间。
        bool retainedSamples = false;   // retainedSamples：是否有结论来自最近一次运行之外（未包含或取消后保留），摘要行据此不显示单次用时。
        // showDeepRows：内核五行是否展开。收起时界面只有一行“需要驱动”，看不到各类的“已取消”，
        // 结论行的计数必须与界面上看得到的行一致，所以在统计前先取得。
        const bool showDeepRows = deepRowsShouldShow();
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            // 每行按自己的运行标记呈现：已结束的行显示结论，仍在检查的行显示进度。
            const HealthCategoryResult& result = m_report.categories[static_cast<std::size_t>(index)];
            const bool categoryRunning = isCategoryRunning(index);
            const HealthCategoryProgress* progress = m_categoryHasProgress[static_cast<std::size_t>(index)]
                ? &m_categoryProgress[static_cast<std::size_t>(index)]
                : nullptr;
            CategoryPresentation presentation = PresentHealthCategory(result,
                maxLevels[static_cast<std::size_t>(index)], categoryRunning, progress);
            // hasConclusion：本类别是否显示完整或不完整的结论（有采集时间可言）。
            const bool hasConclusion = result.state == HealthState::Done || result.state == HealthState::Partial;
            // 被取消的运行没有刷新这一类、仍显示以前的结论：计入旧结果，结论行据此不显示绿色。
            const bool staleResult = !categoryRunning && hasConclusion
                && m_categoryStale[static_cast<std::size_t>(index)];
            if (staleResult)
            {
                ++staleCategories;
            }
            // 每个显示结论的行在说明末尾写出采集时间；时间只取自结果的 sampledAt（唯一来源），
            // 取消后保留的旧结果与以前运行留下的结果因此都带着各自的旧时间，不会被当成本次结果。
            const QDateTime& sampledAt = result.sampledAt; // sampledAt：本类别结论的采集时间。
            if (!categoryRunning && hasConclusion && sampledAt.isValid())
            {
                if (!earliestSample.isValid() || sampledAt < earliestSample)
                {
                    earliestSample = sampledAt;
                }
                if (!latestSample.isValid() || sampledAt > latestSample)
                {
                    latestSample = sampledAt;
                }
                // 不在最近一次运行范围内、或取消后保留的旧结论：摘要行不能标注最近一次运行的用时。
                if (!m_categoryInRun[static_cast<std::size_t>(index)] || staleResult)
                {
                    retainedSamples = true;
                }
                const QString sampledText = panelText(QStringLiteral("采集于 %1"))
                    .arg(sampledAt.toLocalTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")));
                if (presentation.detail.isEmpty())
                {
                    presentation.detail = sampledText;
                }
                else
                {
                    presentation.detail += QStringLiteral(" · ") + sampledText;
                }
            }
            HomeCheckRow* row = m_rows[static_cast<std::size_t>(index)];
            if (row != nullptr)
            {
                row->setContent(presentation.level, presentation.headline, presentation.detail);
                if (presentation.showProgress)
                {
                    row->setProgress(presentation.progressDone, presentation.progressTotal,
                        presentation.progressStageIndex, presentation.progressStageCount);
                }
                else
                {
                    row->clearProgress();
                }
            }

            // 运行进度统计：本次运行包含的类别里有几类已经结束。
            if (m_runActive && m_categoryInRun[static_cast<std::size_t>(index)])
            {
                ++runCategories;
                if (categoryRunning)
                {
                    runningTitles << HealthCategoryTitle(static_cast<HealthCategory>(index));
                }
                else
                {
                    ++finishedRunCategories;
                }
            }
            if (hasConclusion)
            {
                ++checkedCategories;
                attentionTotal += result.attention;
                noticeTotal += result.notice;
                objectTotal += result.total;
            }
            // 没查完：结果不完整、失败或取消的类别都计入，结论行不能再显示成完整的干净结果。
            // 内核五行收起时（这时内核类别只可能是未检查、需要驱动或已取消），已取消的内核类别
            // 在界面上只表现为“需要驱动”那一行，改按“内核 N 类未检查”统计，与看到的行一致。
            const bool lightCategory = isLightCategoryIndex(index); // lightCategory：是否轻量类别（前五项）。
            const bool countsAsIncomplete =                         // countsAsIncomplete：本类别是否计入“有 N 类未查完”。
                isIncompleteState(result.state) && (lightCategory || showDeepRows);
            if (countsAsIncomplete)
            {
                ++incompleteCategories;
                if (result.state == HealthState::Failed)
                {
                    ++failedCategories;
                }
            }
            // 内核类别没有结果、也不属于“没查完”（需要驱动、驱动不支持、未检查）时计入“内核 N 类未检查”，
            // 已计入 incompleteCategories 的类别不重复统计。
            if (!lightCategory
                && result.state != HealthState::Done && result.state != HealthState::Partial
                && !countsAsIncomplete)
            {
                ++uncheckedDeepCategories;
            }
        }

        // ---- 结论行：可疑与高危在前，提示单独写；不写“系统安全”类结论 ----
        // 检查中写“正在检查… · 已完成 n/m 类”，已结束的类别已在各自行里显示结论。
        // 有类别没查完或仍是取消前的旧结果时：发现可疑项仍按严重度着色；没发现可疑项则改用中性提示色
        // （不显示绿色），并在结论后写明“上次检查已取消”“有 N 类未查完”。
        const bool running = m_runActive;
        // canceledRunLeftGaps：最近一次运行包含的类别里是否有没得到新结果的。
        // 取消到达时各类可能已全部送达结果，这时显示的就是完整的本次结果，不再写“已取消”“采集不完整”。
        bool canceledRunLeftGaps = false;
        for (int index = 0; index < kHealthCategoryCount; ++index)
        {
            const std::size_t slot = static_cast<std::size_t>(index); // slot：逐类数组下标。
            if (m_categoryInRun[slot] && !m_categoryRefreshed[slot])
            {
                canceledRunLeftGaps = true;
                break;
            }
        }
        // lastRunCanceled：最近一次运行被用户取消且留下没查完的类别（保留旧结论或显示“已取消”）。
        const bool lastRunCanceled = !running && m_hasReport && m_report.canceled && canceledRunLeftGaps;
        QString conclusion;
        ks::ui::StatusRole conclusionRole = ks::ui::StatusRole::Idle;
        if (running)
        {
            conclusion = panelText(QStringLiteral("正在检查…"));
            if (runCategories > 0)
            {
                conclusion += QStringLiteral(" · ")
                    + panelText(QStringLiteral("已完成 %1/%2 类")).arg(finishedRunCategories).arg(runCategories);
            }
            conclusionRole = ks::ui::StatusRole::Info;
        }
        else if (!m_hasReport || checkedCategories == 0)
        {
            // 还没有任何类别得到结果；若是被取消或失败导致的，用提示色并在下面写明原因与几类没查完。
            conclusion = panelText(QStringLiteral("还没有检查结果"));
            if (m_hasReport && (incompleteCategories > 0 || lastRunCanceled))
            {
                conclusionRole = ks::ui::StatusRole::Info;
            }
        }
        else if (attentionTotal > 0)
        {
            conclusion = panelText(QStringLiteral("发现 %1 项可疑")).arg(attentionTotal);
            conclusionRole = dangerFindings > 0 ? ks::ui::StatusRole::Error : ks::ui::StatusRole::Warning;
        }
        else if (incompleteCategories > 0 || staleCategories > 0)
        {
            // 已查到的部分没有可疑项，但有类别没查完（含进程与驱动签名里有无法核验的对象）或仍是取消前的旧结果：
            // 只说“未发现”，不用绿色表示全部通过；紧跟的“有 N 类未查完”“上次检查已取消”写明不完整的原因。
            conclusion = panelText(QStringLiteral("未发现可疑项"));
            conclusionRole = ks::ui::StatusRole::Info;
        }
        else
        {
            conclusion = panelText(QStringLiteral("未发现可疑项"));
            conclusionRole = ks::ui::StatusRole::Success;
        }
        // 最近一次运行被取消：紧跟结论写明；保留的旧结论已在所在行写出采集时间。
        if (lastRunCanceled)
        {
            conclusion += QStringLiteral(" · ") + panelText(QStringLiteral("上次检查已取消"));
        }
        // 没查完的类别数紧跟结论，放在提示与覆盖范围之前，避免被当成完整结果。
        if (!running && m_hasReport && incompleteCategories > 0)
        {
            conclusion += QStringLiteral(" · ") + panelText(QStringLiteral("有 %1 类未查完")).arg(incompleteCategories);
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

        // ---- 内核检查：没有驱动时收成一行“需要驱动”，否则展开五行（showDeepRows 已在统计前取得） ----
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

        // ---- 采集摘要行：检查中列出仍在检查的类别 ----
        if (running)
        {
            m_summaryLine->setCollecting(runningTitles.join(HealthEnumerationSeparator()));
        }
        else if (!m_hasReport)
        {
            m_summaryLine->setIdleText(panelText(QStringLiteral("打开首页时会自动做一次常规检查。")));
        }
        else if (checkedCategories == 0 && failedCategories > 0 && !lastRunCanceled)
        {
            // 一类结论都没有、且有类别检查失败（不是被取消）：写“采集失败”和失败类数，不写“采集不完整”。
            m_summaryLine->setFailed(panelText(QStringLiteral("%1 类检查失败")).arg(failedCategories));
        }
        else
        {
            ks::ui::CollectionSummary summary;
            summary.total = objectTotal;
            summary.attention = attentionTotal;
            if (dangerFindings > 0) summary.breakdown << panelText(QStringLiteral("高危 %1")).arg(dangerFindings);
            if (suspiciousFindings > 0) summary.breakdown << panelText(QStringLiteral("可疑 %1")).arg(suspiciousFindings);
            if (noticeTotal > 0) summary.breakdown << panelText(QStringLiteral("提示 %1")).arg(noticeTotal);
            // 采集时间取自当前显示的各类结论（各类 sampledAt）：时间不一致时（多次体检合并、取消后保留旧结果）
            // 显示范围，一致时显示单个时间；没有任何结论时两者都无效，不显示。
            if (earliestSample != latestSample)
            {
                const QString format = QStringLiteral("yyyy-MM-dd HH:mm:ss"); // format：范围两端的日期时间格式。
                summary.breakdown << panelText(QStringLiteral("采集于 %1")).arg(
                    earliestSample.toLocalTime().toString(format) + QStringLiteral(" – ")
                    + latestSample.toLocalTime().toString(format));
            }
            else
            {
                summary.sampledAt = latestSample;
            }
            // 用时：只在显示的结论都来自最近一次运行时标注；被取消的运行 elapsedMs 保持 -1，不显示用时。
            if (!retainedSamples && latestSample.isValid())
            {
                summary.elapsedMs = m_report.elapsedMs;
            }
            summary.partial = incompleteCategories > 0 || lastRunCanceled;
            if (lastRunCanceled)
            {
                // 取消留下了没查完的类别：写明取消。
                summary.partialReason = panelText(QStringLiteral("上次检查已取消"));
            }
            else if (summary.partial)
            {
                summary.partialReason = panelText(QStringLiteral("部分类别没有查完"));
            }
            m_summaryLine->setSummary(summary);
        }
    }

    void HomeHealthPanel::activateCategory(const HealthCategory category)
    {
        // 去向来自固定表，筛选按本类别结果选择：落地标签的计数与行里写的数字一致，
        // 选中一行即可看到原因与建议。
        const int index = CategoryIndex(category);
        if (index < 0 || index >= kHealthCategoryCount)
        {
            return;
        }
        // 启动项没有可疑项、但有无法检查、计划任务残留或注册表异常时，改去“隐藏”分类页并显示全部：
        // “无法检查”的扫描状态行、权限受限的计划任务，以及提示类的计划任务残留与注册表异常都在那里，
        // 选中后说明条会写明原因与处理方法；“需关注”筛选下这些条目一条也看不到。
        // 只有无签名提示时不去那里（无签名条目分布在各分类），走默认的总览“全部”，与这一行“共 N 项”一致。
        const HealthCategoryResult& result = m_report.categories[static_cast<std::size_t>(index)];
        // startupHiddenTabItems：启动项结果里是否有集中显示在“隐藏”分类页的条目（只对启动项类别有意义）。
        const bool startupHiddenTabItems = result.unverifiable > 0
            || result.counters[StartupCounterResidue] > 0
            || result.counters[StartupCounterAnomaly] > 0;
        if (category == HealthCategory::Startup && result.attention == 0 && startupHiddenTabItems)
        {
            emit navigationRequested(QStringLiteral("startup"), QStringLiteral("startup.tab.hidden"), QStringLiteral("all"));
            return;
        }
        const CategoryTarget& target = kCategoryTargets[index];
        emit navigationRequested(QString::fromLatin1(target.dockKey), QString::fromLatin1(target.pageId),
            categoryFilterId(category, result));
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
