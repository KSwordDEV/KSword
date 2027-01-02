#include "BehaviorRuleHitsPage.h"
#include "../Framework.h"
#include "ArchivedSampleAnalysis.h"
#include "BehaviorPresetReplay.h"
#include "BehaviorRuleHitsModel.h"
#include "BehaviorRuleText.h"
#include "BehaviorReportEntry.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/DetailLayoutHost.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ResultTableHost.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QComboBox>
#include <QDateTime>
#include <QDesktopServices>
#include <QEvent>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QAction>
#include <QLabel>
#include <QMenu>
#include <QPushButton>
#include <QShowEvent>
#include <QSignalBlocker>
#include <QSplitter>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>
#include <optional>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;
    using rule_hits::HitRow;
    using rule_hits::StatRow;

    // 可换行、可选中的纯文本标签。
    QLabel* WrappedLabel(QWidget* parent)
    {
        auto* label = new QLabel(parent); // 页面拥有的标签。
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        label->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        label->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
        return label;
    }

    // SampleLabel：采样在下拉框和状态里的写法：标题 · 创建时间（本地）。
    QString SampleLabel(const SampleSummary& sample)
    {
        const auto title = sample.title.isEmpty() ? sourceText(QStringLiteral("未命名采样")) : sample.title; // 标题。
        return sourceText(QStringLiteral("%1 · 创建于 %2")).arg(title, FiletimeLocalText(sample.createdUtc));
    }

    // SameSample：两个采样身份是否相同（项目、采样 ID 与描述散列）。
    bool SameSample(const SampleRequest& left, const SampleRequest& right)
    {
        return left.manifestPath == right.manifestPath && left.projectId == right.projectId &&
            left.sample.id == right.sample.id && left.sample.descriptionHash == right.sample.descriptionHash;
    }

    // “规则命中”页：上方选采样与分析，中间命中统计与明细，详情由共享详情布局管理。
    class BehaviorRuleHitsPage final : public QWidget
    {
    public:
        BehaviorRuleHitsPage(QWidget* parent, std::function<void(bool)> busyChanged,
            std::function<void(const QString&)> showRule);
        ~BehaviorRuleHitsPage() override;
        bool replaySample(const SampleRequest& sample); // 项目页提交的采样。
        void setLinks(BehaviorRulesPageLinks links); // 工作台入口。

    protected:
        void changeEvent(QEvent* event) override; // 语言切换时重绘文字和表格。
        void showEvent(QShowEvent* event) override; // 显示时刷新采样列表。

    private:
        void retranslate(); // 静态文字。
        void refreshSamples(); // 重新列出项目采样，保留当前选择。
        void refreshState(); // 按钮、状态行与导航。
        void analyze(); // 分析下拉框选中的采样。
        bool submitPresets(PresetReplayRequest request); // 提交后台分析。
        void browsePresets(int direction); // 翻到更早/较近/最新的记录页。
        void applyPresets(const PresetReplayRequest& request, const PresetReplayResult& result); // 发布回执。
        void rebuildTables(); // 用当前结果重建两张表。
        void showDetails(); // 按当前选择组装详情。
        ks::ui::FieldDocument reportDocument() const; // 分析概况。
        ks::ui::FieldDocument hitDocument(const HitRow& row) const; // 一条记录的详情。
        ks::ui::FieldDocument statDocument(const StatRow& row) const; // 一条统计的详情。
        const HitRow* currentHit() const; // 明细表当前行。
        const StatRow* currentStat() const; // 统计表当前行。
        QList<BehaviorRuleRef> selectedBehaviors() const; // 当前选择涉及的行为命中。
        void openRecord(); // 打开采样记录并定位。
        void showRuleInManager(); // 在规则管理中查看。
        void openOriginalUrl(); // 查看原规则。
        QString statusText(ks::ui::StatusRole* role) const; // 状态行文字及语气。
        QString summaryText() const; // 结果身份行。

        std::function<void(bool)> m_busyChanged; // 通知工作台。
        std::function<void(const QString&)> m_showRule; // 切到规则管理并选中规则。
        BehaviorRulesPageLinks m_links; // 工作台入口。
        ks::ui::AsyncOperation* m_worker = nullptr; // 唯一分析任务。
        QLabel* m_sampleLabel = nullptr; // “采样”标签。
        QComboBox* m_sample = nullptr; // 项目采样下拉框。
        QPushButton* m_analyze = nullptr; // 用规则分析采样（主动作）。
        QPushButton* m_earlier = nullptr; // 更早的记录（图标）。
        QPushButton* m_later = nullptr; // 较近的记录（图标）。
        QPushButton* m_latest = nullptr; // 回到最新。
        ks::ui::InlineProgressStrip* m_progress = nullptr; // 页内进度与取消。
        QLabel* m_status = nullptr; // 状态行。
        QPushButton* m_retry = nullptr; // 重试。
        QPushButton* m_openManager = nullptr; // 打开规则管理。
        QLabel* m_summary = nullptr; // 结果身份行。
        QLabel* m_empty = nullptr; // 空态说明。
        QWidget* m_resultArea = nullptr; // 动作行 + 表格 + 详情。
        QPushButton* m_openRecord = nullptr; // 打开采样记录。
        QPushButton* m_showRuleButton = nullptr; // 在规则管理中查看。
        QPushButton* m_openUrl = nullptr; // 查看原规则。
        QPushButton* m_showAll = nullptr; // 显示全部记录。
        QPushButton* m_exportReport = nullptr; // 把当前结果对应的采样导出为报告。
        ks::ui::TableActionTableView* m_statsTable = nullptr; // 命中统计。
        ks::ui::TableActionTableView* m_hitsTable = nullptr; // 命中明细。
        rule_hits::StatsModel* m_statsModel = nullptr; // 统计模型。
        rule_hits::HitsModel* m_hitsModel = nullptr; // 明细模型。
        ks::ui::StructuredFieldView* m_fields = nullptr; // 详情。
        ks::ui::DetailLayoutHost* m_details = nullptr; // 共享详情布局。
        QList<SampleRequest> m_samples; // 下拉框对应的采样。
        std::optional<PresetReplayResult> m_result; // 最近成功的结果。
        std::optional<PresetReplayResult> m_issue; // 最近失败或范围缩小的回执（只含诊断）。
        PresetReplayRequest m_request; // 进行中或最近一次请求。
        PresetReplayRequest m_publishedRequest; // 最近成功结果对应的请求。
        QList<SegmentRowWindow> m_history; // 成功翻页后的返回栈。
        QDateTime m_resultAt; // 结果时间。
        int m_filterStat = -1; // 筛选明细用的统计行，-1 表示显示全部。
        bool m_canceled = false; // 最近一次分析被取消。
        bool m_workerFailed = false; // 后台异常。
        bool m_updating = false; // 重建表格期间屏蔽选择回调。
    };

    // 构造：工具行 → 进度 → 状态 → 结果区（动作行、统计|明细、详情）。
    BehaviorRuleHitsPage::BehaviorRuleHitsPage(QWidget* parent, std::function<void(bool)> busyChanged,
        std::function<void(const QString&)> showRule)
        : QWidget(parent), m_busyChanged(std::move(busyChanged)), m_showRule(std::move(showRule))
    {
        setObjectName(QStringLiteral("ks_behavior_rule_hits"));
        auto* root = new QVBoxLayout(this); // 页签框架负责外边距。
        root->setContentsMargins(0, 0, 0, 0);
        root->setSpacing(6);

        // 1) 工具行：选采样、分析、翻页。
        auto* tools = new QHBoxLayout(); // 公共操作行。
        m_sampleLabel = new QLabel(this);
        m_sample = new QComboBox(this);
        m_sample->setObjectName(QStringLiteral("ks_behavior_rule_hits_sample"));
        m_sample->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        m_sample->setMinimumContentsLength(24);
        m_analyze = new QPushButton(this);
        m_analyze->setObjectName(QStringLiteral("ks_behavior_rule_hits_analyze"));
        ks::ui::ApplyFlatButtonTheme(m_analyze, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        m_earlier = new QPushButton(this);
        m_later = new QPushButton(this);
        m_latest = new QPushButton(this);
        KswordTheme::ApplyStandardIconButtonMetrics(m_earlier);
        KswordTheme::ApplyStandardIconButtonMetrics(m_later);
        ks::ui::SetThemeButtonIcon(m_earlier, QIcon(QStringLiteral(":/Icon/file_nav_back.svg")));
        ks::ui::SetThemeButtonIcon(m_later, QIcon(QStringLiteral(":/Icon/file_nav_forward.svg")));
        tools->addWidget(m_sampleLabel);
        tools->addWidget(m_sample, 1);
        tools->addWidget(m_analyze);
        tools->addSpacing(8);
        tools->addWidget(m_earlier);
        tools->addWidget(m_later);
        tools->addWidget(m_latest);
        ks::ui::NormalizeToolbarRow(tools);
        root->addLayout(tools);

        // 2) 页内进度（可取消）与状态行（失败时带重试/打开规则管理）。
        m_progress = new ks::ui::InlineProgressStrip(this);
        m_progress->setCancelHandler([this]()
        {
            m_canceled = true;
            m_worker->cancel();
        });
        root->addWidget(m_progress);
        auto* statusRow = new QHBoxLayout(); // 状态与恢复入口。
        m_status = WrappedLabel(this);
        m_retry = new QPushButton(this);
        m_openManager = new QPushButton(this);
        statusRow->addWidget(m_status, 1);
        statusRow->addWidget(m_retry);
        statusRow->addWidget(m_openManager);
        ks::ui::NormalizeToolbarRow(statusRow);
        root->addLayout(statusRow);
        m_summary = WrappedLabel(this);
        root->addWidget(m_summary);

        // 3) 空态说明：第一次结果之前显示。
        m_empty = WrappedLabel(this);
        m_empty->setAlignment(Qt::AlignCenter);
        m_empty->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Expanding);
        ks::ui::StyleParameterSecondaryText(m_empty);
        root->addWidget(m_empty, 1);

        // 4) 结果区：动作行 + [统计 | 明细] + 详情。
        m_resultArea = new QWidget(this);
        auto* resultLayout = new QVBoxLayout(m_resultArea); // 结果区布局。
        resultLayout->setContentsMargins(0, 0, 0, 0);
        resultLayout->setSpacing(6);
        auto* actions = new QHBoxLayout(); // 作用于当前选择的动作。
        m_openRecord = new QPushButton(m_resultArea);
        m_showRuleButton = new QPushButton(m_resultArea);
        m_openUrl = new QPushButton(m_resultArea);
        m_showAll = new QPushButton(m_resultArea);
        // 导出报告：对当前结果对应的采样做完整导出（API、ETW、网络都包含，不复用本页只含 API 的结果）。
        m_exportReport = report::CreateReportExportButton(m_resultArea, [this]()
        {
            return report::ReportTargetForSample(m_result ? m_publishedRequest.sample : std::nullopt, QString(),
                sourceText(QStringLiteral("先分析一个项目里的采样")));
        }, report::ReportStripAfter(this, m_progress));
        m_exportReport->setObjectName(QStringLiteral("ks_behavior_rule_hits_export_report"));
        actions->addWidget(m_openRecord);
        actions->addWidget(m_showRuleButton);
        actions->addWidget(m_openUrl);
        actions->addWidget(m_exportReport);
        actions->addStretch(1);
        actions->addWidget(m_showAll);
        ks::ui::NormalizeToolbarRow(actions);
        resultLayout->addLayout(actions);
        auto* splitter = new QSplitter(m_resultArea); // 交给共享详情布局的外层分隔器。
        auto* tables = new QSplitter(Qt::Horizontal, splitter); // 统计在左、明细在右。
        m_statsTable = new ks::ui::TableActionTableView(tables);
        m_statsTable->setObjectName(QStringLiteral("ks_behavior_rule_hits_stats"));
        m_statsModel = new rule_hits::StatsModel(m_statsTable);
        m_statsTable->setModel(m_statsModel);
        m_hitsTable = new ks::ui::TableActionTableView(tables);
        m_hitsTable->setObjectName(QStringLiteral("ks_behavior_rule_hits_table"));
        m_hitsModel = new rule_hits::HitsModel(m_hitsTable);
        m_hitsTable->setModel(m_hitsModel);
        for (auto* table : {m_statsTable, m_hitsTable})
        {
            table->setSelectionBehavior(QAbstractItemView::SelectRows);
            table->setSelectionMode(QAbstractItemView::SingleSelection);
            table->setEditTriggers(QAbstractItemView::NoEditTriggers);
            table->verticalHeader()->hide();
            table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
            table->horizontalHeader()->setStretchLastSection(true);
        }
        m_statsTable->setColumnWidth(0, 240);
        m_hitsTable->setColumnWidth(0, 90);
        m_hitsTable->setColumnWidth(1, 200);
        m_hitsTable->setColumnWidth(2, 200);
        tables->addWidget(m_statsTable);
        tables->addWidget(m_hitsTable);
        tables->setStretchFactor(0, 2);
        tables->setStretchFactor(1, 3);
        m_fields = new ks::ui::StructuredFieldView(splitter);
        splitter->addWidget(tables);
        splitter->addWidget(m_fields);
        resultLayout->addWidget(splitter, 1);
        root->addWidget(m_resultArea, 1);
        // 统计表静态、不带操作条；明细表保留紧凑操作条（复制、导出）。
        ks::ui::ResultTableCapabilities statsCapabilities; // 统计表能力。
        statsCapabilities.actionBar = ks::ui::TableActionBarMode::None;
        statsCapabilities.headerClickSorting = false;
        ks::ui::ResultTableHost::ensure(m_statsTable)->bindModel(m_statsModel, {{0, QStringLiteral("rule")},
            {1, QStringLiteral("kind")}, {2, QStringLiteral("count")}}, statsCapabilities);
        ks::ui::ResultTableCapabilities hitsCapabilities; // 明细表能力。
        hitsCapabilities.actionBar = ks::ui::TableActionBarMode::Compact;
        hitsCapabilities.headerClickSorting = false;
        ks::ui::ResultTableHost::ensure(m_hitsTable)->bindModel(m_hitsModel, {{0, QStringLiteral("record")},
            {1, QStringLiteral("api")}, {2, QStringLiteral("category")}, {3, QStringLiteral("behaviors")}}, hitsCapabilities);
        m_details = ks::ui::DetailLayoutRegistry::registerStructuredHost(m_hitsTable, m_fields, this, splitter, tables, m_fields);
        // 自适应详情：条件满足时命中详情显示在主窗口右侧面板（标题“详情 · 规则命中”），否则仍在下方折叠。
        ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
            m_fields,
            QStringLiteral("monitor.behavior.rule_hits"),
            QStringLiteral("规则命中"));

        // 5) 信号：选择、双击、按钮与后台状态。
        m_worker = new ks::ui::AsyncOperation(this);
        m_worker->setStateChangedCallback([this]()
        {
            if (!m_worker->isBusy())
            {
                m_progress->finish();
            }
            refreshState();
            if (m_busyChanged)
            {
                m_busyChanged(m_worker->isBusy());
            }
        });
        connect(m_statsTable->selectionModel(), &QItemSelectionModel::currentChanged, this, [this]()
        {
            if (m_updating)
            {
                return;
            }
            // 选中统计行：明细只显示命中这条规则的记录。
            const auto* stat = currentStat(); // 新统计行。
            const auto current = m_statsTable->currentIndex(); // 统计表当前项。
            m_filterStat = stat && current.isValid() ? current.row() : -1;
            m_updating = true;
            m_details->prepareDataRebuild();
            m_hitsModel->filter(stat);
            m_updating = false;
            showDetails();
        });
        connect(m_hitsTable->selectionModel(), &QItemSelectionModel::currentChanged, this, [this]()
        {
            if (!m_updating)
            {
                showDetails();
            }
        });
        connect(m_hitsTable, &QAbstractItemView::doubleClicked, this, [this]() { openRecord(); });
        connect(m_analyze, &QPushButton::clicked, this, [this]() { analyze(); });
        connect(m_retry, &QPushButton::clicked, this, [this]() { submitPresets(m_request); });
        connect(m_openManager, &QPushButton::clicked, this, [this]()
        {
            if (m_showRule)
            {
                m_showRule(QString());
            }
        });
        connect(m_earlier, &QPushButton::clicked, this, [this]() { browsePresets(-1); });
        connect(m_later, &QPushButton::clicked, this, [this]() { browsePresets(1); });
        connect(m_latest, &QPushButton::clicked, this, [this]() { browsePresets(0); });
        connect(m_openRecord, &QPushButton::clicked, this, [this]() { openRecord(); });
        connect(m_showRuleButton, &QPushButton::clicked, this, [this]() { showRuleInManager(); });
        connect(m_openUrl, &QPushButton::clicked, this, [this]() { openOriginalUrl(); });
        connect(m_showAll, &QPushButton::clicked, this, [this]()
        {
            m_statsTable->clearSelection();
            m_statsTable->setCurrentIndex(QModelIndex());
        });
        connect(m_sample, &QComboBox::currentIndexChanged, this, [this]() { refreshState(); });
        retranslate();
    }

    // 析构：先关闭异步投递。
    BehaviorRuleHitsPage::~BehaviorRuleHitsPage()
    {
        m_worker->close();
    }

    // 语言切换：重绘文字；规则名称随语言变化，表格按同一结果重建。
    void BehaviorRuleHitsPage::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event->type() == QEvent::LanguageChange && m_worker)
        {
            retranslate();
            rebuildTables();
        }
    }

    // 显示时刷新项目采样列表，项目变化后不必手动刷新。
    void BehaviorRuleHitsPage::showEvent(QShowEvent* event)
    {
        QWidget::showEvent(event);
        refreshSamples();
    }

    // 静态文字。
    void BehaviorRuleHitsPage::retranslate()
    {
        m_sampleLabel->setText(sourceText(QStringLiteral("采样")));
        m_analyze->setText(sourceText(QStringLiteral("用规则分析采样")));
        m_latest->setText(sourceText(QStringLiteral("回到最新")));
        m_earlier->setAccessibleName(sourceText(QStringLiteral("查看更早的记录")));
        m_later->setAccessibleName(sourceText(QStringLiteral("返回较近的记录")));
        m_retry->setText(sourceText(QStringLiteral("重试")));
        m_openManager->setText(sourceText(QStringLiteral("打开规则管理")));
        m_openManager->setToolTip(sourceText(QStringLiteral("切到规则管理检查规则文件")));
        m_openRecord->setText(sourceText(QStringLiteral("打开采样记录")));
        m_showRuleButton->setText(sourceText(QStringLiteral("在规则管理中查看")));
        m_openUrl->setText(sourceText(QStringLiteral("查看原规则")));
        m_showAll->setText(sourceText(QStringLiteral("显示全部记录")));
        m_showAll->setToolTip(sourceText(QStringLiteral("取消按规则筛选，显示本页全部记录")));
        m_empty->setText(sourceText(QStringLiteral("规则在监控时自动运行。在上方选择采样后点“用规则分析采样”，或在项目页选中采样后点“用规则分析”，命中结果显示在这里。")));
        m_progress->setCancelToolTip(sourceText(QStringLiteral("取消分析，保留上次结果")));
        m_statsModel->headings = {sourceText(QStringLiteral("规则")), sourceText(QStringLiteral("类型")),
            sourceText(QStringLiteral("次数"))};
        m_hitsModel->headings = {sourceText(QStringLiteral("记录号")), QStringLiteral("API"),
            sourceText(QStringLiteral("调用分类")), sourceText(QStringLiteral("行为命中"))};
        emit m_statsModel->headerDataChanged(Qt::Horizontal, 0, 2);
        emit m_hitsModel->headerDataChanged(Qt::Horizontal, 0, 3);
        refreshSamples();
        refreshState();
    }

    // 重新列出项目采样；保留原选择，项目里已没有的采样不再列出。
    void BehaviorRuleHitsPage::refreshSamples()
    {
        const auto previous = m_sample->currentIndex() >= 0 && m_sample->currentIndex() < m_samples.size()
            ? std::optional<SampleRequest>(m_samples.at(m_sample->currentIndex())) : std::nullopt; // 原选择。
        m_samples = m_links.listSamples ? m_links.listSamples() : QList<SampleRequest>{};
        const QSignalBlocker block(m_sample);
        m_sample->clear();
        int restore = -1; // 恢复的下标。
        for (qsizetype index = 0; index < m_samples.size(); ++index)
        {
            m_sample->addItem(SampleLabel(m_samples.at(index).sample));
            if (previous && SameSample(*previous, m_samples.at(index)))
            {
                restore = static_cast<int>(index);
            }
        }
        if (m_samples.isEmpty())
        {
            m_sample->addItem(m_links.listSamples ? sourceText(QStringLiteral("项目里还没有采样"))
                : sourceText(QStringLiteral("先在项目页打开项目")));
        }
        m_sample->setCurrentIndex(restore >= 0 ? restore : (m_samples.isEmpty() ? 0 : static_cast<int>(m_samples.size()) - 1));
        refreshState();
    }

    // 按钮可用性（禁用时写原因）、状态行和身份行。
    void BehaviorRuleHitsPage::refreshState()
    {
        const bool busy = m_worker->isBusy(); // 是否正在分析。
        const bool hasSample = !m_samples.isEmpty() && m_sample->currentIndex() >= 0 && m_sample->currentIndex() < m_samples.size(); // 选中了有效采样。
        const bool published = m_result.has_value(); // 是否有结果。
        const auto busyTip = sourceText(QStringLiteral("正在分析，请稍候")); // 统一提示。

        // 1) 工具行。
        m_sample->setEnabled(!busy && !m_samples.isEmpty());
        m_analyze->setEnabled(!busy && hasSample);
        m_analyze->setToolTip(busy ? busyTip : !m_links.listSamples ? sourceText(QStringLiteral("先在项目页打开项目"))
            : !hasSample ? sourceText(QStringLiteral("项目里还没有采样，先开始一次监控"))
            : sourceText(QStringLiteral("用当前规则分析所选采样，不修改采样")));
        m_earlier->setEnabled(!busy && published && m_result->earlierBefore.has_value());
        m_earlier->setToolTip(busy ? busyTip : !published ? sourceText(QStringLiteral("先分析一个采样"))
            : !m_result->earlierBefore ? sourceText(QStringLiteral("已经是最早的记录")) : m_earlier->accessibleName());
        m_later->setEnabled(!busy && published && !m_history.isEmpty());
        m_later->setToolTip(busy ? busyTip : m_history.isEmpty() ? sourceText(QStringLiteral("已经是最近查看的记录"))
            : m_later->accessibleName());
        m_latest->setEnabled(!busy && published);
        m_latest->setToolTip(busy ? busyTip : !published ? sourceText(QStringLiteral("先分析一个采样"))
            : sourceText(QStringLiteral("重新分析这个采样最新的记录")));

        // 2) 状态行与恢复入口。
        auto role = ks::ui::StatusRole::Info; // 状态语气。
        const auto status = busy ? QString() : statusText(&role); // 分析中由进度行显示。
        m_status->setVisible(!status.isEmpty());
        m_status->setText(status);
        ks::ui::ApplyStatusRole(m_status, role);
        const bool failed = !busy && (m_workerFailed || (m_issue && !m_issue->error.isEmpty())); // 最近一次失败。
        m_retry->setVisible(failed || (!busy && m_canceled));
        m_retry->setEnabled(m_request.sample.has_value() || !m_request.path.isEmpty());
        m_openManager->setVisible(!busy && m_issue && (!m_issue->configError.isEmpty() ||
            m_issue->error == QStringLiteral("archive-preset-invalid") ||
            m_issue->error == QStringLiteral("archive-projection-invalid")));

        // 3) 结果区：空态与结果二选一；身份行描述当前结果。
        m_empty->setVisible(!published);
        m_resultArea->setVisible(published);
        m_summary->setVisible(published);
        m_summary->setText(published ? summaryText() : QString());

        // 4) 作用于选择的动作。
        const auto* hit = currentHit(); // 当前记录。
        const auto behaviors = selectedBehaviors(); // 当前选择的行为命中。
        const bool canOpen = hit && m_links.openSample && m_publishedRequest.sample.has_value(); // 能否打开记录。
        m_openRecord->setEnabled(canOpen);
        m_openRecord->setToolTip(!hit ? sourceText(QStringLiteral("先在明细表中选择一条记录"))
            : !m_links.openSample ? sourceText(QStringLiteral("此处无法跳转到采样记录，可在项目页打开采样"))
            : sourceText(QStringLiteral("在“监控与事件”中打开这条记录，也可双击明细行")));
        const bool canShowRule = currentStat() || (hit && (!behaviors.isEmpty() || !hit->categoryRuleId.isEmpty())); // 能否定位规则。
        m_showRuleButton->setEnabled(canShowRule && static_cast<bool>(m_showRule));
        m_showRuleButton->setToolTip(canShowRule ? sourceText(QStringLiteral("切到规则管理并选中这条规则"))
            : sourceText(QStringLiteral("先选择一条统计或记录")));
        const bool hasUrl = std::any_of(behaviors.cbegin(), behaviors.cend(),
            [](const BehaviorRuleRef& ref) { return !ref.url.isEmpty(); }); // 是否有原规则链接。
        m_openUrl->setEnabled(hasUrl);
        m_openUrl->setToolTip(hasUrl ? sourceText(QStringLiteral("用浏览器打开原作者发布的规则页面"))
            : sourceText(QStringLiteral("所选规则不是来源规则，没有原规则页面")));
        m_showAll->setVisible(m_filterStat >= 0);
        report::RefreshReportExportButton(m_exportReport);
    }

    // 分析下拉框选中的采样。
    void BehaviorRuleHitsPage::analyze()
    {
        const int index = m_sample->currentIndex(); // 选中项。
        if (index < 0 || index >= m_samples.size())
        {
            return;
        }
        const auto& sample = m_samples.at(index); // 冻结的采样身份。
        submitPresets({sample.manifestPath, sample, {}, std::nullopt});
    }

    // 项目页提交的采样：同步下拉框选择后分析。
    bool BehaviorRuleHitsPage::replaySample(const SampleRequest& sample)
    {
        refreshSamples();
        for (qsizetype index = 0; index < m_samples.size(); ++index)
        {
            if (SameSample(m_samples.at(index), sample))
            {
                const QSignalBlocker block(m_sample);
                m_sample->setCurrentIndex(static_cast<int>(index));
            }
        }
        return submitPresets({sample.manifestPath, sample, {}, std::nullopt});
    }

    // 设置工作台入口并刷新采样列表。
    void BehaviorRuleHitsPage::setLinks(BehaviorRulesPageLinks links)
    {
        m_links = std::move(links);
        refreshSamples();
    }

    // 提交后台分析：工作线程只访问冻结请求与取消令牌；进度行可取消。
    bool BehaviorRuleHitsPage::submitPresets(PresetReplayRequest request)
    {
        if (m_worker->isBusy() || (!request.sample && request.path.isEmpty()))
        {
            return false;
        }
        m_request = request;
        m_issue.reset();
        m_canceled = false;
        m_workerFailed = false;
        const auto label = request.sample ? SampleLabel(request.sample->sample) : request.path; // 进度文字中的采样。
        const auto accepted = m_worker->submit<PresetReplayRequest, PresetReplayResult>(request,
            [](const PresetReplayRequest& input, const ks::ui::AsyncOperationToken& token)
            {
                return ReadBehaviorPresets(input, [&token]() { return token.isCanceled(); });
            },
            [this, request](const PresetReplayResult& result, std::uint64_t)
            {
                applyPresets(request, result);
                return true;
            },
            [this](std::exception_ptr) { m_workerFailed = true; }) != 0; // 是否受理。
        if (accepted)
        {
            m_progress->start(sourceText(QStringLiteral("正在用规则分析：%1")).arg(label));
        }
        refreshState();
        return accepted;
    }

    // 翻页：只读取已发布结果所属的采样，不使用当前下拉框选择。
    void BehaviorRuleHitsPage::browsePresets(int direction)
    {
        if (m_worker->isBusy() || !m_result)
        {
            return;
        }
        auto request = m_publishedRequest; // 结果来源。
        auto history = m_history; // 候选返回栈，成功后才保存。
        if (direction < 0)
        {
            if (!m_result->earlierBefore)
            {
                return;
            }
            history.append(m_result->window);
            request.window = m_result->window;
            request.window.before[Ksword::BehaviorAnalysis::ProjectEvidenceLane::Primary] = *m_result->earlierBefore;
        }
        else if (direction > 0)
        {
            if (history.isEmpty())
            {
                return;
            }
            request.window = history.takeLast();
        }
        else
        {
            request.window = {};
            history.clear();
        }
        request.navigation = std::move(history);
        submitPresets(std::move(request));
    }

    // 发布回执：失败、范围缩小、换了来源的翻页都保留旧结果，只更新状态。
    void BehaviorRuleHitsPage::applyPresets(const PresetReplayRequest& request, const PresetReplayResult& result)
    {
        const bool sameSample = request.sample && m_result && m_publishedRequest.sample &&
            SameSample(*m_publishedRequest.sample, *request.sample) &&
            m_result->projectId == result.projectId && m_result->sampleId == result.sampleId; // 同一采样重读。
        const bool shorterPrefix = sameSample && result.firstUnverifiedSegment &&
            (!m_result->firstUnverifiedSegment || result.verifiedSegments < m_result->verifiedSegments ||
                result.report.importedRows < m_result->report.importedRows); // 这次读到的范围更小。
        const bool wrongSource = request.navigation && result.error.isEmpty() && (!m_result ||
            m_result->projectId != result.projectId || m_result->sampleId != result.sampleId ||
            (request.sample && m_publishedRequest.sample && !SameSample(*m_publishedRequest.sample, *request.sample))); // 翻页换了来源。
        const bool failedNavigation = request.navigation && result.error.isEmpty() &&
            result.end != SegmentEnd::Complete && result.end != SegmentEnd::IncompleteSample &&
            result.end != SegmentEnd::PreviewLimit; // 坏段不能作为一次成功翻页。
        if (!result.error.isEmpty() || shorterPrefix || wrongSource || failedNavigation)
        {
            auto& issue = m_issue.emplace(); // 只保留诊断与范围。
            issue.error = wrongSource ? QStringLiteral("archive-wrong-sample") : result.error;
            if (failedNavigation && issue.error.isEmpty())
            {
                issue.error = QStringLiteral("archive-invalid-checkpoint");
            }
            issue.configError = result.configError;
            issue.end = result.end;
            issue.verifiedSegments = result.verifiedSegments;
            issue.firstUnverifiedSegment = result.firstUnverifiedSegment;
            refreshState();
            return;
        }
        m_result = result;
        m_publishedRequest = request;
        m_publishedRequest.navigation.reset();
        m_history = request.navigation.value_or(QList<SegmentRowWindow>{});
        m_resultAt = QDateTime::currentDateTime();
        rebuildTables();
    }

    // 用当前结果重建两张表；清除筛选与选择，详情显示分析概况。
    void BehaviorRuleHitsPage::rebuildTables()
    {
        if (!m_result)
        {
            refreshState();
            return;
        }
        m_updating = true;
        m_details->prepareDataRebuild();
        m_filterStat = -1;
        m_statsModel->publish(rule_hits::BuildStats(*m_result));
        m_hitsModel->publish(rule_hits::BuildHits(*m_result));
        m_updating = false;
        showDetails();
    }

    // 详情：选中记录 → 记录详情；选中统计 → 规则详情；都没有 → 分析概况。
    void BehaviorRuleHitsPage::showDetails()
    {
        if (const auto* hit = currentHit())
        {
            m_fields->setDocument(hitDocument(*hit), true);
        }
        else if (const auto* stat = currentStat())
        {
            m_fields->setDocument(statDocument(*stat), true);
        }
        else
        {
            m_fields->setDocument(m_result ? reportDocument() : ks::ui::FieldDocument{}, true);
        }
        refreshState();
    }

    // 明细表当前行。
    const HitRow* BehaviorRuleHitsPage::currentHit() const
    {
        const auto current = m_hitsTable->currentIndex(); // 当前项。
        const int index = current.isValid() ? current.data(Qt::UserRole).toInt() : -1; // all 下标。
        return index >= 0 && index < m_hitsModel->all.size() ? &m_hitsModel->all[index] : nullptr;
    }

    // 统计表当前行。
    const StatRow* BehaviorRuleHitsPage::currentStat() const
    {
        const auto current = m_statsTable->currentIndex(); // 当前项。
        const int index = current.isValid() ? current.data(Qt::UserRole).toInt() : -1; // 行下标。
        return index >= 0 && index < m_statsModel->rows.size() ? &m_statsModel->rows[index] : nullptr;
    }

    // 当前选择涉及的行为命中：选中记录取记录的命中，否则取统计行对应规则的一条命中。
    QList<BehaviorRuleRef> BehaviorRuleHitsPage::selectedBehaviors() const
    {
        if (const auto* hit = currentHit())
        {
            return hit->behaviors;
        }
        const auto* stat = currentStat(); // 当前统计行。
        if (!stat || stat->kind != rule_hits::StatKind::Behavior)
        {
            return {};
        }
        for (const auto& row : m_hitsModel->all)
        {
            for (const auto& behavior : row.behaviors)
            {
                if (behavior.ruleId == stat->ruleId)
                {
                    return {behavior};
                }
            }
        }
        return {};
    }

    // 打开采样记录：用记录的原坐标构造定位线索，交给工作台打开。
    void BehaviorRuleHitsPage::openRecord()
    {
        const auto* hit = currentHit(); // 当前记录。
        if (!hit || !m_links.openSample || !m_publishedRequest.sample || !m_result)
        {
            return;
        }
        SampleSensitiveClue clue; // 定位线索：API、段、记录号、源序号与来源类型。
        clue.api = hit->api;
        clue.segment = hit->segment;
        clue.sequence = hit->rawSequence;
        clue.sourceSequence = hit->sourceSequence;
        clue.archiveSource = m_result->archiveSource;
        if (!m_links.openSample(*m_publishedRequest.sample, &clue))
        {
            m_status->setVisible(true);
            m_status->setText(sourceText(QStringLiteral("“监控与事件”正忙，稍后再打开这条记录。")));
            ks::ui::ApplyStatusRole(m_status, ks::ui::StatusRole::Warning);
        }
    }

    // 在规则管理中查看：多条行为命中时弹菜单选择。
    void BehaviorRuleHitsPage::showRuleInManager()
    {
        if (!m_showRule)
        {
            return;
        }
        if (const auto* stat = currentStat(); stat && !currentHit())
        {
            m_showRule(stat->ruleId);
            return;
        }
        const auto* hit = currentHit(); // 当前记录。
        if (!hit)
        {
            return;
        }
        if (hit->behaviors.size() <= 1)
        {
            m_showRule(hit->behaviors.isEmpty() ? hit->categoryRuleId : hit->behaviors.first().ruleId);
            return;
        }
        QMenu menu(this); // 选择要查看的规则。
        menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        for (const auto& behavior : hit->behaviors)
        {
            const auto ruleId = behavior.ruleId; // 菜单项对应的规则。
            auto* action = menu.addAction(behavior.title); // 菜单项。
            connect(action, &QAction::triggered, this, [this, ruleId]() { m_showRule(ruleId); });
        }
        menu.exec(m_showRuleButton->mapToGlobal(QPoint(0, m_showRuleButton->height())));
    }

    // 查看原规则：只打开来源规则包里的 http(s) 链接；多条时弹菜单选择。
    void BehaviorRuleHitsPage::openOriginalUrl()
    {
        QList<BehaviorRuleRef> withUrl; // 有链接的命中。
        for (const auto& behavior : selectedBehaviors())
        {
            if (!behavior.url.isEmpty())
            {
                withUrl.append(behavior);
            }
        }
        if (withUrl.isEmpty())
        {
            return;
        }
        const auto open = [this](const QString& link)
        {
            const QUrl url(link); // 原规则页面。
            if (!url.isValid() || (url.scheme() != QStringLiteral("https") && url.scheme() != QStringLiteral("http")) ||
                !QDesktopServices::openUrl(url))
            {
                m_status->setVisible(true);
                m_status->setText(sourceText(QStringLiteral("无法打开浏览器。可在详情里复制原规则链接。")));
                ks::ui::ApplyStatusRole(m_status, ks::ui::StatusRole::Warning);
            }
        }; // 打开一个链接。
        if (withUrl.size() == 1)
        {
            open(withUrl.first().url);
            return;
        }
        QMenu menu(this); // 选择要打开的原规则。
        menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        for (const auto& behavior : withUrl)
        {
            const auto link = behavior.url; // 菜单项对应的链接。
            auto* action = menu.addAction(behavior.title); // 菜单项。
            connect(action, &QAction::triggered, this, [open, link]() { open(link); });
        }
        menu.exec(m_openUrl->mapToGlobal(QPoint(0, m_openUrl->height())));
    }

    // 状态行：失败写原因与怎么办；部分结果写范围；成功写结论。
    QString BehaviorRuleHitsPage::statusText(ks::ui::StatusRole* role) const
    {
        const auto sampleName = m_request.sample ? SampleLabel(m_request.sample->sample) : QString(); // 本次请求的采样。
        if (m_workerFailed)
        {
            *role = ks::ui::StatusRole::Error;
            return sourceText(QStringLiteral("分析时出错，上次结果保留。可点重试。"));
        }
        if (m_canceled)
        {
            *role = ks::ui::StatusRole::Warning;
            return sourceText(QStringLiteral("已取消分析，上次结果保留。"));
        }
        if (m_issue)
        {
            if (m_issue->error.isEmpty())
            {
                *role = ks::ui::StatusRole::Warning;
                return sourceText(QStringLiteral("这次读到的已保存数据比上次少，保留了上次的结果。%1")).arg(FormatPresetVerifiedPrefix(*m_issue));
            }
            *role = ks::ui::StatusRole::Error;
            const auto reason = PresetReplayErrorText(m_issue->error, m_issue->configError); // 原因与怎么办。
            return sampleName.isEmpty() ? reason : sourceText(QStringLiteral("采样 %1：%2")).arg(sampleName, reason);
        }
        if (!m_result)
        {
            *role = ks::ui::StatusRole::Idle;
            return {};
        }
        const auto hits = std::count_if(m_hitsModel->all.cbegin(), m_hitsModel->all.cend(),
            [](const HitRow& row) { return !row.behaviors.isEmpty(); }); // 命中行为规则的记录数。
        *role = m_result->firstUnverifiedSegment ? ks::ui::StatusRole::Warning : ks::ui::StatusRole::Success;
        auto text = sourceText(QStringLiteral("分析完成：本页 %1 条记录中有 %2 条命中行为规则。"))
            .arg(m_hitsModel->all.size()).arg(static_cast<qlonglong>(hits)); // 结论。
        if (m_result->firstUnverifiedSegment)
        {
            text += QLatin1Char(' ') + FormatPresetVerifiedPrefix(*m_result);
        }
        return text;
    }

    // 身份行：采样、分析时间、本页记录范围与规则是否与采集时相同。
    QString BehaviorRuleHitsPage::summaryText() const
    {
        const auto& result = *m_result; // 当前结果。
        const auto sampleName = m_publishedRequest.sample ? SampleLabel(m_publishedRequest.sample->sample) : result.sampleId; // 采样。
        QStringList lines; // 身份行各行。
        lines << sourceText(QStringLiteral("采样：%1 · 分析于 %2")).arg(sampleName,
            m_resultAt.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")));
        if (!m_hitsModel->all.isEmpty())
        {
            const auto [low, high] = std::minmax_element(m_hitsModel->all.cbegin(), m_hitsModel->all.cend(),
                [](const HitRow& left, const HitRow& right) { return left.rawSequence < right.rawSequence; }); // 记录号范围。
            lines << sourceText(QStringLiteral("本页显示第 %1–%2 条记录，采样共 %3 条 API 记录。"))
                .arg(low->rawSequence).arg(high->rawSequence).arg(result.report.importedRows);
        }
        else
        {
            lines << sourceText(QStringLiteral("本页没有可分析的 API 记录。"));
        }
        if (result.recordedRuleSourceSha256.isEmpty())
        {
            lines << sourceText(QStringLiteral("采集时没有记录规则版本，无法比较规则是否变化。"));
        }
        else if (result.recordedRuleSourceSha256 != result.ruleSourceSha256)
        {
            lines << sourceText(QStringLiteral("当前规则和采集时不同，结果可能和监控时看到的不一样。"));
        }
        if (result.disabledRuleCount > 0)
        {
            lines << sourceText(QStringLiteral("当前规则停用了 %1 条，停用的规则不会命中。")).arg(result.disabledRuleCount);
        }
        return lines.join(QLatin1Char('\n'));
    }

    // 分析概况：常用信息在前，身份与摘要收进折叠的技术信息。
    ks::ui::FieldDocument BehaviorRuleHitsPage::reportDocument() const
    {
        const auto& result = *m_result; // 当前结果。
        ks::ui::FieldDocument document; // 详情文档。
        document.title = sourceText(QStringLiteral("分析概况"));
        document.section(QStringLiteral("分析概况"))
            .field(QStringLiteral("采样"), m_publishedRequest.sample ? SampleLabel(m_publishedRequest.sample->sample) : result.sampleId)
            .field(QStringLiteral("分析时间"), m_resultAt.toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")))
            .field(QStringLiteral("本页记录数"), QString::number(m_hitsModel->all.size()))
            .field(QStringLiteral("采样 API 记录数"), QString::number(result.report.importedRows));
        if (result.sampleCreatedUtc)
        {
            document.field(QStringLiteral("采样创建时间"), FiletimeLocalText(*result.sampleCreatedUtc));
        }
        const auto consistency = result.recordedRuleSourceSha256.isEmpty() ? sourceText(QStringLiteral("采集时没有记录"))
            : result.recordedRuleSourceSha256 == result.ruleSourceSha256 ? sourceText(QStringLiteral("与采集时相同"))
            : sourceText(QStringLiteral("与采集时不同")); // 规则是否变化。
        document.field(QStringLiteral("当前规则"), consistency);
        if (result.disabledRuleCount > 0)
        {
            // 停用项原文：规则 ID 与“来源 X”逐项列出，条数包含来源规则包。
            QStringList parts = result.disabledRules; // 停用项。
            for (const auto& source : result.disabledSources)
            {
                parts << sourceText(QStringLiteral("来源 %1")).arg(source);
            }
            constexpr qsizetype kShownItems = 30; // 详情里最多逐项列出的停用项，其余只给总数。
            const auto listed = parts.size() > kShownItems
                ? parts.mid(0, kShownItems).join(QStringLiteral(", ")) + sourceText(QStringLiteral("……（共 %1 项）")).arg(parts.size())
                : parts.join(QStringLiteral(", ")); // 停用项文字。
            document.field(QStringLiteral("停用的规则"), sourceText(QStringLiteral("%1 条没有运行：%2"))
                .arg(result.disabledRuleCount).arg(listed));
        }
        document
            .field(QStringLiteral("判断范围"), sourceText(QStringLiteral("只根据记录到的 API 调用和返回值判断；目标身份、调用效果和采集是否完整需结合其它证据确认。")));
        document.section(QStringLiteral("技术信息"))
            .field(QStringLiteral("项目 ID"), result.projectId)
            .field(QStringLiteral("采样 ID"), result.sampleId)
            .field(QStringLiteral("采样数据范围"), PresetReplaySegmentText(result))
            .field(QStringLiteral("当前规则集"), result.presetSet)
            .field(QStringLiteral("当前规则 SHA-256"), result.ruleSourceSha256)
            .field(QStringLiteral("采集时规则集"), result.recordedRulePresetSet.isEmpty()
                ? sourceText(QStringLiteral("未记录")) : result.recordedRulePresetSet)
            .field(QStringLiteral("采集时规则 SHA-256"), result.recordedRuleSourceSha256.isEmpty()
                ? sourceText(QStringLiteral("未记录")) : result.recordedRuleSourceSha256);
        document.nodes.last().initiallyExpanded = false;
        return document;
    }

    // 一条记录：调用信息、行为命中（含来源署名），坐标放进技术信息。
    ks::ui::FieldDocument BehaviorRuleHitsPage::hitDocument(const HitRow& row) const
    {
        ks::ui::FieldDocument document; // 详情文档。
        document.title = sourceText(QStringLiteral("记录 %1")).arg(row.rawSequence);
        document.section(QStringLiteral("记录"))
            .field(QStringLiteral("记录号"), QString::number(row.rawSequence))
            .field(QStringLiteral("API"), row.api)
            .field(QStringLiteral("调用分类"), row.categoryLabel)
            .field(QStringLiteral("调用汇总"), row.groupLabel);
        if (row.behaviors.isEmpty())
        {
            document.field(QStringLiteral("行为命中"), sourceText(QStringLiteral("无")));
        }
        for (const auto& behavior : row.behaviors)
        {
            AppendBehaviorRuleRefFields(document, behavior);
        }
        const bool cooperative = m_result && m_result->archiveSource == Ksword::Evidence::ApiMonitorArchiveSource::CooperativePipe; // 来源类型。
        document.section(QStringLiteral("技术信息"))
            .field(QStringLiteral("采样数据段"), QString::number(row.segment))
            .field(cooperative ? QStringLiteral("合作流水号") : QStringLiteral("源行号"), QString::number(row.sourceSequence))
            .field(QStringLiteral("调用分类规则 ID"), row.categoryRuleId)
            .field(QStringLiteral("调用汇总规则 ID"), row.groupRuleId);
        document.nodes.last().initiallyExpanded = false;
        return document;
    }

    // 一条统计：规则名称、类型、次数；行为规则附来源署名。
    ks::ui::FieldDocument BehaviorRuleHitsPage::statDocument(const StatRow& row) const
    {
        ks::ui::FieldDocument document; // 详情文档。
        document.title = row.label;
        document.section(QStringLiteral("规则"))
            .field(QStringLiteral("名称"), row.label)
            .field(QStringLiteral("类型"), rule_hits::StatKindText(row.kind))
            .field(QStringLiteral("本页次数"), QString::number(row.count));
        const auto behaviors = selectedBehaviors(); // 该规则的一条命中，用于署名。
        if (!behaviors.isEmpty())
        {
            AppendBehaviorRuleRefFields(document, behaviors.first());
        }
        else
        {
            document.section(QStringLiteral("技术信息"))
                .field(QStringLiteral("规则 ID"), row.ruleId);
            document.nodes.last().initiallyExpanded = false;
        }
        return document;
    }
}

// 工厂：页面所有权交给 parent。
QWidget* CreateBehaviorRuleHitsPage(QWidget* parent, std::function<void(bool)> busyChanged,
    std::function<void(const QString&)> showRule)
{
    return new BehaviorRuleHitsPage(parent, std::move(busyChanged), std::move(showRule));
}

// 项目页提交的采样。
bool ReplaySampleOnHitsPage(QWidget* hitsPage, const SampleRequest& sample)
{
    auto* page = dynamic_cast<BehaviorRuleHitsPage*>(hitsPage); // 只接受本页类型。
    return page && page->replaySample(sample);
}

// 设置工作台入口。
void SetBehaviorRuleHitsLinks(QWidget* hitsPage, BehaviorRulesPageLinks links)
{
    if (auto* page = dynamic_cast<BehaviorRuleHitsPage*>(hitsPage))
    {
        page->setLinks(std::move(links));
    }
}
}
