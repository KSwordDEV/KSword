#include "../Framework.h"
#include "NetworkTrafficPane.h"
#include "NetworkTrafficPacketModel.h"
#include "NetworkTrafficWorker.h"
#include "GroupControlPresentation.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectStorage.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/MainWindowNavigation.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ProcessSelector.h"
#include "../UI/ResultTableHost.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/TablePresentation.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QAction>
#include <QComboBox>
#include <QEvent>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QSplitter>
#include <QTabWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <limits>

namespace ks::behavior_analysis {
namespace project = Ksword::BehaviorAnalysis;
using ks::i18n::sourceText;

namespace {
// AddFormRow：表单加一行，标签与输入建立伙伴关系并绑定动态翻译。
void AddFormRow(QFormLayout* form, QWidget* owner, const QString& title, QWidget* field, QWidget* buddy = nullptr)
{
    auto* label = new QLabel(owner); // 行标签。
    label->setBuddy(buddy != nullptr ? buddy : field);
    ks::i18n::LanguageManager::instance().bindText(label, {}, title);
    form->addRow(label, field);
}
} // namespace

// 参数执行页复用 ParameterWorkspace；结果区为数据包表 + 报文详情，另一页签为采集摘要。
NetworkTrafficPane::NetworkTrafficPane(QWidget* parent) : QWidget(parent)
{
    auto& language = ks::i18n::LanguageManager::instance(); // 固定文案按共享语言机制热更新。
    setObjectName(QStringLiteral("behavior_analysis_network_traffic"));
    auto* root = new QVBoxLayout(this); // 页根留白由外层工作台负责，与同组页面一致。
    root->setContentsMargins(0, 0, 0, 0);
    auto* workspace = new ks::ui::ParameterWorkspace(this, 420); // 参数独立滚动，动作固定。
    root->addWidget(workspace);

    // 顶部一句话说明用途与前提。
    auto* hint = new QLabel(workspace);
    hint->setWordWrap(true);
    language.bindText(hint, {}, QStringLiteral("抓取一个进程的网络报文并保存到项目的某次采样，或查看已保存的网络数据。需要已有项目和采样（在“项目”页创建）。"));
    ks::ui::StyleParameterSecondaryText(hint);
    workspace->parameters()->addWidget(hint);

    // “保存位置”分区：项目 + 采样。
    auto* location = new QGroupBox(workspace);
    language.bindText(location, {}, QStringLiteral("保存位置"));
    auto* locationForm = new QFormLayout(location);
    ks::ui::StyleSecondaryForm(locationForm, 100);
    auto* projectRow = new QWidget(location); // 项目路径与选择按钮同一行。
    auto* projectLayout = new QHBoxLayout(projectRow);
    projectLayout->setContentsMargins(0, 0, 0, 0);
    projectLayout->setSpacing(8);
    m_project = new QLineEdit(projectRow);
    m_project->setObjectName(QStringLiteral("network_traffic_project"));
    m_browse = new QPushButton(projectRow);
    m_browse->setObjectName(QStringLiteral("network_traffic_browse"));
    KswordTheme::ApplyStandardIconButtonMetrics(m_browse);
    ks::ui::SetThemeButtonIcon(m_browse, QIcon(QStringLiteral(":/Icon/process_open_folder.svg")));
    language.bindToolTip(m_browse, {}, QStringLiteral("选择已有项目（project.ksaproj），然后读取它的采样列表。"));
    m_browse->setAccessibleName(sourceText(QStringLiteral("选择项目")));
    projectLayout->addWidget(m_project, 1);
    projectLayout->addWidget(m_browse);
    AddFormRow(locationForm, location, QStringLiteral("项目路径"), projectRow, m_project);
    m_sample = new QComboBox(location);
    m_sample->setObjectName(QStringLiteral("network_traffic_sample"));
    language.bindToolTip(m_sample, {}, QStringLiteral("报文保存到这次采样里，或从这次采样读取。"));
    AddFormRow(locationForm, location, QStringLiteral("采样"), m_sample);
    ks::ui::StyleParameterSection(location);
    workspace->parameters()->addWidget(location);

    // “监控参数”分区：目标进程、抓取方式、时长。
    auto* captureGroup = new QGroupBox(workspace);
    language.bindText(captureGroup, {}, QStringLiteral("监控参数"));
    auto* captureForm = new QFormLayout(captureGroup);
    ks::ui::StyleSecondaryForm(captureForm, 100);
    m_selector = new ks::ui::ProcessSelector(captureGroup);
    m_selector->setObjectName(QStringLiteral("network_traffic_process"));
    language.bindToolTip(m_selector->comboBox(), {}, QStringLiteral("从列表选择进程，或直接输入 PID；启动时间自动带出。"));
    AddFormRow(captureForm, captureGroup, QStringLiteral("目标进程"), m_selector, m_selector->comboBox());
    m_source = new QComboBox(captureGroup);
    m_source->setObjectName(QStringLiteral("network_traffic_source"));
    m_source->addItem({});
    m_source->addItem({});
    language.bindComboBoxItem(m_source, 0, {}, QStringLiteral("抓取原始报文"));
    language.bindComboBoxItem(m_source, 1, {}, QStringLiteral("读取防火墙记录"));
    language.bindToolTip(m_source, {}, QStringLiteral("抓取原始报文：从网卡抓包，看不到本机回环流量。读取防火墙记录：需要先开启防火墙（WFP）抓包。"));
    AddFormRow(captureForm, captureGroup, QStringLiteral("抓取方式"), m_source);
    m_duration = new QSpinBox(captureGroup);
    m_duration->setObjectName(QStringLiteral("network_traffic_duration"));
    m_duration->setRange(1, 60);
    m_duration->setValue(5);
    language.bindSuffix(m_duration, {}, QStringLiteral(" 秒"));
    AddFormRow(captureForm, captureGroup, QStringLiteral("监控时长"), m_duration);
    ks::ui::StyleParameterSection(captureGroup);
    workspace->parameters()->addWidget(captureGroup);

    // “读取参数”分区：数据段与记录序号；与监控参数分开。
    auto* readGroup = new QGroupBox(workspace);
    language.bindText(readGroup, {}, QStringLiteral("读取参数"));
    auto* readForm = new QFormLayout(readGroup);
    ks::ui::StyleSecondaryForm(readForm, 100);
    m_ordinal = new QSpinBox(readGroup);
    m_ordinal->setObjectName(QStringLiteral("network_traffic_ordinal"));
    m_ordinal->setRange(0, (std::numeric_limits<int>::max)());
    AddFormRow(readForm, readGroup, QStringLiteral("数据段"), m_ordinal);
    m_sequence = new QSpinBox(readGroup);
    m_sequence->setObjectName(QStringLiteral("network_traffic_sequence"));
    m_sequence->setRange(0, (std::numeric_limits<int>::max)());
    language.bindToolTip(m_sequence, {}, QStringLiteral("0 表示显示前 256 个报文（每个 64 字节）；填记录序号则读取该报文保存的全部字节。"));
    AddFormRow(readForm, readGroup, QStringLiteral("记录序号"), m_sequence);
    ks::ui::StyleParameterSection(readGroup);
    workspace->parameters()->addWidget(readGroup);
    workspace->parameters()->addStretch();

    // 固定动作区：开始监控（主动作）、读取已保存、停止。
    m_capture = new QPushButton(workspace);
    m_capture->setObjectName(QStringLiteral("network_traffic_capture"));
    language.bindText(m_capture, {}, QStringLiteral("开始监控"));
    ks::ui::ApplyFlatButtonTheme(m_capture, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
    m_read = new QPushButton(workspace);
    m_read->setObjectName(QStringLiteral("network_traffic_read"));
    language.bindText(m_read, {}, QStringLiteral("读取已保存"));
    m_cancel = new QPushButton(workspace);
    m_cancel->setObjectName(QStringLiteral("network_traffic_stop"));
    KswordTheme::ApplyStandardIconButtonMetrics(m_cancel);
    ks::ui::SetThemeButtonIcon(m_cancel, QIcon(QStringLiteral(":/Icon/process_stop.svg")));
    workspace->actions()->addWidget(m_capture);
    workspace->actions()->addWidget(m_read);
    workspace->actions()->addWidget(m_cancel);

    // 结果区：状态行、页内进度、数据包/摘要页签。
    m_status = new QLabel(workspace);
    m_status->setObjectName(QStringLiteral("network_traffic_status"));
    m_status->setWordWrap(true);
    m_status->setTextFormat(Qt::PlainText);
    workspace->results()->addWidget(m_status);
    m_progress = new ks::ui::InlineProgressStrip(workspace);
    m_progress->setCancelHandler([this]() { requestStop(); });
    workspace->results()->addWidget(m_progress);
    m_tabs = new QTabWidget(workspace);
    m_tabs->setObjectName(QStringLiteral("network_traffic_tabs"));

    // “数据包”页签：表格在上，选中报文的字段详情与十六进制预览在下。
    auto* packetSplitter = new QSplitter(Qt::Vertical, m_tabs);
    m_packets = new ks::ui::TableActionTableView(packetSplitter);
    m_packets->setObjectName(QStringLiteral("network_traffic_packets"));
    m_packetModel = new NetworkTrafficPacketModel(m_packets);
    m_packets->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_packets->setSelectionMode(QAbstractItemView::SingleSelection);
    m_packets->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_packets->setContextMenuPolicy(Qt::CustomContextMenu);
    m_packets->verticalHeader()->hide();
    language.bindToolTip(m_packets, {}, QStringLiteral("双击报文读取它保存的全部字节。"));
    ks::ui::ResultTableCapabilities capabilities; // 静态结果表：精简操作条，保留复制与导出。
    capabilities.actionBar = ks::ui::TableActionBarMode::Compact;
    capabilities.headerClickSorting = false;
    ks::ui::ResultTableHost::ensure(m_packets)->bindModel(m_packetModel, {{0, QStringLiteral("time")},
        {1, QStringLiteral("direction")}, {2, QStringLiteral("local")}, {3, QStringLiteral("remote")},
        {4, QStringLiteral("protocol")}, {5, QStringLiteral("length")}, {6, QStringLiteral("process")}}, capabilities);
    ks::ui::ApplyTablePresentation(m_packets);
    auto* detailSplitter = new QSplitter(Qt::Horizontal, packetSplitter);
    m_packetFields = new ks::ui::StructuredFieldView(detailSplitter);
    m_packetFields->setObjectName(QStringLiteral("network_traffic_packet_fields"));
    m_packetFields->setValueModelProjection();
    m_packetBytes = new CodeEditorWidget(detailSplitter);
    m_packetBytes->setObjectName(QStringLiteral("network_traffic_packet_bytes"));
    m_packetBytes->setReadOnly(true);
    m_packetBytes->setReadOnlyExportEnabled(true);
    detailSplitter->addWidget(m_packetFields);
    detailSplitter->addWidget(m_packetBytes);
    detailSplitter->setStretchFactor(0, 3);
    detailSplitter->setStretchFactor(1, 2);
    packetSplitter->addWidget(m_packets);
    packetSplitter->addWidget(detailSplitter);
    packetSplitter->setStretchFactor(0, 3);
    packetSplitter->setStretchFactor(1, 2);
    m_tabs->addTab(packetSplitter, QString());
    language.bindTab(m_tabs, packetSplitter, {}, QStringLiteral("数据包"));

    // “采集摘要”页签：项目、监控结果、数据段与目标进程。
    m_summary = new ks::ui::StructuredFieldView(m_tabs);
    m_summary->setObjectName(QStringLiteral("network_traffic_summary"));
    m_summary->setValueModelProjection();
    m_tabs->addTab(m_summary, QString());
    language.bindTab(m_tabs, m_summary, {}, QStringLiteral("采集摘要"));
    ks::ui::StylePageTabs(m_tabs);
    workspace->results()->addWidget(m_tabs, 1);

    // 共享首次布局前准备当前语言文字，按钮度量按真实标题计算。
    setStatus(QStringLiteral("尚未执行。选择项目和采样后，开始监控或读取已保存的数据。"), false);
    retranslate();
    ks::ui::NormalizeToolbarRow(workspace->actions());
    workspace->finish();

    // 后台任务：监控/读取为单事务；采样列表单独读取。
    m_worker = new ks::ui::AsyncOperation(this);
    m_worker->setStateChangedCallback([this]() { updateActions(); });
    m_sampleWorker = new ks::ui::AsyncOperation(this);
    m_progressTimer = new QTimer(this);
    m_progressTimer->setInterval(250);
    connect(m_progressTimer, &QTimer::timeout, this, [this]() { tickProgress(); });

    // 信号连接：参数修改只形成下一次请求，不改写已发布结果。
    connect(m_browse, &QPushButton::clicked, this, [this]() { chooseProject(); });
    connect(m_project, &QLineEdit::editingFinished, this, [this]() { loadSamples(); });
    connect(m_capture, &QPushButton::clicked, this, [this]() { execute(true); });
    connect(m_read, &QPushButton::clicked, this, [this]() { execute(false); });
    connect(m_cancel, &QPushButton::clicked, this, [this]() { requestStop(); });
    connect(m_packets->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this]() { showSelectedPacket(); });
    connect(m_packets, &QTableView::doubleClicked, this, [this](const QModelIndex& index) { readFullPacket(index.row()); });
    connect(m_packets, &QTableView::customContextMenuRequested, this, [this](const QPoint& position) {
        showPacketMenu(position);
    });
    updateActions();
}

// 页面销毁时先置取消位，再关闭回投门禁；后台仍持正式租约直至同步采集返回。
NetworkTrafficPane::~NetworkTrafficPane()
{
    if (m_cancelled) {
        m_cancelled->store(true);
    }
    m_worker->close();
    m_sampleWorker->close();
}

void NetworkTrafficPane::SetProject(const QString& manifestPath)
{
    m_project->setText(manifestPath.trimmed());
    loadSamples();
}

// 更新当前语言下的动态文字；固定文字由共享绑定处理。
void NetworkTrafficPane::retranslate()
{
    m_ordinal->setSpecialValueText(sourceText(QStringLiteral("最新")));
    m_sequence->setSpecialValueText(sourceText(QStringLiteral("前 256 个")));
    m_progress->setCancelToolTip(sourceText(QStringLiteral("停止监控并保存已抓到的报文")));
    if (m_packetModel) {
        m_packetModel->Relocalize();
    }
    // 状态行：临时状态按源文重译，结果状态按结果重算。
    if (!m_statusSource.isEmpty() || !m_lastView) {
        m_status->setText(sourceText(m_statusSource));
        ks::ui::ApplyStatusRole(m_status, m_statusWarning ? ks::ui::StatusRole::Warning : ks::ui::StatusRole::Info);
    } else {
        bool warning = false; // 结果是否有问题。
        m_status->setText(statusFromView(*m_lastView, &warning));
        ks::ui::ApplyStatusRole(m_status, warning ? ks::ui::StatusRole::Warning : ks::ui::StatusRole::Success);
    }
    updateActions();
}

void NetworkTrafficPane::setStatus(const QString& source, bool warning)
{
    m_statusSource = source;
    m_statusWarning = warning;
    m_status->setText(sourceText(source));
    ks::ui::ApplyStatusRole(m_status, warning ? ks::ui::StatusRole::Warning : ks::ui::StatusRole::Info);
}

void NetworkTrafficPane::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event->type() == QEvent::LanguageChange && m_tabs) {
        retranslate();
    }
}

// 选择项目清单只修改输入，然后读取采样列表；不改写上次结果的来源。
void NetworkTrafficPane::chooseProject()
{
    const auto path = QFileDialog::getOpenFileName(this, sourceText(QStringLiteral("选择项目")),
        m_project->text(), QStringLiteral("BehaviorAnalysis (project.ksaproj)"));
    if (!path.isEmpty()) {
        m_project->setText(path);
        loadSamples();
    }
}

// 后台读取采样列表；同一路径不重复读取，读取期间保留当前选择。
void NetworkTrafficPane::loadSamples()
{
    const QString path = m_project->text().trimmed(); // 点击或输入完成时的项目路径。
    if (path == m_samplesProject) {
        return;
    }
    m_samplesProject = path;
    if (path.isEmpty()) {
        m_sample->clear();
        m_sample->setPlaceholderText(sourceText(QStringLiteral("先选择项目")));
        updateActions();
        return;
    }
    m_sample->setPlaceholderText(sourceText(QStringLiteral("正在读取采样…")));
    m_sampleWorker->submit<std::wstring, NetworkSampleList>(path.toStdWString(),
        [](const std::wstring& projectPath, const ks::ui::AsyncOperationToken&) { return ReadNetworkSamples(projectPath); },
        [this, path](const NetworkSampleList& list, std::uint64_t) {
            if (path != m_samplesProject) {
                return true; // 读取期间项目又变了，丢弃旧结果。
            }
            const QString current = m_sample->currentData().toString(); // 重建前的选择。
            const QSignalBlocker blocker(m_sample);
            m_sample->clear();
            for (const auto& sample : list.samples) {
                const QString title = sample.title.trimmed().isEmpty() ? sourceText(QStringLiteral("未命名采样")) : sample.title; // 显示名。
                const QString created = FileTimeLocalText(sample.createdUtc); // 创建时间。
                m_sample->addItem(created.isEmpty() ? title : title + QStringLiteral(" · ") + created,
                    QString::fromStdString(sample.sampleId));
            }
            const int previous = m_sample->findData(current);
            m_sample->setCurrentIndex(previous >= 0 ? previous : (m_sample->count() > 0 ? 0 : -1));
            if (!list.status) {
                m_sample->setPlaceholderText(sourceText(QStringLiteral("读不到采样列表")));
                setStatus(QStringLiteral("读不到项目的采样列表。"), true);
                m_status->setText(m_status->text() + ProjectResultText(list.status)); // 原因与原始码接在句后。
            } else {
                m_sample->setPlaceholderText(sourceText(QStringLiteral("项目里还没有采样")));
            }
            updateActions();
            return true;
        },
        [this](std::exception_ptr) {
            m_sample->setPlaceholderText(sourceText(QStringLiteral("读不到采样列表")));
            setStatus(QStringLiteral("读取采样列表时出错，请重新选择项目。"), true);
        });
}

// 按真实单任务状态控制按钮资格，悬停时说明可用动作或不可用原因。
void NetworkTrafficPane::updateActions()
{
    const bool busy = m_worker && m_worker->isBusy(); // 后台是否有进行中的监控或读取。
    const bool stoppable = busy && m_cancelled && !m_cancelled->load(); // 只有监控可以停止。
    m_capture->setEnabled(!busy);
    m_read->setEnabled(!busy);
    m_cancel->setEnabled(stoppable);
    const QString busyReason = sourceText(QStringLiteral("上一个操作还在进行，请等它结束或先停止监控。")); // 忙时原因。
    SetActionHint(m_capture, sourceText(QStringLiteral("开始监控")),
        sourceText(QStringLiteral("按设定时长抓取目标进程的网络报文，保存到所选采样。")), busyReason);
    SetActionHint(m_read, sourceText(QStringLiteral("读取已保存")),
        sourceText(QStringLiteral("读取所选采样已保存的网络数据；目标进程退出后仍可查看。")), busyReason);
    SetActionHint(m_cancel, sourceText(QStringLiteral("停止监控")),
        sourceText(QStringLiteral("停止本次监控并保存已抓到的报文。")), sourceText(QStringLiteral("当前没有进行中的监控。")));
}

// 点击时校验并冻结参数；每类错误单独说明怎么改。
void NetworkTrafficPane::execute(bool capture)
{
    if (m_worker->isBusy()) {
        return;
    }
    project::NetworkTrafficRequest request; // 此刻唯一冻结的请求副本。
    request.capture = capture;
    request.projectPath = m_project->text().trimmed().toStdWString();
    request.plan.sampleId = m_sample->currentData().toString().toStdString();
    if (request.projectPath.empty()) {
        setStatus(QStringLiteral("先选择项目（project.ksaproj）。"), true);
        return;
    }
    if (!project::ProjectStorage::IsUuid(request.plan.sampleId)) {
        setStatus(QStringLiteral("先选择一次采样；项目里没有采样时，先在“项目”页开始一次监控。"), true);
        return;
    }
    if (capture) {
        // 目标进程：PID 与启动时间都必须读到。
        const auto pid = m_selector->resolvedSinglePid(); // 选中候选、纯数字或唯一同名进程。
        if (pid == 0) {
            setStatus(QStringLiteral("先选择目标进程：从列表选择，或输入 PID。"), true);
            return;
        }
        const auto creation = m_selector->resolvedSingleCreationTime(); // 同一进程实例的启动时间。
        if (creation == 0) {
            setStatus(QStringLiteral("读不到该进程的启动时间，进程可能已退出或没有权限。刷新列表后重选。"), true);
            return;
        }
        request.plan.pid = pid;
        request.plan.creationFileTime = creation;
        request.plan.durationMs = static_cast<std::uint32_t>(m_duration->value()) * 1000U;
        request.plan.backend = m_source->currentIndex() == 0 ? project::NetworkTrafficBackend::RawSocket :
            project::NetworkTrafficBackend::ExistingWfp;
    } else {
        request.ordinal = static_cast<std::uint64_t>(m_ordinal->value());
        request.recordSequence = static_cast<std::uint64_t>(m_sequence->value());
    }
    submit(request);
}

// 提交已校验的请求；监控时启动按时长推进的进度，读取时显示忙碌进度。
void NetworkTrafficPane::submit(const project::NetworkTrafficRequest& request)
{
    if (m_worker->isBusy()) {
        return;
    }
    const bool capture = request.capture; // 本次是否为监控。
    const auto cancelled = std::make_shared<std::atomic_bool>(false); // 不借用页面内存的取消位。
    m_cancelled = capture ? cancelled : nullptr;
    const auto ticket = m_worker->submitTransaction<project::NetworkTrafficRequest, NetworkTrafficView>(request,
        [cancelled](const auto& frozen) { return RunNetworkTraffic(frozen, *cancelled); },
        [this](const NetworkTrafficView& view, std::uint64_t) {
            m_progressTimer->stop();
            m_progress->finish();
            m_cancelled.reset();
            publish(view);
            updateActions();
            return true;
        },
        [this](std::exception_ptr) {
            m_progressTimer->stop();
            m_progress->finish();
            m_cancelled.reset();
            setStatus(QStringLiteral("后台处理出错，已保留上次结果。检查项目后重试。"), true);
            updateActions();
        });
    if (!ticket) {
        m_cancelled.reset();
        setStatus(QStringLiteral("后台没有接受请求，请稍后重试。"), true);
        updateActions();
        return;
    }

    // 页内进度：监控按设定时长显示百分比，读取显示忙碌滑块。
    if (capture) {
        m_captureDurationMs = static_cast<qint64>(request.plan.durationMs);
        m_captureClock.start();
        m_progress->setValueFormat(ks::ui::InlineProgressStrip::ValueFormat::Percent);
        m_progress->setCancelHandler([this]() { requestStop(); });
        m_progress->start(sourceText(QStringLiteral("正在监控网络…")), m_captureDurationMs);
        m_progressTimer->start();
        setStatus(QStringLiteral("正在监控；下方仍是上一次的结果。"), false);
    } else {
        m_progress->setValueFormat(ks::ui::InlineProgressStrip::ValueFormat::Count);
        m_progress->setCancelHandler({});
        m_progress->start(sourceText(QStringLiteral("正在读取并校验…")), 0);
        setStatus(QStringLiteral("正在读取；下方仍是上一次的结果。"), false);
    }
    updateActions();
}

// 停止监控：置取消位，后台保存已抓到的报文后返回。
void NetworkTrafficPane::requestStop()
{
    if (!m_cancelled || m_cancelled->load()) {
        return;
    }
    m_cancelled->store(true);
    m_progress->setStage(sourceText(QStringLiteral("正在停止并保存…")));
    m_progress->setProgress(0, 0);
    setStatus(QStringLiteral("正在停止监控并保存已抓到的报文…"), false);
    updateActions();
}

// 监控进行中：未到时长显示百分比，到时长后显示“正在保存并校验”。
void NetworkTrafficPane::tickProgress()
{
    if (!m_progress->isActive() || !m_cancelled || m_cancelled->load()) {
        return;
    }
    const qint64 elapsed = m_captureClock.elapsed(); // 已用毫秒数。
    if (elapsed < m_captureDurationMs) {
        m_progress->setProgress(elapsed, m_captureDurationMs);
    } else {
        m_progress->setStage(sourceText(QStringLiteral("正在保存并校验…")));
        m_progress->setProgress(0, 0);
        m_progressTimer->stop();
    }
}

// 发布完成的结果：表格、摘要与状态；无报文时切到摘要页签。
void NetworkTrafficPane::publish(const NetworkTrafficView& view)
{
    m_lastView = std::make_shared<const NetworkTrafficView>(view);
    m_packetModel->SetView(m_lastView);
    m_summary->setDocument(m_lastView->fields, true);
    m_statusSource.clear();
    bool warning = false; // 结果是否有问题。
    m_status->setText(statusFromView(*m_lastView, &warning));
    ks::ui::ApplyStatusRole(m_status, warning ? ks::ui::StatusRole::Warning : ks::ui::StatusRole::Success);
    if (m_packetModel->rowCount() > 0) {
        m_tabs->setCurrentIndex(0);
        m_packets->selectRow(0);
    } else {
        m_tabs->setCurrentWidget(m_summary);
        showSelectedPacket();
    }
}

// 结果状态：第一行结论，后续每行一个问题；按原因分开写，原始码放句末。
QString NetworkTrafficPane::statusFromView(const NetworkTrafficView& view, bool* warning) const
{
    const auto& result = view.result; // 完整结果。
    QStringList problems; // 逐条问题。
    if (!result.opened) {
        *warning = true;
        return sourceText(QStringLiteral("打不开项目：")) + ProjectResultText(result.opened);
    }
    QString headline; // 结论。
    if (result.request.capture) {
        const auto& receipt = result.receipt; // 采集器回执。
        const bool rawSocket = result.request.plan.backend == project::NetworkTrafficBackend::RawSocket; // 抓取方式。
        // 结束原因：正常结束、手动停止、目标退出分别给结论；失败原因写怎么办。
        if (receipt.reason == "duration-elapsed" || receipt.reason == "cancelled" || receipt.reason == "target-exited" ||
            receipt.reason == "stopped") {
            const QString prefix = receipt.reason == "cancelled" ? sourceText(QStringLiteral("已停止监控"))
                : receipt.reason == "target-exited" ? sourceText(QStringLiteral("目标进程已退出，监控提前结束"))
                : sourceText(QStringLiteral("监控完成")); // 结束方式。
            headline = receipt.packets
                ? prefix + sourceText(QStringLiteral("，保存了 %1 个报文（%2 字节）。")).arg(receipt.packets).arg(receipt.capturedBytes)
                : prefix + sourceText(QStringLiteral("，没有抓到目标进程的报文。"));
            if (!receipt.packets && rawSocket) {
                problems.append(sourceText(QStringLiteral("抓取原始报文看不到本机回环流量；需要时改用读取防火墙记录。")));
            }
        } else if (receipt.reason == "target-identity-failed") {
            headline = sourceText(QStringLiteral("无法确认目标进程，进程可能已退出或已被替换。重新选择进程。"));
        } else if (receipt.reason == "source-unavailable") {
            headline = rawSocket ? sourceText(QStringLiteral("无法开始抓取原始报文。以管理员身份运行 KSword 后重试。"))
                : sourceText(QStringLiteral("读不到防火墙记录。先开启防火墙（WFP）抓包后重试。"));
        } else if (receipt.reason == "invalid-plan") {
            headline = sourceText(QStringLiteral("监控参数无效。检查目标进程、采样和时长后重试。"));
        } else if (receipt.reason == "archive-failed") {
            headline = sourceText(QStringLiteral("保存到项目失败：")) + ProjectResultText(receipt.status);
        } else {
            headline = sourceText(QStringLiteral("监控没有正常结束。")) + TechnicalSuffix(QString::fromStdString(receipt.reason), 0);
        }
        // 丢失与来源问题逐条列出。
        if (receipt.queueDropped) {
            problems.append(sourceText(QStringLiteral("有 %1 个报文来不及保存被丢弃。")).arg(receipt.queueDropped));
        }
        if (receipt.sourceGap) {
            problems.append(sourceText(QStringLiteral("抓取来源中断 %1 次，期间的报文没有记录。")).arg(receipt.sourceGap));
        }
        if (receipt.unsupportedPackets) {
            problems.append(sourceText(QStringLiteral("%1 条记录格式不支持，没有保存。")).arg(receipt.unsupportedPackets));
        }
        if (!receipt.sourceReady && receipt.reason != "source-unavailable") {
            problems.append(sourceText(QStringLiteral("抓取来源没有就绪，结果可能不完整。")));
        }
        if (!receipt.cleanupConfirmed) {
            problems.append(sourceText(QStringLiteral("抓取来源没有正常关闭。稍后重试，仍失败时重启 KSword。")));
        }
        if (!receipt.status && receipt.reason != "archive-failed") {
            problems.append(sourceText(QStringLiteral("保存到项目失败：")) + ProjectResultText(receipt.status));
        }
        if (receipt.checkpoint.ordinal && !result.read.status) {
            problems.append(sourceText(QStringLiteral("已保存，但重新读取校验失败：")) + ProjectResultText(result.read.status));
        }
        const bool normalEnd = receipt.reason == "duration-elapsed" || receipt.reason == "cancelled" ||
            receipt.reason == "target-exited" || receipt.reason == "stopped"; // 是否属于正常结束。
        *warning = !normalEnd || !problems.isEmpty();
    } else {
        // 读取：成功写段号与计数，失败写原因。
        const auto& read = result.read; // 读取结果。
        if (!read.status) {
            *warning = true;
            return sourceText(QStringLiteral("读取失败：")) + ProjectResultText(read.status);
        }
        headline = read.totalRecords
            ? sourceText(QStringLiteral("已读取数据段 %1：共 %2 个报文，显示 %3 个。"))
                .arg(read.checkpoint.ordinal).arg(read.totalRecords).arg(static_cast<qulonglong>(read.records.size()))
            : sourceText(QStringLiteral("已读取数据段 %1：这一段没有报文。")).arg(read.checkpoint.ordinal);
        if (read.checkpoint.loss.queueDropped) {
            problems.append(sourceText(QStringLiteral("保存时有 %1 个报文来不及保存被丢弃。")).arg(read.checkpoint.loss.queueDropped));
        }
        if (read.checkpoint.loss.sourceLost) {
            problems.append(sourceText(QStringLiteral("保存时抓取来源中断 %1 次。")).arg(read.checkpoint.loss.sourceLost));
        }
        if (read.checkpoint.loss.sourceLossUnquantified) {
            problems.append(sourceText(QStringLiteral("抓取来源有无法计数的丢失，结果可能不完整。")));
        }
        *warning = !problems.isEmpty();
    }
    return problems.isEmpty() ? headline : headline + QLatin1Char('\n') + problems.join(QLatin1Char('\n'));
}

// 选中报文：字段详情与十六进制预览来自同一行。
void NetworkTrafficPane::showSelectedPacket()
{
    const auto rows = m_packets->selectionModel()->selectedRows(); // 单选。
    const auto* packet = rows.isEmpty() ? nullptr : m_packetModel->Row(rows.front().row()); // 选中报文。
    if (packet == nullptr) {
        m_packetFields->setDocument({}, true);
        m_packetBytes->setRawText(QString());
        return;
    }
    m_packetFields->setDocument(packet->fields, true);
    m_packetBytes->setRawText(packet->hex);
}

// 读取某个报文保存的全部字节：沿用该结果的项目、采样与数据段，不借当前输入框。
void NetworkTrafficPane::readFullPacket(int row)
{
    const auto* packet = m_packetModel->Row(row); // 双击的报文。
    if (packet == nullptr || !m_lastView || m_worker->isBusy() || !m_lastView->result.read.status) {
        return;
    }
    project::NetworkTrafficRequest request = m_lastView->result.request; // 原结果的来源。
    request.capture = false;
    request.ordinal = m_lastView->result.read.checkpoint.ordinal;
    request.recordSequence = packet->sequence;
    m_ordinal->setValue(static_cast<int>((std::min<std::uint64_t>)(request.ordinal, static_cast<std::uint64_t>((std::numeric_limits<int>::max)()))));
    m_sequence->setValue(static_cast<int>((std::min<std::uint64_t>)(request.recordSequence, static_cast<std::uint64_t>((std::numeric_limits<int>::max)()))));
    submit(request);
}

// 数据包右键菜单：读取全部字节、打开进程详情、在文件页定位映像；菜单显式套用主题样式。
void NetworkTrafficPane::showPacketMenu(const QPoint& position)
{
    const QModelIndex index = m_packets->indexAt(position); // 右键命中的单元格。
    const auto* packet = index.isValid() ? m_packetModel->Row(index.row()) : nullptr; // 右键报文。
    const int row = index.row(); // 冻结行号。
    QMenu menu(this);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    menu.setToolTipsVisible(true);
    const QString noRow = sourceText(QStringLiteral("请在报文行上右键")); // 空白处原因。

    // 1) 读取全部字节。
    QAction* const fullAction = menu.addAction(sourceText(QStringLiteral("读取全部字节")));
    const bool canRead = packet != nullptr && m_lastView && !m_worker->isBusy(); // 读取条件。
    fullAction->setEnabled(canRead);
    fullAction->setToolTip(packet == nullptr ? noRow : m_worker->isBusy()
        ? sourceText(QStringLiteral("上一个操作还在进行。")) : sourceText(QStringLiteral("读取这个报文保存的全部字节。")));

    // 2) 打开进程详情：只有已确认进程实例的报文才按 PID + 启动时间打开。
    QAction* const detailAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_details.svg")),
        sourceText(QStringLiteral("打开进程详情")));
    const bool canOpen = packet != nullptr && packet->verifiedInstance && packet->pid != 0; // 跳转条件。
    detailAction->setEnabled(canOpen);
    detailAction->setToolTip(packet == nullptr ? noRow : canOpen
        ? sourceText(QStringLiteral("打开 %1 的进程详情")).arg(ProcessLabelText(packet->processName, packet->pid))
        : sourceText(QStringLiteral("这个报文的 PID 只是线索，无法确认是哪个进程实例。")));

    // 3) 在文件页定位映像。
    QAction* const imageAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_open_folder.svg")),
        sourceText(QStringLiteral("在文件页定位映像")));
    const bool canLocate = packet != nullptr && !packet->imagePath.isEmpty(); // 定位条件。
    imageAction->setEnabled(canLocate);
    imageAction->setToolTip(packet == nullptr ? noRow : canLocate ? packet->imagePath
        : sourceText(QStringLiteral("没有采集到这个进程的映像路径。")));

    // 用户选择后执行；目标在弹菜单前冻结。
    const std::uint32_t pid = packet ? packet->pid : 0; // 冻结 PID。
    const std::uint64_t creation = packet ? packet->creationFileTime : 0; // 冻结启动时间。
    const QString imagePath = packet ? packet->imagePath : QString(); // 冻结映像路径。
    const QPointer<NetworkTrafficPane> guard(this); // 菜单期间页面可能被关闭。
    const QAction* const chosen = menu.exec(m_packets->viewport()->mapToGlobal(position));
    if (!guard || chosen == nullptr) {
        return;
    }
    if (chosen == fullAction && canRead) {
        readFullPacket(row);
    } else if (chosen == detailAction && canOpen) {
        ks::ui::RequestOpenProcessDetail(pid, creation);
    } else if (chosen == imageAction && canLocate) {
        ks::ui::RequestLocateFileInFileDock(imagePath);
    }
}

} // namespace ks::behavior_analysis
