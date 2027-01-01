#include "../UI/KeyboardItemActivation.h"
#include "../UI/MemoryPageNavigationSchema.h"
#include "PhysicalPageAttributionPage.h"
#include "../Framework/BackgroundTaskRegistry.h" // 登记常驻的结果接收轮询。
#include "../UI/ToolbarMetrics.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/MetricAreaWindow.h"
#include "../UI/FlowLayout.h"
#include "../UI/PageControlStyle.h"
#include "../UI/StructuredFieldView.h"
#include "MemoryAttributionChart.h"
#include "MemoryConsumerEvidencePage.h"
#include "PhysicalPageConsumers.h"
#include "../ArkDriverClient/ArkDriverPfn.h"
#include "../Internationalization/LanguageManager.h"
#include "../../../shared/evidence/NumericTextParse.h" // PFN 输入与其它内存地址框共用的数值解析规则。
#include "../UI/AdaptivePageScroll.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/TableColumnAutoFit.h"
#include "../UI/InlineProgressStrip.h"     // 扫描、映射解析、导出与 PFN 查询的页内进度行。
#include "../UI/InlineProgressStripHost.h" // PFN 查询进度行登记在页面名下，不扩充头文件成员。
#include <QDateTime>
#include <QCheckBox>
#include <QCryptographicHash>
#include <QEvent>
#include <QFileDialog>
#include <QFile>
#include <QFileInfo>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QSaveFile>
#include <QScrollBar>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QSplitter>
#include <QTabWidget>
#include <QTimer>
#include <QUuid>
#include <QVBoxLayout>
#include <algorithm>
#include <array>
#include <thread>

namespace {
using namespace ksword::pfn;
thread_local const ks::i18n::SourceTextSnapshot* pfnAreaText = nullptr;
QString L(const char* text) {
    const auto source = QString::fromUtf8(text);
    return pfnAreaText ? pfnAreaText->packedSourceText(source) : ks::i18n::packedSourceText(source);
}
constexpr std::array<const char*, useCount> useNames{
    "Process private", "Mapped file / cache", "Shareable / pagefile section", "Page tables",
    "Paged pool", "Nonpaged pool", "System PTE", "Session private", "Metafile",
    "AWE", "Driver locked / MDL", "Kernel stacks", "Image pages", "Compression process private", "Free / zeroed (no owner)", "True unknown"
};
constexpr std::array<const char*, 8> stateNames{
    "Zeroed", "Free", "Standby", "Modified", "Modified no-write", "Bad", "Active", "Transition"
};
QString bytes(std::uint64_t amount)
{
    if (amount >= (1ULL << 30)) { return QStringLiteral("%1 GiB").arg(static_cast<double>(amount) / (1ULL << 30), 0, 'f', 2); }
    return QStringLiteral("%1 MiB").arg(static_cast<double>(amount) / (1ULL << 20), 0, 'f', 2);
}
QString hex(std::uint64_t value) { return QStringLiteral("0x%1").arg(value, 0, 16); }

// parsePfnText：按其它内存地址框的同一规则解析 PFN 文本。
// 规则：无前缀按十六进制，0x 前缀可选；含非法字符、为空或溢出都返回 false，不回绕。
// 调用：查看 PFN、映射解析完成后回显 PFN 时调用；输入编辑框文本，pfnOut 输出解析值。
bool parsePfnText(const QString& text, std::uint64_t& pfnOut)
{
    // parsed：共享解析结果，与 MemoryDock 地址框（parseAddressText）走同一个实现。
    const auto parsed = ksword::evidence::ParseNumericText(
        text.trimmed().toStdString(),
        ksword::evidence::NumericTextDefaultRadix::Hexadecimal);
    if (!parsed.ok)
    {
        return false;
    }
    pfnOut = parsed.value;
    return true;
}

// pfnInspectProgressKey 作用：返回“PFN 与映射”页单页查询进度行的登记名（登记对象挂在页面下）。
// 传出：登记名字符串；进度行紧跟 PFN 查询工具条。
QString pfnInspectProgressKey()
{
    return QStringLiteral("memory_pfn_inspect_progress");
}

QString status(long value) { return QStringLiteral("0x%1").arg(static_cast<quint32>(value), 8, 16, QLatin1Char('0')); }
template<class Values> QJsonArray proofValues(const Values& values)
{
    QJsonArray result; for (const auto value : values) { result.append(hex(value)); } return result;
}
QJsonObject witnessJson(const MappingWitnessProof& proof)
{
    return {{QStringLiteral("mappingStatus"), status(proof.mappingStatus)}, {QStringLiteral("entryStatus"), status(proof.entryStatus)},
        {QStringLiteral("nativeStatus"), status(proof.nativeStatus)}, {QStringLiteral("pfn"), hex(proof.pfn)},
        {QStringLiteral("nativeFrame"), hex(proof.nativeFrame)}, {QStringLiteral("nativeBacking"), hex(proof.nativeBacking)},
        {QStringLiteral("pageSize"), static_cast<qint64>(proof.pageSize)}, {QStringLiteral("regionKind"), static_cast<qint64>(proof.regionKind)},
        {QStringLiteral("allocationBase"), hex(proof.allocationBase)}, {QStringLiteral("regionBase"), hex(proof.regionBase)},
        {QStringLiteral("regionSize"), QString::number(proof.regionSize)}, {QStringLiteral("nativeQueried"), proof.nativeQueried},
        {QStringLiteral("regionQueried"), proof.regionQueried}};
}
QJsonObject objectQueryJson(const ObjectQueryProof& proof)
{
    return {{QStringLiteral("provider"), static_cast<int>(proof.provider)}, {QStringLiteral("transportOk"), proof.transportOk},
        {QStringLiteral("matchingView"), proof.matchingView}, {QStringLiteral("ioStatus"), status(proof.ioStatus)},
        {QStringLiteral("lastStatus"), status(proof.lastStatus)}, {QStringLiteral("version"), static_cast<qint64>(proof.version)},
        {QStringLiteral("queryFlags"), static_cast<qint64>(proof.queryFlags)}, {QStringLiteral("queryStatus"), static_cast<qint64>(proof.queryStatus)},
        {QStringLiteral("fieldFlags"), static_cast<qint64>(proof.fieldFlags)}, {QStringLiteral("queryPid"), static_cast<qint64>(proof.queryPid)},
        {QStringLiteral("capabilityMask"), hex(proof.capabilityMask)}, {QStringLiteral("sectionObject"), hex(proof.sectionObject)},
        {QStringLiteral("controlArea"), hex(proof.controlArea)}, {QStringLiteral("viewPid"), static_cast<qint64>(proof.viewPid)},
        {QStringLiteral("viewType"), static_cast<qint64>(proof.viewType)}, {QStringLiteral("viewKind"), static_cast<qint64>(proof.viewKind)},
        {QStringLiteral("viewStart"), hex(proof.viewStart)}, {QStringLiteral("viewEnd"), hex(proof.viewEnd)},
        {QStringLiteral("viewControlArea"), hex(proof.viewControlArea)}, {QStringLiteral("offsets"), proofValues(proof.offsets)}};
}
QJsonObject objectEvidenceJson(const std::shared_ptr<const ObjectEvidence>& proof)
{
    if (!proof) { return {{QStringLiteral("available"), false}}; }
    return {{QStringLiteral("available"), true}, {QStringLiteral("before"), objectQueryJson(proof->before)},
        {QStringLiteral("after"), objectQueryJson(proof->after)}, {QStringLiteral("witnessBefore"), witnessJson(proof->witnessBefore)},
        {QStringLiteral("witnessAfter"), witnessJson(proof->witnessAfter)}};
}
QJsonObject translationJson(const TranslationProof& proof)
{
    return {{QStringLiteral("transportOk"), proof.transportOk}, {QStringLiteral("resolved"), proof.resolved},
        {QStringLiteral("ioStatus"), status(proof.ioStatus)}, {QStringLiteral("lookupStatus"), status(proof.lookupStatus)},
        {QStringLiteral("walkStatus"), status(proof.walkStatus)}, {QStringLiteral("version"), static_cast<qint64>(proof.version)},
        {QStringLiteral("queryStatus"), static_cast<qint64>(proof.queryStatus)}, {QStringLiteral("fieldFlags"), static_cast<qint64>(proof.fieldFlags)},
        {QStringLiteral("cr3"), hex(proof.cr3)}, {QStringLiteral("physicalAddress"), hex(proof.physicalAddress)},
        {QStringLiteral("entries"), proofValues(proof.entries)}};
}
QJsonObject stackJson(const StackProof& proof)
{
    return {{QStringLiteral("transportOk"), proof.transportOk}, {QStringLiteral("ioStatus"), status(proof.ioStatus)},
        {QStringLiteral("lastStatus"), status(proof.lastStatus)}, {QStringLiteral("version"), static_cast<qint64>(proof.version)},
        {QStringLiteral("fieldFlags"), static_cast<qint64>(proof.fieldFlags)}, {QStringLiteral("threadObject"), hex(proof.threadObject)},
        {QStringLiteral("processObject"), hex(proof.processObject)}, {QStringLiteral("cidThread"), hex(proof.cidThread)},
        {QStringLiteral("cidProcess"), hex(proof.cidProcess)}, {QStringLiteral("limit"), hex(proof.limit)}, {QStringLiteral("base"), hex(proof.base)},
        {QStringLiteral("sources"), proofValues(proof.sources)}, {QStringLiteral("offsets"), proofValues(proof.offsets)}};
}
QJsonObject poolJson(const PoolProof& proof)
{
    return {{QStringLiteral("matchingAllocation"), proof.matchingAllocation}, {QStringLiteral("addressAndFlags"), hex(proof.addressAndFlags)},
        {QStringLiteral("bytes"), QString::number(proof.bytes)}, {QStringLiteral("tag"), static_cast<qint64>(proof.tag)}};
}
QString backingProof(const ksword::pfn::Backing& backing)
{
    if (!backing.regionInformationKnown) { return L("Backing type unverified"); }
    if (backing.mappedPageFile) { return L("Pagefile backing explicitly observed"); }
    if (backing.mappedImage) { return L("Image backing explicitly observed"); }
    if (backing.mappedDataFile) { return L("Data-file backing explicitly observed"); }
    if (backing.mappedPhysical) { return L("Physical mapping explicitly observed"); }
    return L("Observed allocation; Section identity unresolved");
}
QString objectProof(const ksword::pfn::Backing& backing)
{
    using Source = ksword::pfn::MappingObjectSource;
    if (backing.objectSource == Source::ObservedAllocation) { return L("Observed allocation; Section identity unresolved"); }
    return L("Section %1 | ControlArea %2 | creator unavailable").arg(hex(backing.sectionObject), hex(backing.controlArea));
}
QTableWidget* table(QWidget* parent)
{
    auto* value = new ks::ui::VisibleTableWidget(parent);
    value->setEditTriggers(QAbstractItemView::NoEditTriggers);
    value->setSelectionBehavior(QAbstractItemView::SelectRows);
    value->setSelectionMode(QAbstractItemView::SingleSelection);
    value->verticalHeader()->hide();
    value->horizontalHeader()->setStretchLastSection(true);
    value->setAlternatingRowColors(true);
    return value;
}
void headers(QTableWidget* table, const QStringList& labels)
{
    table->setColumnCount(static_cast<int>(labels.size()));
    table->setHorizontalHeaderLabels(labels);
}
void number(QTableWidget* table, int row, int column, std::uint64_t value, bool memory = true)
{
    auto* item = new ks::ui::NumericTableItem(memory ? bytes(value) : QString::number(value), static_cast<qulonglong>(value));
    item->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
    table->setItem(row, column, item);
}
}

namespace {
std::vector<ks::ui::MetricAreaNode> pfnMetricAreaNodes(const ksword::pfn::Accounting& counts, const int mode)
{
    std::vector<ks::ui::MetricAreaNode> nodes;
    const auto add = [&nodes](QString key, QString name, const std::uint64_t pages) {
        ks::ui::MetricAreaNode node;
        node.key = std::move(key); node.name = std::move(name);
        node.weight = static_cast<double>(pages) * static_cast<double>(pageBytes);
        node.value = bytes(pages * pageBytes);
        node.tooltip = node.name + QStringLiteral("\n%1 | %2").arg(QString::number(pages), node.value);
        nodes.push_back(std::move(node));
    };
    if (mode == 0) {
        for (std::size_t use = 0; use < useCount; ++use) add(QStringLiteral("use:") + QString::number(use), L(useNames[use]), counts.inUse(static_cast<Use>(use)));
        // Available, bad, unreadable and unscanned pages are disjoint from the
        // in-use classification. They stay visible instead of becoming owners.
        add(QStringLiteral("available"), L("Available"), counts.availablePages);
        add(QStringLiteral("bad"), L("Bad"), counts.bad());
    } else {
        for (std::size_t list = 0; list < stateNames.size(); ++list) {
            std::uint64_t pages = 0;
            for (const auto& use : counts.byUseAndState) pages += use[list];
            add(QStringLiteral("state:") + QString::number(list), L(stateNames[list]), pages);
        }
    }
    add(QStringLiteral("unreadable"), L("Query failed"), counts.unreadable);
    add(QStringLiteral("unscanned"), L("Not scanned"), counts.notScanned());
    return nodes;
}

std::vector<ks::ui::MetricAreaNode> pfnProcessMetricAreaNodes(const ksword::pfn::Scan& scan, const std::atomic_bool* cancel = nullptr)
{
    std::vector<ks::ui::MetricAreaNode> nodes;
    std::array<std::uint64_t, useCount> remaining{};
    for (std::size_t use = 0; use < useCount; ++use) remaining[use] = scan.accounting.inUse(static_cast<Use>(use));
    std::map<QString, int> processes;
    std::map<QString, std::uint64_t> processPages;
    // All process leaves are subtractions from the disjoint primary ledger.
    // Separately collected working-set mappings are never added to this view.
    for (std::size_t index = 0; index < scan.groups.size(); ++index) {
        if (cancel && cancel->load()) return {};
        const auto& group = scan.groups[index];
        if (group.use != Use::Private || !group.ownerLifetimeVerified || !group.pid || !group.ownerCreateTime
            || group.name.isEmpty() || !group.pages || group.pages > remaining[static_cast<std::size_t>(Use::Private)]) continue;
        const QString processKey = QStringLiteral("process:") + QString::number(group.pid) + QLatin1Char(':') + QString::number(group.ownerCreateTime);
        auto found = processes.find(processKey);
        if (found == processes.end()) {
            ks::ui::MetricAreaNode process;
            process.key = processKey; process.name = group.name; process.identity = QString::number(group.pid); process.group = true;
            found = processes.emplace(processKey, static_cast<int>(nodes.size())).first;
            nodes.push_back(std::move(process));
        }
        const int processIndex = found->second;
        processPages[processKey] += group.pages;
        ks::ui::MetricAreaNode backing;
        backing.key = QStringLiteral("group:") + QString::number(index) + QLatin1Char(':') + scan.epoch;
        backing.name = L("Process private"); backing.group = true; backing.parent = processIndex;
        backing.value = bytes(group.pages * pageBytes);
        backing.tooltip = L("Disjoint private physical pages | First PFN %1 | Owner creation time %2")
            .arg(group.firstPfn).arg(group.ownerCreateTime);
        const int backingIndex = static_cast<int>(nodes.size()); nodes.push_back(std::move(backing));
        std::uint64_t left = group.pages;
        for (const unsigned list : {3U, 4U, 6U, 7U}) {
            const auto pages = (std::min)(left, group.pagesByState[list]);
            if (!pages) continue;
            ks::ui::MetricAreaNode leaf;
            leaf.key = QStringLiteral("group-state:") + QString::number(index) + QLatin1Char(':') + QString::number(list) + QLatin1Char(':') + scan.epoch;
            leaf.name = L(stateNames[list]); leaf.parent = backingIndex;
            leaf.weight = static_cast<double>(pages) * pageBytes; leaf.value = bytes(pages * pageBytes);
            leaf.tooltip = group.name + QStringLiteral(" · PID ") + QString::number(group.pid) + QLatin1Char('\n') + leaf.name + QLatin1Char('\n') + leaf.value;
            nodes.push_back(std::move(leaf)); left -= pages;
        }
        if (left) {
            ks::ui::MetricAreaNode leaf;
            leaf.key = QStringLiteral("group-other:") + QString::number(index) + QLatin1Char(':') + scan.epoch;
            leaf.name = L("Other private physical pages"); leaf.parent = backingIndex;
            leaf.weight = static_cast<double>(left) * pageBytes; leaf.value = bytes(left * pageBytes);
            nodes.push_back(std::move(leaf));
        }
        remaining[static_cast<std::size_t>(Use::Private)] -= group.pages;
    }
    for (const auto& [key, index] : processes) {
        nodes[index].value = bytes(processPages[key] * pageBytes);
        nodes[index].tooltip = nodes[index].name + QStringLiteral(" · PID ") + nodes[index].identity + QLatin1Char('\n') + nodes[index].value;
    }
    ks::ui::MetricAreaNode other;
    other.key = QStringLiteral("non-process"); other.name = L("System, shared, or unresolved ownership"); other.group = true;
    const int otherIndex = static_cast<int>(nodes.size()); nodes.push_back(std::move(other));
    for (std::size_t use = 0; use < useCount; ++use) {
        ks::ui::MetricAreaNode leaf;
        leaf.key = QStringLiteral("use:") + QString::number(use); leaf.parent = otherIndex;
        leaf.name = use == static_cast<std::size_t>(Use::Private) ? L("Private physical pages without a resolved process") : L(useNames[use]);
        leaf.weight = static_cast<double>(remaining[use]) * pageBytes; leaf.value = bytes(remaining[use] * pageBytes);
        leaf.tooltip = leaf.name + QLatin1Char('\n') + leaf.value;
        nodes.push_back(std::move(leaf));
    }
    return nodes;
}

std::vector<ks::ui::MetricAreaNode> pfnBackingMetricAreaNodes(const ksword::pfn::Scan& scan, const std::atomic_bool* cancel = nullptr, const bool activeOnly = false)
{
    std::vector<ks::ui::MetricAreaNode> nodes;
    std::array<std::uint64_t, useCount> remaining{};
    for (std::size_t use = 0; use < useCount; ++use) {
        remaining[use] = activeOnly ? scan.accounting.byUseAndState[use][6] : scan.accounting.inUse(static_cast<Use>(use));
        ks::ui::MetricAreaNode parent; parent.key = QStringLiteral("use:") + QString::number(use); parent.name = L(useNames[use]); parent.group = true;
        nodes.push_back(std::move(parent));
    }
    for (std::size_t index = 0; index < scan.groups.size(); ++index) {
        if (cancel && cancel->load()) return {};
        const auto& group = scan.groups[index]; const auto use = static_cast<std::size_t>(group.use);
        const auto pages = activeOnly ? group.activePages : group.pages;
        if (use >= useCount || !pages || pages > remaining[use]) continue;
        ks::ui::MetricAreaNode node; node.key = QStringLiteral("group:") + QString::number(index) + QLatin1Char(':') + scan.epoch; node.parent = static_cast<int>(use);
        node.name = group.name.isEmpty() ? (group.key ? L("Backing key %1").arg(hex(group.key)) : L("Unresolved backing")) : group.name;
        if (group.use == Use::Private && !group.ownerLifetimeVerified) node.name += QStringLiteral(" · ") + L("Owner hint only");
        node.identity = group.ownerLifetimeVerified ? QString::number(group.pid) : QString();
        node.weight = static_cast<double>(pages) * pageBytes; node.value = bytes(pages * pageBytes); node.tooltip = node.name + QLatin1Char('\n') + node.value;
        nodes.push_back(std::move(node)); remaining[use] -= pages;
    }
    for (std::size_t use = 0; use < useCount; ++use) if (remaining[use]) {
        ks::ui::MetricAreaNode node; node.key = QStringLiteral("unretained:") + QString::number(use); node.parent = static_cast<int>(use);
        node.name = L("No retained backing-group detail"); node.weight = static_cast<double>(remaining[use]) * pageBytes; node.value = bytes(remaining[use] * pageBytes);
        nodes.push_back(std::move(node));
    }
    return nodes;
}
std::vector<ks::ui::MetricAreaNode> pfnCoverageMetricAreaNodes(const ksword::pfn::Scan& scan, const int mode)
{
    std::vector<ks::ui::MetricAreaNode> nodes;
    const auto& matrix = mode == 8 ? scan.accounting.byUseAndState : mode == 4 ? scan.ownerCoverage.resolved : mode == 5 ? scan.ownerCoverage.unresolved
        : mode == 6 ? scan.ownerCoverage.notApplicable : scan.ownerCoverage.objectKeyKnown;
    const bool available = mode == 8 ? scan.accounting.reconciles() : scan.ownerCoverage.reconciles(scan.accounting);
    for (std::size_t use = 0; use < useCount; ++use) {
        std::uint64_t pages = 0; for (auto count : matrix[use]) pages += count;
        ks::ui::MetricAreaNode node; node.key = QStringLiteral("use:") + QString::number(use); node.name = L(useNames[use]);
        node.known = available; node.weight = static_cast<double>(pages) * pageBytes; node.value = available ? bytes(pages * pageBytes) : L("Unavailable");
        nodes.push_back(std::move(node));
    }
    return nodes;
}

}

struct PhysicalPageAttributionPage::GroupIndex {
    struct Row { QString kind, owner, search; };
    std::shared_ptr<const ksword::pfn::Scan> scan;
    QStringList kinds;
    QString unavailable, hint;
    std::vector<Row> rows;
};
struct PhysicalPageAttributionPage::MetricAreaJob {
    std::atomic_bool cancel{false}, done{false};
    bool failed = false;
    int mode = 0;
    QStringList modes;
    QString state;
    std::shared_ptr<const ksword::pfn::Scan> scan;
    std::vector<ks::ui::MetricAreaNode> nodes;
};
struct PhysicalPageAttributionPage::GroupFilterJob {
    std::atomic_bool done{false}, cancel{false};
    std::uint64_t revision = 0;
    std::shared_ptr<const GroupIndex> index;
    std::vector<std::size_t> matches;
    bool failed = false;
};

struct PhysicalPageAttributionPage::Inspection {
    std::atomic_bool done{false};
    long status = 0;
    std::uint64_t pfn = 0;
    ksword::pfn::Identity identity;
    QString sampledAt;
    ksword::pfn::Use use = ksword::pfn::Use::Unknown;
    long ownerStatus = 0;
    bool ownerResolved = false;
    bool ownerHintObserved = false;
    QString ownerName;
    std::uint32_t ownerPid = 0;
};

struct PhysicalPageAttributionPage::ExportJob {
    std::atomic_bool cancel{false}, done{false};
    std::atomic<std::uint64_t> rows{0};
    QString path, error;
    bool saved = false;
};

PhysicalPageAttributionPage::PhysicalPageAttributionPage(QWidget* parent) : QWidget(parent)
{
    // 页面自带内部滚动壳：固定高度的归因图加四页签表格约五百像素，嵌在系统内存审计页里
    // 放不下时在本页内滚动，不再把外层的审计页撑高。根布局建在壳的内容容器上。
    auto* root = new QVBoxLayout(ks::ui::EnablePageInnerScroll(this));
    root->setContentsMargins(0, 0, 0, 0);
    // 扫描摘要和归因图组成统一结果头，表格页签与结果保持同宽而不再套第二层边距。
    auto* resultGroup = new QWidget(this);
    auto* resultLayout = new QVBoxLayout(resultGroup);
    resultLayout->setContentsMargins(0, 0, 0, 0);
    resultLayout->setSpacing(0);
    root->addWidget(resultGroup, 1);
    auto* resultHeader = new QWidget(resultGroup);
    auto* headerLayout = new QVBoxLayout(resultHeader);
    headerLayout->setContentsMargins(0, 0, 0, 0);
    headerLayout->setSpacing(6);
    // 扫描设置与结果过滤同属 PFN 工作流，以一个两行工具区连接并与归因图分开。
    auto* scanToolbar = new QWidget(this); // 扫描工具区的 QWidget 所有权跟随页面。
    ks::ui::StylePrimaryToolbar(scanToolbar);
    auto* scanLayout = new QVBoxLayout(scanToolbar); // 保留原来两条紧凑操作行。
    scanLayout->setContentsMargins(8, 4, 8, 4);
    scanLayout->setSpacing(8);
    auto* actions = new QHBoxLayout;
    m_scanButton = new QPushButton(this);
    // 逐页引导目标：物理页归因页头的扫描物理页按钮。
    m_scanButton->setProperty("ks_tour_target", QStringLiteral("ks_memory_pfn_scan"));
    m_cancelButton = new QPushButton(this);
    m_mappingButton = new QPushButton(this);
    // 逐页引导目标：物理页归因页头的解析 PFN 映射按钮。
    m_mappingButton->setProperty("ks_tour_target", QStringLiteral("ks_memory_pfn_resolve_mappings"));
    m_exportButton = new QPushButton(this);
    // 逐页引导目标：物理页归因页头的导出证据按钮。
    m_exportButton->setProperty("ks_tour_target", QStringLiteral("ks_memory_pfn_export"));
    m_retainRaw = new QCheckBox(this);
    m_exportMappings = new QCheckBox(this); m_exportMappings->setChecked(true);
    m_budget = new QSpinBox(this);
    m_budget->setRange(15, 600);
    m_budget->setValue(90);
    m_filter = new QLineEdit(this);
    // 逐页引导目标：物理页归因页头的后备对象筛选框。
    m_filter->setProperty("ks_tour_target", QStringLiteral("ks_memory_pfn_filter"));
    ks::ui::StyleSearchField(m_filter);
    m_filter->setClearButtonEnabled(true);
    actions->addWidget(m_scanButton);
    actions->addWidget(m_cancelButton);
    actions->addWidget(m_mappingButton);
    actions->addWidget(m_retainRaw);
    actions->addWidget(m_budget);
    actions->addStretch();
    ks::ui::NormalizeToolbarRow(actions);
    scanLayout->addLayout(actions);
    auto* filters = new QHBoxLayout;
    filters->addWidget(m_filter, 1);
    filters->addWidget(m_exportButton);
    filters->addWidget(m_exportMappings);
    ks::ui::NormalizeToolbarRow(filters);
    scanLayout->addLayout(filters);
    ks::ui::ApplyFlatButtonTheme(m_scanButton, ks::ui::FlatButtonTone::Accent);
    ks::ui::ApplyFlatButtonTheme(m_cancelButton, ks::ui::FlatButtonTone::Neutral);
    ks::ui::ApplyFlatButtonTheme(m_mappingButton, ks::ui::FlatButtonTone::Neutral);
    ks::ui::ApplyFlatButtonTheme(m_exportButton, ks::ui::FlatButtonTone::Neutral);
    headerLayout->addWidget(scanToolbar);
    auto* areaTools = new ks::ui::FlowLayout(nullptr, 0, 8, 8);
    m_areaButton = new QPushButton(this); areaTools->addWidget(m_areaButton);
    ks::ui::NormalizeToolbarControl(m_areaButton); headerLayout->addLayout(areaTools);
    connect(m_areaButton, &QPushButton::clicked, this, [this] { openMetricAreaView(); });
    m_summary = new QLabel(this);
    m_summary->setWordWrap(true);
    m_summary->setTextInteractionFlags(Qt::TextSelectableByMouse);
    headerLayout->addWidget(m_summary);
    // 页内进度行：替代原 5px 进度条。物理页扫描按已访问/总页数显示，映射解析与证据导出显示忙碌滑块；
    // 停止按钮与“取消扫描”按钮同一路径，置位当前任务的取消标记，上一份结果作为独立快照保留。
    m_progress = new ks::ui::InlineProgressStrip(this);
    m_progress->setValueFormat(ks::ui::InlineProgressStrip::ValueFormat::Percent);
    m_progress->setCancelHandler([this] {
        if (m_job)
        {
            m_job->cancel.store(true);
        }
        if (m_mappingJob)
        {
            m_mappingJob->cancel.store(true);
        }
        if (m_exportJob)
        {
            m_exportJob->cancel.store(true);
        }
        // 工作线程在下一检查点退出，轮询发现任务结束后收起进度行；此前阶段文字改为“正在停止”。
        if (m_progress != nullptr)
        {
            m_progress->setStage(QStringLiteral("正在停止"));
        }
    });
    headerLayout->addWidget(m_progress);
    m_chart = new MemoryAttributionChart(this);
    // 逐页引导目标：物理页归因页头的归因图。
    m_chart->setProperty("ks_tour_target", QStringLiteral("ks_memory_pfn_chart"));
    headerLayout->addWidget(m_chart);
    resultLayout->addWidget(resultHeader);
    m_tabs = new QTabWidget(this);
    ks::ui::StyleJoinedResultTabs(m_tabs, resultHeader);
    m_categories = table(m_tabs);
    // 逐页引导目标：“分类与页面状态”页的分类表。
    m_categories->setProperty("ks_tour_target", QStringLiteral("ks_memory_pfn_categories_table"));
    m_categories->horizontalHeader()->setSortIndicator(2, Qt::DescendingOrder);
    m_groups = table(m_tabs);
    // 逐页引导目标：“最大后备对象身份”页的身份表。
    m_groups->setProperty("ks_tour_target", QStringLiteral("ks_memory_pfn_identities_table"));
    m_tabs->addTab(m_categories, {});
    m_tabs->addTab(m_groups, {});
    auto* pages = new QWidget(m_tabs);
    auto* pageLayout = new QVBoxLayout(pages);
    pageLayout->setContentsMargins(0, 0, 0, 0);
    // PFN 定位是该页自己的查询操作，不和上方全局扫描工具带混为一组。
    auto* lookupToolbar = new QWidget(pages);
    ks::ui::StylePrimaryToolbar(lookupToolbar);
    auto* lookup = new QHBoxLayout(lookupToolbar);
    lookup->setContentsMargins(8, 4, 8, 4);
    m_pfn = new QLineEdit(pages);
    // 逐页引导目标：“PFN 与映射”页的物理页号输入框。
    m_pfn->setProperty("ks_tour_target", QStringLiteral("ks_memory_pfn_lookup"));
    ks::ui::StyleStandaloneInput(m_pfn); // PFN地址输入使用独立实底，保留原查询语义。
    m_inspectButton = new QPushButton(pages);
    lookup->addWidget(m_pfn, 1);
    lookup->addWidget(m_inspectButton);
    ks::ui::NormalizeToolbarRow(lookup);
    ks::ui::ApplyFlatButtonTheme(m_inspectButton, ks::ui::FlatButtonTone::Neutral);
    pageLayout->addWidget(lookupToolbar);
    // PFN 查询进度行：紧跟查询工具条。单页查询由几次驱动请求组成，没有分段进度，
    // 显示忙碌滑块与用时；驱动请求无法中途停止，不提供取消按钮。
    ks::ui::InstallInlineProgressStrip(this, pfnInspectProgressKey(), pageLayout);
    auto* pageSplit = new QSplitter(Qt::Horizontal, pages);
    m_examples = table(pageSplit);
    m_mappings = table(pageSplit);
    // 逐页引导目标：“PFN 与映射”页的映射表。
    m_mappings->setProperty("ks_tour_target", QStringLiteral("ks_memory_pfn_mappings_table"));
    pageSplit->addWidget(m_examples);
    pageSplit->addWidget(m_mappings);
    pageSplit->setStretchFactor(1, 2);
    pageLayout->addWidget(pageSplit, 1);
    m_pageEvidence = new ks::ui::StructuredFieldView(pages);
    // 逐页引导目标：“PFN 与映射”页的单页证据区。
    m_pageEvidence->setProperty("ks_tour_target", QStringLiteral("ks_memory_pfn_page_evidence"));


    m_pageEvidence->setMaximumHeight(180);
    pageLayout->addWidget(m_pageEvidence);
    m_tabs->addTab(pages, {});
    m_evidence = new ks::ui::StructuredFieldView(m_tabs);

    m_tabs->addTab(m_evidence, {});
    m_ownerCoverage = table(m_tabs); m_tabs->addTab(m_ownerCoverage, {});
    m_objects = table(m_tabs); m_tabs->addTab(m_objects, {});
    m_pageConsumers = table(m_tabs); m_tabs->addTab(m_pageConsumers, {});
    // 固定分类/覆盖率与 PFN 示例是辅助导航，完整证据由页面导出负责。
    ks::ui::SetTableActionBarMode(m_categories, ks::ui::TableActionBarMode::None);
    ks::ui::SetTableActionBarMode(m_ownerCoverage, ks::ui::TableActionBarMode::None);
    ks::ui::SetTableActionBarMode(m_examples, ks::ui::TableActionBarMode::None);
    // 大型归属与引用明细仍需复制/导出，但无需各自占据快照对比行。
    ks::ui::SetTableActionBarMode(m_groups, ks::ui::TableActionBarMode::Compact);
    ks::ui::SetTableActionBarMode(m_mappings, ks::ui::TableActionBarMode::Compact);
    ks::ui::SetTableActionBarMode(m_objects, ks::ui::TableActionBarMode::Compact);
    ks::ui::SetTableActionBarMode(m_pageConsumers, ks::ui::TableActionBarMode::Compact);
    m_consumerPage = new MemoryConsumerEvidencePage(m_tabs); m_tabs->addTab(m_consumerPage, {});
    m_consumerPage->openModuleDetails = [this](const QString& path) {
        const auto handler = openModuleDetails;
        if (handler) { handler(path); }
    };
    resultLayout->addWidget(m_tabs, 1);
    connect(m_scanButton, &QPushButton::clicked, this, [this] { startScan(); });
    connect(m_cancelButton, &QPushButton::clicked, this, [this] {
        if (m_job) { m_job->cancel.store(true); }
        if (m_mappingJob) { m_mappingJob->cancel.store(true); }
        if (m_exportJob) { m_exportJob->cancel.store(true); }
    });
    connect(m_mappingButton, &QPushButton::clicked, this, [this] { startMappings(); });
    connect(m_inspectButton, &QPushButton::clicked, this, [this] { inspectPfn(); });
    connect(m_pfn, &QLineEdit::returnPressed, this, [this] { inspectPfn(); });
    connect(m_exportButton, &QPushButton::clicked, this, [this] { exportEvidence(); });
    m_groupFilterTimer = new QTimer(this);
    m_groupFilterTimer->setSingleShot(true);
    m_groupFilterTimer->setInterval(120);
    connect(m_groupFilterTimer, &QTimer::timeout, this, [this] { startGroupFilter(); });
    connect(m_filter, &QLineEdit::textChanged, this, [this] {
        ++m_groupFilterRevision;
        if (m_groupFilterJob) { m_groupFilterJob->cancel.store(true); }
        m_groupProjectionDirty = false;
        m_groups->setEnabled(false);
        m_groupFilterPending = true;
        m_groupFilterTimer->start();
    });
    connect(m_tabs, &QTabWidget::currentChanged, this, [this] { applyGroupProjection(); });
    connect(m_categories, &QTableWidget::cellClicked, this, [this](int row, int) {
        if (const auto* item = m_categories->item(row, 0)) { selectCategory(item->data(Qt::UserRole).toInt()); }
    });
    ks::ui::InstallKeyboardItemActivation(m_groups);
    connect(m_groups, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
        const auto* item = m_groups->item(row, 0);
        if (!item) { return; }
        m_pfn->setText(hex(item->data(Qt::UserRole).toULongLong()));
        m_tabs->setCurrentIndex(2);
        inspectPfn();
    });
    connect(m_examples, &QTableWidget::cellClicked, this, [this](int row, int) {
        const auto* item = m_examples->item(row, 0);
        if (!item) { return; }
        m_pfn->setText(item->text());
        inspectPfn();
    });
    m_chart->selected = [this](int key) {
        if (key >= 0 && key < static_cast<int>(useCount)) { selectCategory(key); m_tabs->setCurrentIndex(2); }
        else { m_tabs->setCurrentIndex(key == 17 ? 0 : 3); }
    };
    auto* timer = new QTimer(this);
    timer->setInterval(150);
    // 后台任务登记：该定时器从构造起一直运行，负责接收扫描、筛选等后台任务的结果。
    // 暂停会让页面停在“处理中”，因此不提供暂停和改间隔，只在任务中心如实显示。
    ks::ui::BackgroundTaskRegistry::Policy resultPolicy; // resultPolicy：结果接收轮询的控制策略。
    resultPolicy.canPause = false;
    resultPolicy.canChangeInterval = false;
    resultPolicy.allowMultipleInstances = false;
    resultPolicy.minimumIntervalMs = 1;
    resultPolicy.restriction = QStringLiteral("此轮询负责接收后台结果，不能暂停。");
    ks::ui::BackgroundTaskRegistry::instance().addTimer(QStringLiteral("memory.pfn_results"),
        QStringLiteral("物理页归因结果接收"), QStringLiteral("内存"), timer, std::move(resultPolicy));
    connect(timer, &QTimer::timeout, this, [this] { poll(); });
    timer->start();
    retranslate();
    ks::ui::SetTableColumnAutoFitEnabled(m_groups, false);
    const std::array<int, 6> widths{160, 300, 90, 120, 120, 150};
    for (int i = 0; i < static_cast<int>(widths.size()); ++i) { m_groups->setColumnWidth(i, widths[i]); }
    rebuild();
}

PhysicalPageAttributionPage::~PhysicalPageAttributionPage()
{
    if (m_metricAreaJob) m_metricAreaJob->cancel.store(true);
    if (m_groupFilterJob) { m_groupFilterJob->cancel.store(true); }
    if (m_job) { m_job->cancel.store(true); }
    if (m_mappingJob) { m_mappingJob->cancel.store(true); }
    if (m_exportJob) { m_exportJob->cancel.store(true); }
}

void PhysicalPageAttributionPage::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event->type() == QEvent::LanguageChange && m_scanButton) { retranslate(); rebuild(); }
}

void PhysicalPageAttributionPage::retranslate()
{
    m_areaButton->setText(ks::i18n::sourceText(QStringLiteral("矩形面积视图")));
    m_areaButton->setEnabled(hasMetricAreaData());
    m_scanButton->setText(L("Scan physical pages"));
    m_cancelButton->setText(L("Cancel scan"));
    m_mappingButton->setText(L("Resolve PFN mappings"));
    m_mappingButton->setToolTip(L("Optional, slower R0 scan of accessible process working sets. Resolves file paths, observed sharing, large pages and locked pages without adding references to physical totals."));
    m_budget->setSuffix(L(" s"));
    m_budget->setToolTip(L("Time budget for mapping resolution; at most two million mapping references are retained."));
    m_exportButton->setText(L("Export PFN evidence"));
    m_retainRaw->setText(L("Retain raw PFN identities"));
    m_retainRaw->setToolTip(L("Optional bounded-memory JSONL capture of every queried PFN and source status. It writes disk evidence and records observer overhead; disabled scans cannot later export identities that were not retained."));
    m_exportMappings->setText(L("Export all retained mappings"));
    m_filter->setPlaceholderText(L("Filter backing identity, process or PID"));
    m_pfn->setPlaceholderText(L("PFN number in hex, 0x prefix optional (not a byte address)"));
    m_inspectButton->setText(L("Inspect PFN"));
    m_tabs->setTabText(0, ks::ui::MemoryNavigationTabTitle(ks::ui::MemoryNavigationGroup::Pfn, 0));
    m_tabs->setTabText(1, ks::ui::MemoryNavigationTabTitle(ks::ui::MemoryNavigationGroup::Pfn, 1));
    m_tabs->setTabText(2, ks::ui::MemoryNavigationTabTitle(ks::ui::MemoryNavigationGroup::Pfn, 2));
    m_tabs->setTabText(3, ks::ui::MemoryNavigationTabTitle(ks::ui::MemoryNavigationGroup::Pfn, 3));
    m_tabs->setTabText(4, ks::ui::MemoryNavigationTabTitle(ks::ui::MemoryNavigationGroup::Pfn, 4));
    m_tabs->setTabText(5, ks::ui::MemoryNavigationTabTitle(ks::ui::MemoryNavigationGroup::Pfn, 5));
    m_tabs->setTabText(6, ks::ui::MemoryNavigationTabTitle(ks::ui::MemoryNavigationGroup::Pfn, 6));
    m_tabs->setTabText(7, ks::ui::MemoryNavigationTabTitle(ks::ui::MemoryNavigationGroup::Pfn, 7));
    headers(m_ownerCoverage, {L("Primary classification"), L("Observed bytes"), L("Consumer resolved"), L("Consumer unresolved"), L("Not applicable"), L("Object key observed")});
    headers(m_objects, {L("Process"), L("PID"), L("Allocation base"), L("Backing file"), L("Backing proof"), L("Object evidence"), L("Status")});
    headers(m_pageConsumers, {L("Consumer kind"), L("PFN"), L("PID"), L("TID"), L("Virtual address witness"), L("Allocation / object evidence"), L("Validation boundary")});
    QStringList categoryHeaders{L("Primary classification"), L("In-use pages"), L("Unique bytes")};
    for (const char* name : stateNames) { categoryHeaders << L(name); }
    headers(m_categories, categoryHeaders);
    headers(m_groups, {L("Primary classification"), L("Backing / owner evidence"), L("PID"), L("Unique bytes"), L("Active"), L("First PFN")});
    headers(m_examples, {L("PFN sample"), L("Physical state"), L("Physical address")});
    headers(m_mappings, {L("PID"), L("Virtual address"), L("Process"), L("Backing file"), L("Page size"), L("Locked"), L("Windows share count (capped)"), L("Backing proof"), L("Object evidence"), L("Native backing evidence")});
}

QString PhysicalPageAttributionPage::classificationName(ksword::pfn::Use use)
{
    const auto index = static_cast<std::size_t>(use);
    return index < useNames.size() ? L(useNames[index]) : L("True unknown");
}

void PhysicalPageAttributionPage::focusCategory(int use)
{
    if (use < 0 || use >= static_cast<int>(ksword::pfn::useCount)) { return; }
    selectCategory(use);
    m_tabs->setCurrentIndex(2);
}

// showPoolAllocationAnalysis：先切到本页的“GPU 与分配历史”子页，再由它切到 Pool 分配分析并筛选标记。
// 调用：SystemMemoryAuditPage 的 Pool 标签右键菜单；输入 4 字节标记；无返回值，不启动扫描。
void PhysicalPageAttributionPage::showPoolAllocationAnalysis(const std::uint32_t tag)
{
    if (m_consumerPage == nullptr)
    {
        return;
    }
    m_tabs->setCurrentWidget(m_consumerPage);
    m_consumerPage->showPoolAllocationAnalysis(tag);
}

void PhysicalPageAttributionPage::startScan()
{
    if (m_job || m_mappingJob || m_exportJob) { return; }
    QString rawEvidencePath;
    if (m_retainRaw->isChecked()) {
        const QPointer<PhysicalPageAttributionPage> page(this);
        const QString path = QFileDialog::getSaveFileName(this, L("Retain raw PFN evidence"), QStringLiteral("pfn-raw.jsonl"), L("JSONL files (*.jsonl)"));
        if (page.isNull()) { return; }
        if (path.isEmpty()) { return; }
        rawEvidencePath = path;
    }
    if (m_job || m_mappingJob || m_exportJob) { return; }
    m_job = std::make_shared<ScanJob>();
    m_job->rawEvidencePath = rawEvidencePath;
    // Workers own only shared state; page destruction never invalidates a callback.
    const auto job = m_job;
    try { std::thread([job] { collectPhysicalPages(job); }).detach(); }
    catch (...) { m_job.reset(); m_summary->setText(L("Unable to start the scan worker.")); return; }
    // 页内进度行：总页数由工作线程读出后才知道，先显示忙碌滑块，轮询再按已访问页数更新。
    if (m_progress != nullptr)
    {
        m_progress->start(QStringLiteral("正在扫描物理页"));
    }
    poll();
}

void PhysicalPageAttributionPage::startMappings()
{
    if (m_job || m_mappingJob || m_exportJob) { return; }
    m_mappingJob = std::make_shared<MappingJob>();
    if (m_scan) { m_mappingJob->ledgerContextEpoch = m_scan->epoch; }
    const auto job = m_mappingJob;
    const auto seconds = static_cast<unsigned>(m_budget->value());
    try { std::thread([job, seconds] { collectPhysicalMappings(job, seconds); }).detach(); }
    catch (...) { m_mappingJob.reset(); m_summary->setText(L("Unable to start the scan worker.")); return; }
    // 页内进度行：映射解析没有可靠总量（时间预算只是上限），显示忙碌滑块与用时，已检查引用数留在摘要文字里。
    if (m_progress != nullptr)
    {
        m_progress->start(QStringLiteral("正在解析 PFN 映射"));
    }
    poll();
}

void PhysicalPageAttributionPage::poll()
{
    if (m_metricAreaJob && !m_metricAreaWindow) m_metricAreaJob->cancel.store(true);
    if (m_metricAreaJob && m_metricAreaJob->done.load()) {
        const auto ready = std::move(m_metricAreaJob); publishMetricAreaView(ready);
    }
    if (m_groupFilterJob && m_groupFilterJob->done.load()) {
        const auto job = std::move(m_groupFilterJob);
        if (!job->cancel.load() && !job->failed && job->revision == m_groupFilterRevision
            && job->index && job->index->scan == m_scan) {
            m_groupIndex = job->index;
            m_groupRows = std::move(job->matches);
            m_groupProjectionDirty = true;
        }
        if (job->failed && job->revision == m_groupFilterRevision) { m_summary->setText(L("Unable to start the scan worker.")); }
    }
    if (m_groupFilterPending && !m_groupFilterJob && !m_groupFilterTimer->isActive()) { startGroupFilter(); }
    applyGroupProjection();
    if (m_job && m_job->done.load()) {
        { std::lock_guard<std::mutex> lock(m_job->mutex); m_lastAttempt = m_job->result; }
        m_job.reset();
        m_latestAttemptFailed = !m_lastAttempt || !m_lastAttempt->accounting.expected ||
            m_lastAttempt->resourceFailure || !m_lastAttempt->accounting.valid || !m_lastAttempt->accounting.reconciles();
        if (!m_latestAttemptFailed || !m_scan) {
            m_scan = m_lastAttempt;
            m_areaFocusGroup = static_cast<std::size_t>(-1);
            m_mappingScan.reset();
        }
        if (m_lastAttempt) {
            m_auditHistory.push_back(m_lastAttempt->auditSample);
            if (m_auditHistory.size() > 3) { m_auditHistory.erase(m_auditHistory.begin()); }
        } else { m_auditHistory.clear(); }
        const auto callback = snapshotReady;
        const auto snapshot = m_lastAttempt;
        const QPointer<PhysicalPageAttributionPage> guardedPage(this);
        if (callback) { callback(snapshot); }
        if (!guardedPage) { return; }
        rebuild();
    }
    if (m_mappingJob && m_mappingJob->done.load()) {
        { std::lock_guard<std::mutex> lock(m_mappingJob->mutex); m_mappingScan = m_mappingJob->result; }
        m_mappingJob.reset();
        rebuild();
        std::uint64_t pfn = 0; // 编辑框里的 PFN，默认十六进制。
        const bool ok = parsePfnText(m_pfn->text(), pfn);
        if (ok) { showMappings(pfn); }
    }
    if (m_exportJob && m_exportJob->done.load()) {
        const auto result = std::move(m_exportJob);
        m_summary->setText(result->saved ? L("PFN evidence saved: %1").arg(result->path) : L("Evidence export failed: %1").arg(ks::i18n::packedSourceText(result->error)));
    }
    const bool busy = m_job || m_mappingJob || m_exportJob;
    m_scanButton->setEnabled(!busy);
    m_mappingButton->setEnabled(!busy && m_scan && m_scan->accounting.valid != 0);
    m_cancelButton->setEnabled(busy);
    m_exportButton->setEnabled(m_scan != nullptr && !busy);
    m_areaButton->setEnabled(hasMetricAreaData());
    m_retainRaw->setEnabled(!busy); m_exportMappings->setEnabled(!busy);
    // 扫描、映射与导出都已结束（完成、失败或停止）：收起页内进度行。
    // 轮询每 150ms 执行一次，只在进度行仍处于运行状态时收起，空闲时不重复操作控件。
    if (!busy && m_progress != nullptr && m_progress->isActive())
    {
        m_progress->finish();
    }
    // 停止请求也可能来自工具行“取消扫描”按钮：任务仍在退出时进度行显示“正在停止”，文字相同时不重复刷新。
    const bool stopping = (m_job && m_job->cancel.load()) || (m_mappingJob && m_mappingJob->cancel.load())
        || (m_exportJob && m_exportJob->cancel.load());
    if (stopping && m_progress != nullptr)
    {
        m_progress->setStage(QStringLiteral("正在停止"));
    }
    if (m_job) {
        const auto total = m_job->total.load();
        const auto visited = m_job->visited.load();
        m_summary->setText(L("Scanning PFNs: %1 / %2. Previous results remain a separate snapshot.").arg(bytes(visited * pageBytes), bytes(total * pageBytes)));
        // 进度行按已访问/总页数显示；总页数尚未读出（为 0）时保持忙碌滑块。
        m_progress->setProgress(static_cast<qint64>(visited), static_cast<qint64>(total));
    } else if (m_mappingJob) {
        m_summary->setText(L("Resolving mappings: %1 resident references checked. Physical totals are unchanged.").arg(m_mappingJob->tested.load()));
    } else if (m_exportJob) {
        m_summary->setText(L("Exporting retained evidence: %1 mapping rows. Physical totals are unchanged.").arg(m_exportJob->rows.load()));
    }
    if (m_inspection && m_inspection->done.load()) {
        const auto result = std::move(m_inspection);
        // 单页查询结束（成功或失败）：收起 PFN 查询进度行。
        if (ks::ui::InlineProgressStrip* const inspectStrip = ks::ui::FindInlineProgressStrip(this, pfnInspectProgressKey()))
        {
            inspectStrip->finish();
        }
        m_inspectButton->setEnabled(true);
        if (result->status < 0 || result->identity.frame == ~0ULL) {
            m_pageEvidence->setDocument(ks::ui::FieldDocument{}.note(L("PFN query unavailable: %1").arg(status(result->status))));
        } else {
            const auto use = result->use;
            ks::ui::FieldDocument description;
            description.section(QStringLiteral("PFN"));
            description.field(QStringLiteral("PFN"), hex(result->pfn));
            description.field(QStringLiteral("Physical address"), hex(result->pfn * pageBytes));
            description.field(QStringLiteral("Primary classification"), L(useNames[static_cast<std::size_t>(use)]));
            description.field(QStringLiteral("State"), L(stateNames[state(result->identity)]));
            description.field(QStringLiteral("Owner key"), nativeUse(result->identity) == 0 && state(result->identity) >= 2 && processKey(result->identity)
                ? hex(processKey(result->identity)) : L("Unavailable"));
            description.field(QStringLiteral("Backing / VA"), hex(result->identity.backing));
            description.field(QStringLiteral("Sampled"), result->sampledAt);
            description.note(L("Mapping observations were collected separately and can change while the system runs. A Windows share count is capped and is not the complete list of owners."));
            if (nativeUse(result->identity) == 0 && inUseState(state(result->identity))) {
                description.field(QStringLiteral("Fresh source hint status"), status(result->ownerStatus));
                description.field(QStringLiteral("Hint observed"), result->ownerHintObserved ? L("Yes") : L("No"));
                description.field(QStringLiteral("Candidate"), result->ownerHintObserved ? result->ownerName : L("Unresolved"));
                description.note(L("Process lifetime unverified"));
            }
            if (nativeUse(result->identity) == 0 && inUseState(state(result->identity)) && !result->ownerHintObserved) {
                description.note(L("Private-source identity could not be validated during this inspection."));
            }
            m_pageEvidence->setDocument(description);
        }
        showMappings(result->pfn);
    }
}

void PhysicalPageAttributionPage::rebuild()
{
    if (!m_scan) {
        m_summary->setText(m_latestAttemptFailed ? L("Collection failed because a worker could not retain its result.")
            : L("Run a PFN scan to replace the snapshot remainder with physical-page evidence. No scan has completed yet."));
        m_chart->setSegments({}, L("Physical page attribution"));
        return;
    }
    const auto& scan = *m_scan;
    const auto& counts = scan.accounting;
    const auto unknown = counts.inUse(Use::Unknown);
    std::uint64_t known = 0;
    std::vector<MemoryAttributionChart::Segment> segments;
    for (std::size_t i = 0; i < useCount; ++i) {
        const auto amount = counts.inUse(static_cast<Use>(i));
        if (i != static_cast<std::size_t>(Use::Unknown)) { known += amount; }
        if (amount) { segments.push_back({L(useNames[i]), amount * pageBytes, static_cast<int>(i)}); }
    }
    if (counts.availablePages) { segments.push_back({L("Available"), counts.availablePages * pageBytes, 17}); }
    if (counts.bad()) { segments.push_back({L("Bad"), counts.bad() * pageBytes, -1}); }
    if (counts.unreadable) { segments.push_back({L("Query failed"), counts.unreadable * pageBytes, -2}); }
    if (counts.notScanned()) { segments.push_back({L("Not scanned"), counts.notScanned() * pageBytes, -3}); }
    m_chart->setSegments(std::move(segments), L("One physical page, one category. Click a category to inspect PFNs."));
    m_summary->setText(L("%1 | NT RAM %2 | attributed in use %3 | true unknown %4 | unreadable / unscanned %5 | coverage %6%")
        .arg(scan.complete ? L("Scan complete") : L("Partial / unavailable"), bytes(counts.expected * pageBytes), bytes(known * pageBytes),
            bytes(unknown * pageBytes), bytes((counts.unreadable + counts.notScanned()) * pageBytes))
        .arg(counts.expected ? 100.0 * static_cast<double>(counts.valid) / static_cast<double>(counts.expected) : 0.0, 0, 'f', 2));
    if (!counts.expected) {
        m_summary->setText(L("PFN scan unavailable: %1. No unknown-byte total can be calculated.").arg(status(scan.rangesStatus)));
    }
    m_summary->setText(m_summary->text() + QStringLiteral("\n") + L("Known use, owner unresolved: %1").arg(bytes(scan.ownerCoverage.knownInUseUnresolved() * pageBytes)));
    if (!scan.semanticsValidated) { m_summary->setText(m_summary->text() + QStringLiteral("\n") + L("Classification semantics have not been validated on this Windows build.")); }
    if (m_latestAttemptFailed && m_lastAttempt != m_scan) {
        m_summary->setText(L("Latest PFN attempt failed; showing the previous ledger.") + QStringLiteral("\n") + m_summary->text());
    }
    // 覆盖率已写在摘要文字里；页内进度行只在操作进行中出现，不再常驻显示覆盖率。
    m_categories->setSortingEnabled(false);
    m_categories->setRowCount(static_cast<int>(useCount));
    for (std::size_t i = 0; i < useCount; ++i) {
        const int row = static_cast<int>(i);
        auto* label = new QTableWidgetItem(L(useNames[i]));
        label->setData(Qt::UserRole, row);
        m_categories->setItem(row, 0, label);
        number(m_categories, row, 1, counts.inUse(static_cast<Use>(i)), false);
        number(m_categories, row, 2, counts.inUse(static_cast<Use>(i)) * pageBytes);
        for (unsigned list = 0; list < 8; ++list) { number(m_categories, row, static_cast<int>(list) + 3, counts.byUseAndState[i][list] * pageBytes); }
    }
    m_categories->setSortingEnabled(true);
    m_categories->resizeColumnsToContents();
    m_ownerCoverage->setSortingEnabled(false);
    m_ownerCoverage->setRowCount(static_cast<int>(useCount));
    for (std::size_t i = 0; i < useCount; ++i) {
        const int row = static_cast<int>(i);
        m_ownerCoverage->setItem(row, 0, new QTableWidgetItem(L(useNames[i])));
        const auto sum = [](const auto& states) { std::uint64_t value = 0; for (const auto pages : states) { value += pages; } return value * pageBytes; };
        number(m_ownerCoverage, row, 1, sum(counts.byUseAndState[i]));
        number(m_ownerCoverage, row, 2, sum(scan.ownerCoverage.resolved[i]));
        number(m_ownerCoverage, row, 3, sum(scan.ownerCoverage.unresolved[i]));
        number(m_ownerCoverage, row, 4, sum(scan.ownerCoverage.notApplicable[i]));
        number(m_ownerCoverage, row, 5, sum(scan.ownerCoverage.objectKeyKnown[i]));
    }
    m_ownerCoverage->setSortingEnabled(true); m_ownerCoverage->resizeColumnsToContents();
    m_objects->setRowCount(0);
    m_pageConsumers->setRowCount(0);
    if (m_mappingScan) {
        for (const auto& object : m_mappingScan->backing) {
            const int row = m_objects->rowCount(); if (row >= 300) { break; }
            m_objects->insertRow(row);
            m_objects->setItem(row, 0, new QTableWidgetItem(object.process));
            number(m_objects, row, 1, object.pid, false);
            m_objects->setItem(row, 2, new QTableWidgetItem(hex(object.allocationBase)));
            m_objects->setItem(row, 3, new QTableWidgetItem(object.path.isEmpty() ? L("Unresolved") : object.path));
            m_objects->setItem(row, 4, new QTableWidgetItem(backingProof(object)));
            m_objects->setItem(row, 5, new QTableWidgetItem(objectProof(object)));
            m_objects->setItem(row, 6, new QTableWidgetItem(L("Path Win32 %1 | object status %2").arg(object.pathError).arg(status(object.objectStatus))));
        }
        if (m_mappingScan->consumers) {
            for (const auto& consumer : m_mappingScan->consumers->relations) {
                const int row = m_pageConsumers->rowCount(); if (row >= 300) { break; }
                m_pageConsumers->insertRow(row);
                QString kind;
                switch (consumer.kind) {
                case ConsumerKind::PageTable: kind = L("Page-table address space"); break;
                case ConsumerKind::KernelStack: kind = L("Kernel-stack thread observation"); break;
                case ConsumerKind::BigPool: kind = L("Big Pool allocation observation"); break;
                }
                m_pageConsumers->setItem(row, 0, new QTableWidgetItem(kind));
                m_pageConsumers->setItem(row, 1, new QTableWidgetItem(hex(consumer.pfn)));
                number(m_pageConsumers, row, 2, consumer.pid, false);
                number(m_pageConsumers, row, 3, consumer.tid, false);
                m_pageConsumers->setItem(row, 4, new QTableWidgetItem(hex(consumer.virtualAddress)));
                m_pageConsumers->setItem(row, 5, new QTableWidgetItem(L("TID %1 | thread object %2 | table levels %3 | pool tag %4")
                    .arg(consumer.tid).arg(hex(consumer.threadObject)).arg(consumer.tableLevels).arg(hex(consumer.tag))));
                m_pageConsumers->setItem(row, 6, new QTableWidgetItem(L("Process rechecked %1 | thread rechecked %2 | thread lifetime %3 | driver module %4")
                    .arg(consumer.processIdentityRevalidated ? L("Yes") : L("No"), consumer.threadObjectRevalidated ? L("Yes") : L("No"),
                        consumer.threadCreationTimeKnown ? L("Available") : L("Unavailable"), consumer.driverModuleKnown ? L("Available") : L("Unresolved"))));
            }
        }
        m_objects->resizeColumnsToContents();
        m_pageConsumers->resizeColumnsToContents();
    }
    rebuildGroups();
    if (m_selectedCategory >= 0) { selectCategory(m_selectedCategory); }
    ks::ui::FieldDocument evidence;
    evidence.field(QStringLiteral("Observation domain"), QStringLiteral("Observation domain %1").arg(QStringLiteral("%1").arg(scan.domain)));
    evidence.field(QStringLiteral("epoch"), QStringLiteral("epoch %1").arg(QStringLiteral("%1").arg(scan.epoch)));
    evidence.field(QStringLiteral("Windows"), QStringLiteral("Windows %1.%2.%3").arg(QStringLiteral("%1").arg(scan.windowsMajor)).arg(QStringLiteral("%1").arg(scan.windowsMinor)).arg(QStringLiteral("%1").arg(scan.windowsBuild)));
    evidence.field(QStringLiteral("process/native architecture"), QStringLiteral("process/native architecture %1/%2").arg(QStringLiteral("%1").arg(scan.processArchitecture)).arg(QStringLiteral("%1").arg(scan.nativeArchitecture)));
    evidence.field(QStringLiteral("Native ABI"), QStringLiteral("Native ABI %1").arg(QStringLiteral("%1").arg(scan.nativeAbi)));
    evidence.field(QStringLiteral("observed"), QStringLiteral("observed %1").arg(QStringLiteral("%1").arg(scan.nativeAbiObserved ? L("Yes") : L("No"))));
    evidence.field(QStringLiteral("semantics validated"), QStringLiteral("semantics validated %1. R3 and R0 are access paths to the same Memory Manager provider.").arg(QStringLiteral("%1").arg(scan.semanticsValidated ? L("Yes") : L("No"))));
    evidence.field(QStringLiteral("Known-use consumer unresolved"), QStringLiteral("Known-use consumer unresolved %1. This is separate from type-unknown and already belongs to existing categories.").arg(QStringLiteral("%1").arg(bytes(scan.ownerCoverage.knownInUseUnresolved() * pageBytes))));
    evidence.field(QStringLiteral("Raw identity retention"), QStringLiteral("Raw identity retention %1").arg(QStringLiteral("%1").arg(scan.rawEvidenceRequested ? L("Yes") : L("No"))));
    evidence.field(QStringLiteral("retained pages"), QStringLiteral("retained pages %1").arg(QStringLiteral("%1").arg(scan.rawEvidenceLedgerPages)));
    evidence.field(QStringLiteral("finalized"), QStringLiteral("finalized %1").arg(QStringLiteral("%1").arg(scan.rawEvidenceFinalized ? L("Yes") : L("No"))));
    evidence.field(QStringLiteral("complete"), QStringLiteral("complete %1").arg(QStringLiteral("%1").arg(scan.rawEvidenceComplete ? L("Yes") : L("No"))));
    evidence.field(QStringLiteral("file"), QStringLiteral("file %1").arg(QStringLiteral("%1").arg(scan.rawEvidencePath.isEmpty() ? L("Unavailable") : scan.rawEvidencePath)));
    if (scan.rawEvidenceFailed) { evidence.field(QStringLiteral("Raw evidence failed"), QStringLiteral("%1").arg(scan.rawEvidenceError)); }
    evidence.field(QStringLiteral("Observer process WS before/after/max"), QStringLiteral("Observer process WS before/after/max %1/%2/%3").arg(QStringLiteral("%1").arg(bytes(scan.observerWorkingSetBefore))).arg(QStringLiteral("%1").arg(bytes(scan.observerWorkingSetAfter))).arg(QStringLiteral("%1").arg(bytes(scan.observerWorkingSetMax))));
    evidence.field(QStringLiteral("private bytes"), QStringLiteral("private bytes %1/%2/%3. Whole-process samples include other UI activity and are not an isolated allocation measurement.").arg(QStringLiteral("%1").arg(bytes(scan.observerPrivateBefore))).arg(QStringLiteral("%1").arg(bytes(scan.observerPrivateAfter))).arg(QStringLiteral("%1").arg(bytes(scan.observerPrivateMax))));
    evidence.field(QStringLiteral("Observer samples available before/after"), QStringLiteral("Observer samples available before/after %1/%2").arg(QStringLiteral("%1").arg(scan.observerMemoryBeforeKnown ? L("Yes") : L("No"))).arg(QStringLiteral("%1").arg(scan.observerMemoryAfterKnown ? L("Yes") : L("No"))));
    evidence.field(QStringLiteral("encoded raw buffer peak"), QStringLiteral("encoded raw buffer peak %1").arg(QStringLiteral("%1").arg(bytes(scan.rawBufferPeakBytes))));
    evidence.field(QStringLiteral("batch timing retention overflow"), QStringLiteral("batch timing retention overflow %1").arg(QStringLiteral("%1").arg(scan.batchTimingOverflow)));
    bool qualified = false;
    if (m_auditHistory.size() == 3) {
        const std::array<AuditCriterionSample, 3> samples{m_auditHistory[0], m_auditHistory[1], m_auditHistory[2]};
        qualified = proposedThreeScanCriterion(samples);
    }
    evidence.field(QStringLiteral("Proposed three-capture 64 MiB type-unknown criterion"), QStringLiteral("%1. Requires a validated Windows build, complete coverage and exact ledger reconciliation").arg(QStringLiteral("%1").arg(qualified ? L("Passed") : L("Not established"))));
    evidence.note(QStringLiteral("consumer attribution is separate."));
    if (m_latestAttemptFailed && m_lastAttempt != m_scan) {
        evidence.note(QStringLiteral("Latest PFN attempt failed; showing the previous ledger."));
        if (m_lastAttempt) {
            evidence.field(QStringLiteral("Failed attempt"), QStringLiteral("Failed attempt %1").arg(QStringLiteral("%1").arg(m_lastAttempt->finished)));
            evidence.field(QStringLiteral("range status"), QStringLiteral("range status %1").arg(QStringLiteral("%1").arg(status(m_lastAttempt->rangesStatus))));
            evidence.field(QStringLiteral("page status"), QStringLiteral("page status %1").arg(QStringLiteral("%1").arg(status(m_lastAttempt->lastPageStatus))));
        }
    }
    evidence.field(QStringLiteral("Collection interval"), QStringLiteral("%1 to %2 (%3 ms)").arg(QStringLiteral("%1").arg(scan.started)).arg(QStringLiteral("%1").arg(scan.finished)).arg(QStringLiteral("%1").arg(scan.elapsedMs)));
    evidence.field(QStringLiteral("Native batches"), QStringLiteral("Native batches %1").arg(QStringLiteral("%1").arg(scan.nativeBatches)));
    evidence.field(QStringLiteral("R0 batches"), QStringLiteral("R0 batches %1").arg(QStringLiteral("%1").arg(scan.driverBatches)));
    evidence.field(QStringLiteral("failed batches"), QStringLiteral("failed batches %1").arg(QStringLiteral("%1").arg(scan.failedBatches)));
    evidence.field(QStringLiteral("Recovery queries"), QStringLiteral("Recovery queries %1").arg(QStringLiteral("%1").arg(scan.recoveryQueries)));
    evidence.field(QStringLiteral("recovered physical pages"), QStringLiteral("recovered physical pages %1. Retries do not add pages to the ledger.").arg(QStringLiteral("%1").arg(scan.recoveredPages)));
    evidence.field(QStringLiteral("Private owner resolved"), QStringLiteral("Private owner resolved %1").arg(QStringLiteral("%1").arg(bytes(scan.resolvedPrivatePages * pageBytes))));
    evidence.field(QStringLiteral("unresolved"), QStringLiteral("unresolved %1").arg(QStringLiteral("%1").arg(bytes(scan.unresolvedPrivatePages * pageBytes))));
    evidence.field(QStringLiteral("conflicting owner keys"), QStringLiteral("conflicting owner keys %1").arg(QStringLiteral("%1").arg(scan.ownerConflicts)));
    evidence.field(QStringLiteral("owner recheck"), QStringLiteral("owner recheck %1").arg(QStringLiteral("%1").arg(scan.ownersRechecked ? status(scan.ownersRecheckStatus) : L("Not scanned"))));
    evidence.note(QStringLiteral("Owner names are endpoint observations, not a frozen lifetime. Conflicting keys remain unnamed; missing names do not become unknown uses."));
    for (unsigned nativeUse = 0; nativeUse < counts.unknownByNativeUse.size(); ++nativeUse) {
        const auto& states = counts.unknownByNativeUse[nativeUse];
        const auto amount = states[3] + states[4] + states[6] + states[7];
        if (amount) { evidence.field(QStringLiteral("Unknown native use"), QStringLiteral("Unknown native use %1: %2").arg(QStringLiteral("%1").arg(nativeUse)).arg(QStringLiteral("%1").arg(bytes(amount * pageBytes)))); }
    }
    evidence.field(QStringLiteral("Range status"), QStringLiteral("Range status %1").arg(QStringLiteral("%1").arg(status(scan.rangesStatus))));
    evidence.field(QStringLiteral("owner status"), QStringLiteral("owner status %1").arg(QStringLiteral("%1").arg(status(scan.ownersStatus))));
    evidence.field(QStringLiteral("page status"), QStringLiteral("page status %1").arg(QStringLiteral("%1").arg(status(scan.lastPageStatus))));
    evidence.field(QStringLiteral("Ledger reconciliation"), QStringLiteral("%1. Unknown, unreadable and unscanned are separate").arg(QStringLiteral("%1").arg(counts.reconciles() && counts.expected ? L("Passed") : L("Unavailable / failed"))));
    evidence.note(QStringLiteral("none is assigned to a guessed owner."));
    evidence.field(QStringLiteral("Windows usable before / after"), QStringLiteral("%1 / %2. PFN range total: %3.").arg(QStringLiteral("%1").arg(bytes(scan.totalBefore))).arg(QStringLiteral("%1").arg(bytes(scan.totalAfter))).arg(QStringLiteral("%1").arg(bytes(counts.expected * pageBytes))));
    const auto difference = static_cast<qint64>(counts.expected * pageBytes) - static_cast<qint64>(scan.totalBefore);
    evidence.field(QStringLiteral("PFN range minus Windows usable"), QStringLiteral("%1 bytes (different scopes or changing memory").arg(QStringLiteral("%1").arg(difference)));
    evidence.note(QStringLiteral("not an owner)."));
    evidence.field(QStringLiteral("Available before / after"), QStringLiteral("%1 / %2. The scan is time-skewed, not an atomic snapshot.").arg(QStringLiteral("%1").arg(bytes(scan.availableBefore))).arg(QStringLiteral("%1").arg(bytes(scan.availableAfter))));
    evidence.field(QStringLiteral("Installed minus Windows usable"), QStringLiteral("%1. This is an aggregate reserved estimate, not a map of firmware pages.").arg(QStringLiteral("%1").arg(scan.totalBefore && scan.installed >= scan.totalBefore ? bytes(scan.installed - scan.totalBefore) : L("Unavailable"))));
    evidence.field(QStringLiteral("Hypervisor present"), QStringLiteral("%1").arg(scan.hypervisor ? L("Yes") : L("No")));
    evidence.field(QStringLiteral("Secure kernel running"), QStringLiteral("%1. Their physical byte counts are not exposed by this query.").arg(QStringLiteral("%1").arg(scan.secureKnown ? (scan.secureKernel ? L("Yes") : L("No")) : L("Unavailable"))));
    evidence.field(QStringLiteral("Pinned"), QStringLiteral("Pinned %1").arg(QStringLiteral("%1").arg(bytes(counts.pinned * pageBytes))));
    evidence.field(QStringLiteral("non-tradeable"), QStringLiteral("non-tradeable %1. These are overlapping attributes, not additional physical consumption.").arg(QStringLiteral("%1").arg(bytes(counts.nonTradeable * pageBytes))));
    evidence.note(QStringLiteral("File/cache names are resolved from observed process mappings. A file key without a path still has a known primary classification."));
    evidence.note(QStringLiteral("Private-source names are hints. Compression classification requires an authoritative store identity; no such provider is currently available."));
    evidence.note(QStringLiteral("PFN database, secure memory and inaccessible mappings are not guessed from residual bytes or hard-coded private offsets. Existing snapshot counters remain diagnostic only."));
    evidence.note(QStringLiteral("The table shows up to 300 matching backing identities; export retains all collected groups. PFN samples are bounded to 256 per category and do not limit the accounting scan."));
    if (scan.groupedOverflowPages) { evidence.field(QStringLiteral("Backing-group retention limit reached"), QStringLiteral("%1 still-counted pages lack a retained group.").arg(QStringLiteral("%1").arg(scan.groupedOverflowPages))); }
    if (scan.rangesChanged) { evidence.note(QStringLiteral("RAM ranges changed or could not be rechecked; treat this scan as partial.")); }
    if (scan.cancelled) { evidence.note(QStringLiteral("Scan cancelled. Remaining pages are explicitly unscanned.")); }
    if (scan.resourceFailure) { evidence.note(QStringLiteral("Collection failed because a worker could not retain its result.")); }
    if (m_mappingScan) {
        const auto& maps = *m_mappingScan;
        evidence.field(QStringLiteral("Mappings sampled"), QStringLiteral("Mappings sampled %1").arg(QStringLiteral("%1").arg(maps.sampledAt)));
        evidence.field(QStringLiteral("tested"), QStringLiteral("tested %1").arg(QStringLiteral("%1").arg(maps.tested)));
        evidence.field(QStringLiteral("distinct observed PFNs"), QStringLiteral("distinct observed PFNs %1").arg(QStringLiteral("%1").arg(maps.distinct)));
        evidence.field(QStringLiteral("failures"), QStringLiteral("failures %1").arg(QStringLiteral("%1").arg(maps.failed)));
        evidence.field(QStringLiteral("processes scanned"), QStringLiteral("processes scanned %1/%2").arg(QStringLiteral("%1").arg(maps.scannedProcesses)).arg(QStringLiteral("%1").arg(maps.processes)));
        evidence.field(QStringLiteral("inaccessible"), QStringLiteral("inaccessible %1").arg(QStringLiteral("%1").arg(maps.inaccessible)));
        evidence.field(QStringLiteral("Observed large-page bytes"), QStringLiteral("Observed large-page bytes %1").arg(QStringLiteral("%1").arg(bytes(maps.large * pageBytes))));
        evidence.field(QStringLiteral("locked bytes"), QStringLiteral("locked bytes %1").arg(QStringLiteral("%1").arg(bytes(maps.locked * pageBytes))));
        evidence.field(QStringLiteral("multiply mapped bytes"), QStringLiteral("multiply mapped bytes %1. All are subsets, never added to the PFN ledger.").arg(QStringLiteral("%1").arg(bytes(maps.multiplyMapped * pageBytes))));
        evidence.field(QStringLiteral("PFNs with incompatible native identities"), QStringLiteral("PFNs with incompatible native identities %1. Multiple references are interval observations").arg(QStringLiteral("%1").arg(maps.identityConflicted)));
        evidence.note(QStringLiteral("simultaneous sharing is unverified."));
        evidence.note(QStringLiteral("Mapping coverage includes accessible virtual regions within the time and page budget. AWE and large pages are probed; inaccessible or unvisited mappings remain unverified."));
        evidence.field(QStringLiteral("Mapping limits"), QStringLiteral("16 million virtual pages probed, 2 million retained references, and the selected time budget. These limits can leave owner coverage incomplete."), true);
        evidence.field(QStringLiteral("Virtual pages probed"), QStringLiteral("Virtual pages probed %1").arg(QStringLiteral("%1").arg(maps.virtualPagesProbed)));
        evidence.field(QStringLiteral("region query failures"), QStringLiteral("region query failures %1").arg(QStringLiteral("%1").arg(maps.regionQueryFailures)));
        evidence.field(QStringLiteral("working-set query failures"), QStringLiteral("working-set query failures %1").arg(QStringLiteral("%1").arg(maps.workingSetQueryFailures)));
        evidence.field(QStringLiteral("changed mappings"), QStringLiteral("changed mappings %1").arg(QStringLiteral("%1").arg(maps.changedMappings)));
        evidence.field(QStringLiteral("conflicting file keys"), QStringLiteral("conflicting file keys %1").arg(QStringLiteral("%1").arg(maps.conflictingFileKeys)));
        evidence.field(QStringLiteral("Ordinary working sets scanned"), QStringLiteral("Ordinary working sets scanned %1/%2").arg(QStringLiteral("%1").arg(maps.workingSetProcesses)).arg(QStringLiteral("%1").arg(maps.processes)));
        evidence.field(QStringLiteral("supplemental region scans completed"), QStringLiteral("supplemental region scans completed %1/%2").arg(QStringLiteral("%1").arg(maps.scannedProcesses)).arg(QStringLiteral("%1").arg(maps.processes)));
        evidence.field(QStringLiteral("Mapping observer WS before / after"), QStringLiteral("Mapping observer WS before / after %1 / %2").arg(QStringLiteral("%1").arg(maps.observerBeforeKnown ? bytes(maps.observerWorkingSetBefore) : L("Unavailable"))).arg(QStringLiteral("%1").arg(maps.observerAfterKnown ? bytes(maps.observerWorkingSetAfter) : L("Unavailable"))));
        evidence.field(QStringLiteral("private before / after"), QStringLiteral("private before / after %1 / %2").arg(QStringLiteral("%1").arg(maps.observerBeforeKnown ? bytes(maps.observerPrivateBefore) : L("Unavailable"))).arg(QStringLiteral("%1").arg(maps.observerAfterKnown ? bytes(maps.observerPrivateAfter) : L("Unavailable"))));
        evidence.field(QStringLiteral("samples"), QStringLiteral("samples %1. Maxima are sampled observations.").arg(QStringLiteral("%1").arg(maps.observerMemorySamples)));
        evidence.field(QStringLiteral("Mapping observation domain"), QStringLiteral("Mapping observation domain %1").arg(QStringLiteral("%1").arg(maps.domain)));
        evidence.field(QStringLiteral("epoch"), QStringLiteral("epoch %1").arg(QStringLiteral("%1").arg(maps.epoch)));
        evidence.field(QStringLiteral("PFN ledger context"), QStringLiteral("PFN ledger context %1").arg(QStringLiteral("%1").arg(maps.ledgerContextEpoch)));
        evidence.field(QStringLiteral("interval"), QStringLiteral("interval %1 to %2").arg(QStringLiteral("%1").arg(maps.sampledAt)).arg(QStringLiteral("%1").arg(maps.finished)));
        evidence.field(QStringLiteral("Verified object relations"), QStringLiteral("Verified object relations %1").arg(QStringLiteral("%1").arg(maps.verifiedObjectRelations)));
        evidence.field(QStringLiteral("object queries"), QStringLiteral("object queries %1").arg(QStringLiteral("%1").arg(maps.objectQueries)));
        evidence.field(QStringLiteral("object budget reached"), QStringLiteral("object budget reached %1. Creators and anonymous Section identity are not inferred from mapped allocations.").arg(QStringLiteral("%1").arg(maps.objectBudgetReached ? L("Yes") : L("No"))));
        evidence.field(QStringLiteral("Cache-only filename provider"), QStringLiteral("Cache-only filename provider %1").arg(QStringLiteral("%1").arg(status(maps.cacheFileNameProviderStatus))));
        evidence.field(QStringLiteral("anonymous Section provider"), QStringLiteral("anonymous Section provider %1. Missing capabilities remain explicit.").arg(QStringLiteral("%1").arg(status(maps.anonymousSectionProviderStatus))));
        if (maps.consumers) {
            const auto& consumers = *maps.consumers;
            evidence.field(QStringLiteral("Independent page consumers"), QStringLiteral("Independent page consumers %1 distinct PFNs").arg(QStringLiteral("%1").arg(consumers.distinct)));
            evidence.field(QStringLiteral("candidates"), QStringLiteral("candidates %1").arg(QStringLiteral("%1").arg(consumers.candidatePages)));
            evidence.field(QStringLiteral("failures"), QStringLiteral("failures %1").arg(QStringLiteral("%1").arg(consumers.failed)));
            evidence.field(QStringLiteral("rejected"), QStringLiteral("rejected %1").arg(QStringLiteral("%1").arg(consumers.rejected)));
            evidence.field(QStringLiteral("interval"), QStringLiteral("interval %1 to %2").arg(QStringLiteral("%1").arg(consumers.started)).arg(QStringLiteral("%1").arg(consumers.finished)));
            evidence.field(QStringLiteral("Page-table provider"), QStringLiteral("Page-table provider %1").arg(QStringLiteral("%1").arg(status(consumers.tableStatus))));
            evidence.field(QStringLiteral("kernel-stack provider"), QStringLiteral("kernel-stack provider %1").arg(QStringLiteral("%1").arg(status(consumers.stackStatus))));
            evidence.field(QStringLiteral("Big Pool provider"), QStringLiteral("Big Pool provider %1").arg(QStringLiteral("%1").arg(status(consumers.bigPoolStatus))));
            evidence.field(QStringLiteral("thread creation identity"), QStringLiteral("thread creation identity %1").arg(QStringLiteral("%1").arg(consumers.threadCreationProviderAvailable ? L("Available") : L("Unavailable"))));
            evidence.field(QStringLiteral("lock owner provider"), QStringLiteral("lock owner provider %1").arg(QStringLiteral("%1").arg(consumers.lockOwnerProviderAvailable ? L("Available") : L("Unavailable"))));
            evidence.note(QStringLiteral("These relations retain native PFN witnesses and source identities. Thread objects are endpoint observations; pool tags do not identify a unique driver, and these bytes are not added to the physical ledger."));
        }
        evidence.field(QStringLiteral("Mapping status"), QStringLiteral("Mapping status %1").arg(QStringLiteral("%1").arg(status(maps.status))));
        evidence.field(QStringLiteral("driver available"), QStringLiteral("driver available %1").arg(QStringLiteral("%1").arg(maps.driverAvailable ? L("Yes") : L("No"))));
        evidence.field(QStringLiteral("cancelled"), QStringLiteral("cancelled %1").arg(QStringLiteral("%1").arg(maps.cancelled ? L("Yes") : L("No"))));
        evidence.field(QStringLiteral("budget reached"), QStringLiteral("budget reached %1").arg(QStringLiteral("%1").arg(maps.budgetReached ? L("Yes") : L("No"))));
    } else { evidence.note(QStringLiteral("Mapping resolution has not run. Large-page and per-PFN reference coverage is unavailable.")); }
    m_evidence->setDocument(evidence);
    refreshMetricAreaView();
}

bool PhysicalPageAttributionPage::hasMetricAreaData() const
{
    return m_scan && m_scan->accounting.expected && m_scan->accounting.reconciles();
}

void PhysicalPageAttributionPage::openMetricAreaView(int mode)
{
    if (!hasMetricAreaData()) return;
    if (!m_metricAreaWindow) {
        auto* window = new ks::ui::MetricAreaWindow(this);
        window->setObjectName(QStringLiteral("pfn_metric_area_window"));
        m_metricAreaWindow = window;
        m_metricAreaPresented.reset(); m_metricAreaPresentedMode = -1; m_metricAreaPresentedLabels.clear();
        const QPointer<PhysicalPageAttributionPage> owner(this);
        window->modeChanged = [owner](int) { if (owner) owner->refreshMetricAreaView(); };
        window->appearanceChanged = [owner] { if (owner) owner->refreshMetricAreaView(); };
    }
    if (mode < 0) mode = m_tabs->currentIndex() == 1 ? 3 : m_tabs->currentIndex() == 4 ? 4 : 0;
    m_metricAreaWindow->setModes({L("In-use physical pages by process"), L("Physical-page categories"), L("Physical-page states"),
        L("Backing identities"), L("Resolved consumers"), L("Unresolved consumers"), L("Consumer not applicable"), L("Observed object keys"), L("Observed physical bytes"), L("Active backing pages")}, qBound(0, mode, 9));
    refreshMetricAreaView();
    if (const auto window = m_metricAreaWindow) { window->show(); window->raise(); window->activateWindow(); }
}

void PhysicalPageAttributionPage::refreshMetricAreaView()
{
    const auto window = m_metricAreaWindow;
    const auto snapshot = m_scan;
    if (!window || !hasMetricAreaData()) return;
    const auto& counts = snapshot->accounting;
    const int mode = qBound(0, window->currentMode(), 9);
    const QStringList modes{L("In-use physical pages by process"), L("Physical-page categories"), L("Physical-page states"),
        L("Backing identities"), L("Resolved consumers"), L("Unresolved consumers"), L("Consumer not applicable"), L("Observed object keys"), L("Observed physical bytes"), L("Active backing pages")};
    window->setModes(modes, mode);
    const QString hint = mode == 0
        ? L("Process rectangles contain only lifetime-resolved private physical pages. System, shared and unresolved pages are separate. Double-click a process or backing block to expand it.")
        : mode == 3 || mode == 9 ? L("Areas use retained disjoint backing groups. Click a block to locate its group; groups omitted by the retention limit remain a separate remainder.")
        : mode >= 4 ? L("One consumer-coverage metric is shown at a time. Click a category to inspect its existing PFN evidence.")
        : L("Each physical page belongs to one displayed category. In category mode, click a block to inspect the existing PFN details. Double-click zooms in.");
    window->setSubject(mode == 9 ? L("Active backing pages") : mode == 0 || mode == 3 ? L("In-use physical-page ownership") : mode >= 4 ? L("Consumer coverage") : L("All physical pages"), L("Memory source"), mode == 0 || mode == 3 || mode == 9 ? QStringLiteral("PID") : QString(), hint);
    QString stateText = L("PFN ledger %1 | Collection interval %2 to %3 | %4")
        .arg(snapshot->epoch, snapshot->started, snapshot->finished, snapshot->complete ? L("Scan complete") : L("Partial / unavailable"));
    stateText += QStringLiteral("\n") + L("Coverage %1% | Unreadable %2 | Unscanned %3. Unknown and unscanned pages are not attributed to a process or driver.")
        .arg(100.0 * static_cast<double>(counts.valid) / static_cast<double>(counts.expected), 0, 'f', 2)
        .arg(bytes(counts.unreadable * pageBytes), bytes(counts.notScanned() * pageBytes));
    if (!snapshot->semanticsValidated) stateText += QStringLiteral("\n") + L("Classification semantics have not been validated on this Windows build.");
    if (m_latestAttemptFailed && m_lastAttempt != snapshot) stateText += QStringLiteral("\n") + L("Latest PFN attempt failed; showing the previous ledger.");
    if (m_job) stateText += QStringLiteral("\n") + L("A new PFN scan is running; this view retains the previous ledger.");
    if (mode == 0 || mode == 3) stateText += QStringLiteral("\n") + L("Area scope: in-use physical pages. Available %1; bad %2; unreadable %3; unscanned %4 are outside process area.")
        .arg(bytes(counts.availablePages * pageBytes), bytes(counts.bad() * pageBytes), bytes(counts.unreadable * pageBytes), bytes(counts.notScanned() * pageBytes));
    if (mode >= 4 && mode <= 8) stateText += QLatin1Char('\n') + L("Consumer coverage and object-key evidence are separate dimensions. View one metric at a time; do not add these areas to the physical-page ledger.");
    if (mode == 9) stateText += QLatin1Char('\n') + L("Area includes only active physical pages (state 6), a subset of in-use pages.");
    if (!m_metricAreaJob && m_metricAreaPresented.lock() == snapshot && m_metricAreaPresentedMode == mode && m_metricAreaPresentedLabels == modes) {
        window->updateState(stateText); return;
    }
    if (m_metricAreaJob && m_metricAreaJob->scan == snapshot && m_metricAreaJob->mode == mode && m_metricAreaJob->modes == modes) {
        m_metricAreaJob->state = stateText; return;
    }
    if (m_metricAreaJob) m_metricAreaJob->cancel.store(true);
    const auto job = std::make_shared<MetricAreaJob>(); job->scan = snapshot; job->mode = mode; job->modes = modes; job->state = stateText;
    m_metricAreaJob = job;
    window->updateState(L("Preparing the physical-page area view from the committed ledger..."));
    const auto text = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
    try { std::thread([job, text] {
        const auto* prior = pfnAreaText; pfnAreaText = &text;
        try {
            job->nodes = job->mode == 0 ? pfnProcessMetricAreaNodes(*job->scan, &job->cancel)
                : job->mode == 3 || job->mode == 9 ? pfnBackingMetricAreaNodes(*job->scan, &job->cancel, job->mode == 9)
                : job->mode >= 4 ? pfnCoverageMetricAreaNodes(*job->scan, job->mode) : pfnMetricAreaNodes(job->scan->accounting, job->mode - 1);
        } catch (...) { job->failed = true; }
        pfnAreaText = prior; job->done.store(true);
    }).detach(); } catch (...) { job->failed = true; job->done.store(true); }
}
void PhysicalPageAttributionPage::publishMetricAreaView(const std::shared_ptr<MetricAreaJob>& job)
{
    const auto window = m_metricAreaWindow; const auto snapshot = job->scan; const int mode = job->mode;
    if (!window || job->cancel.load() || m_scan != snapshot || window->currentMode() != mode) return;
    if (job->failed) { window->updateState(L("Physical-page area preparation failed; the previous chart is retained.")); return; }
    window->setPresentation(job->modes[mode], job->state, std::move(job->nodes));
    m_metricAreaPresented = snapshot; m_metricAreaPresentedMode = mode; m_metricAreaPresentedLabels = job->modes;
    const QPointer<PhysicalPageAttributionPage> owner(this);
    window->itemActivated = [owner, snapshot, mode](const QString& key) {
        if (!owner || owner->m_scan != snapshot || mode == 2) return;
        if (key.startsWith(QStringLiteral("group:")) || key.startsWith(QStringLiteral("group-state:")) || key.startsWith(QStringLiteral("group-other:"))) {
            bool valid = false; const auto index = key.section(QLatin1Char(':'), 1, 1).toULongLong(&valid);
            if (valid && index < snapshot->groups.size()) {
                const auto& group = snapshot->groups[static_cast<std::size_t>(index)];
                owner->m_areaFocusGroup = static_cast<std::size_t>(index);
                const QString search = owner->m_groupIndex && owner->m_groupIndex->scan == snapshot
                    ? owner->m_groupIndex->rows[static_cast<std::size_t>(index)].search : group.name.isEmpty() ? hex(group.key) : group.name;
                owner->m_filter->setText(search);
                owner->rebuildGroups();
                owner->m_tabs->setCurrentWidget(owner->m_groups);
            }
            return;
        }
        if (!key.startsWith(QStringLiteral("use:"))) return;
        bool valid = false; const int use = key.mid(4).toInt(&valid);
        if (valid && use >= 0 && use < static_cast<int>(useCount)) owner->focusCategory(use);
    };
}

void PhysicalPageAttributionPage::rebuildGroups()
{
    ++m_groupFilterRevision;
    if (m_groupFilterJob) { m_groupFilterJob->cancel.store(true); }
    m_groupProjectionDirty = false;
    m_groups->setEnabled(false);
    m_groupFilterPending = true;
    m_groupFilterTimer->stop();
    startGroupFilter();
}

void PhysicalPageAttributionPage::startGroupFilter()
{
    if (m_groupFilterJob || !m_groupFilterPending) { return; }
    m_groupFilterPending = false;
    if (!m_scan) { m_groupRows.clear(); m_groupProjectionDirty = true; applyGroupProjection(); return; }
    QStringList kinds;
    for (const auto name : useNames) { kinds.append(L(name)); }
    const auto unavailable = L("Unavailable");
    const auto hint = L(" [source hint; lifetime unverified]");
    const auto filter = m_filter->text().trimmed();
    const auto scan = m_scan;
    const auto cached = m_groupIndex;
    const auto job = std::make_shared<GroupFilterJob>();
    job->revision = m_groupFilterRevision;
    m_groupFilterJob = job;
    try { std::thread([job, scan, cached, kinds, unavailable, hint, filter] {
        try {
            auto index = cached;
            if (!index || index->scan != scan || index->kinds != kinds
                || index->unavailable != unavailable || index->hint != hint) {
                auto fresh = std::make_shared<GroupIndex>();
                fresh->scan = scan; fresh->kinds = kinds; fresh->unavailable = unavailable; fresh->hint = hint;
                fresh->rows.reserve(scan->groups.size());
                for (std::size_t i = 0; i < scan->groups.size(); ++i) {
                    if ((i & 63U) == 0 && job->cancel.load()) { break; }
                    const auto& group = scan->groups[i];
                    GroupIndex::Row row;
                    row.owner = group.name.isEmpty() ? (group.key ? hex(group.key) : unavailable) : group.name;
                    if (group.use == Use::Private && !group.name.isEmpty() && !group.ownerLifetimeVerified) { row.owner += hint; }
                    row.kind = kinds.value(static_cast<int>(group.use));
                    row.search = row.owner + row.kind + QString::number(group.pid);
                    fresh->rows.push_back(std::move(row));
                }
                index = std::move(fresh);
            }
            if (!job->cancel.load()) {
                job->index = index;
                for (std::size_t i = 0; i < index->rows.size() && job->matches.size() < 300; ++i) {
                    if ((i & 63U) == 0 && job->cancel.load()) { break; }
                    if (filter.isEmpty() || index->rows[i].search.contains(filter, Qt::CaseInsensitive)) { job->matches.push_back(i); }
                }
            }
        } catch (...) { job->failed = true; }
        job->done.store(true);
    }).detach(); } catch (...) { job->failed = true; job->done.store(true); }
}

void PhysicalPageAttributionPage::applyGroupProjection()
{
    if (!m_groupProjectionDirty || !m_groups->isVisible()) { return; }
    m_groupProjectionDirty = false;
    const auto* selected = m_groups->item(m_groups->currentRow(), 0);
    const auto selectedPfn = selected ? selected->data(Qt::UserRole).toULongLong() : 0;
    const bool hadSelection = selected != nullptr;
    const int scroll = m_groups->verticalScrollBar()->value();
    const QSignalBlocker blocker(m_groups);
    m_groups->setUpdatesEnabled(false);
    m_groups->setRowCount(0);
    int restored = -1;
    if (m_scan && m_groupIndex && m_groupIndex->scan == m_scan) {
        for (const auto index : m_groupRows) {
            const auto& group = m_scan->groups[index];
            const auto& labels = m_groupIndex->rows[index];
        const int row = m_groups->rowCount();
        m_groups->insertRow(row);
        auto* item = new QTableWidgetItem(labels.kind);
        item->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(group.firstPfn));
        m_groups->setItem(row, 0, item);
        auto* ownerItem = new QTableWidgetItem(labels.owner);
        QString ownerEvidence = L("Collection interval: %1 to %2 (%3 ms)").arg(m_scan->started, m_scan->finished).arg(m_scan->elapsedMs);
        if (group.pid) {
            ownerEvidence += QStringLiteral("\n") + L("Owner seen before / after: %1 / %2")
                .arg(group.ownerSeenBefore ? L("Yes") : L("No"), group.ownerSeenAfter ? L("Yes") : L("No"));
            ownerEvidence += QStringLiteral("\n") + L("Process lifetime verified: %1 | creation time: %2")
                .arg(group.ownerLifetimeVerified ? L("Yes") : L("No"), group.ownerCreateTime ? QString::number(group.ownerCreateTime) : L("Unavailable"));
        }
        if (m_mappingScan) { ownerEvidence += QStringLiteral("\n") + L("Mapping observations sampled at %1.").arg(m_mappingScan->sampledAt); }
        ownerItem->setToolTip(ownerEvidence);
        m_groups->setItem(row, 1, ownerItem);
        if (group.pid) { number(m_groups, row, 2, group.pid, false); }
        else { m_groups->setItem(row, 2, new QTableWidgetItem(L("Unavailable"))); }
        number(m_groups, row, 3, group.pages * pageBytes);
        number(m_groups, row, 4, group.activePages * pageBytes);
        m_groups->setItem(row, 5, new QTableWidgetItem(hex(group.firstPfn)));
        if (index == m_areaFocusGroup || (m_areaFocusGroup == static_cast<std::size_t>(-1) && hadSelection && group.firstPfn == selectedPfn)) { restored = row; }
    }
    }
    if (restored >= 0) { m_groups->setCurrentCell(restored, 0); m_areaFocusGroup = static_cast<std::size_t>(-1); }
    m_groups->verticalScrollBar()->setValue(scroll);
    m_groups->setUpdatesEnabled(true);
    m_groups->setEnabled(true);
}

void PhysicalPageAttributionPage::selectCategory(int use)
{
    if (!m_scan || use < 0 || use >= static_cast<int>(useCount)) { return; }
    m_selectedCategory = use;
    const auto& examples = m_scan->examples[static_cast<std::size_t>(use)];
    m_examples->setRowCount(static_cast<int>(examples.size()));
    for (std::size_t i = 0; i < examples.size(); ++i) {
        const int row = static_cast<int>(i);
        m_examples->setItem(row, 0, new QTableWidgetItem(hex(examples[i].first)));
        m_examples->setItem(row, 1, new QTableWidgetItem(L(stateNames[state(examples[i].second)])));
        m_examples->setItem(row, 2, new QTableWidgetItem(hex(examples[i].first * pageBytes)));
    }
    m_examples->resizeColumnsToContents();
}

void PhysicalPageAttributionPage::inspectPfn()
{
    if (m_inspection) { return; }
    std::uint64_t pfn = 0; // 编辑框里的 PFN，默认十六进制，0x 前缀可选。
    const bool ok = parsePfnText(m_pfn->text(), pfn);
    if (!ok || !m_scan || std::none_of(m_scan->ranges.begin(), m_scan->ranges.end(), [pfn](const Range& range) { return pfn >= range.first && pfn - range.first < range.count; })) {
        m_pageEvidence->setDocument(ks::ui::FieldDocument{}.note(L("Enter a PFN inside a collected NT RAM range. Physical address holes are not RAM.")));
        return;
    }
    m_inspection = std::make_shared<Inspection>();
    m_inspection->pfn = pfn;
    const auto job = m_inspection;
    m_inspectButton->setEnabled(false);
    try { std::thread([job] {
        try {
            ksword::ark::PfnQueryClient client;
            std::vector<KSWORD_ARK_PFN_IDENTITY> pages;
            job->status = client.pages(job->pfn, 1, pages);
            if (!pages.empty()) { job->identity = {pages[0].frame, pages[0].backing}; }
            job->use = classify(job->identity);
            if (job->status >= 0 && nativeUse(job->identity) == 0 && inUseState(state(job->identity))) {
                const auto original = job->identity;
                std::vector<KSWORD_ARK_PFN_OWNER> beforeOwners, afterOwners;
                const auto beforeStatus = client.owners(beforeOwners);
                job->ownerStatus = client.owners(afterOwners);
                pages.clear();
                job->status = client.pages(job->pfn, 1, pages);
                if (!pages.empty()) { job->identity = {pages[0].frame, pages[0].backing}; }
                job->use = classify(job->identity);
                const auto key = processKey(job->identity);
                const auto findOwner = [key](const auto& owners, QString& name, std::uint32_t& pid) {
                    bool found = false;
                    for (const auto& owner : owners) {
                        if (!key || owner.processKey != key) { continue; }
                        const auto end = std::find(std::begin(owner.imageName), std::end(owner.imageName), '\0');
                        const auto candidate = QString::fromLatin1(owner.imageName, static_cast<qsizetype>(end - owner.imageName));
                        if (found && (pid != owner.processId || candidate.compare(name, Qt::CaseInsensitive) != 0)) { return false; }
                        found = true; pid = owner.processId; name = candidate;
                    }
                    return found && !name.isEmpty();
                };
                QString beforeName, afterName; std::uint32_t beforePid = 0, afterPid = 0;
                job->ownerHintObserved = job->status >= 0 && beforeStatus >= 0 && job->ownerStatus >= 0
                    && original.frame == job->identity.frame && original.backing == job->identity.backing
                    && findOwner(beforeOwners, beforeName, beforePid) && findOwner(afterOwners, afterName, afterPid)
                    && beforePid == afterPid && beforeName.compare(afterName, Qt::CaseInsensitive) == 0;
                if (job->ownerHintObserved) {
                    // Endpoint names are hints: this on-demand query does not
                    // hold a process lifetime lease across its observations.
                    job->ownerPid = afterPid; job->ownerName = afterName;
                    job->ownerResolved = false;
                    job->use = classify(job->identity);
                }
                if (beforeStatus < 0 && job->ownerStatus >= 0) { job->ownerStatus = beforeStatus; }
            }
            job->sampledAt = QDateTime::currentDateTime().toString(Qt::ISODateWithMs);
        } catch (...) { job->status = static_cast<long>(0xC000009AUL); }
        job->done.store(true);
    }).detach(); } catch (...) { m_inspection.reset(); m_inspectButton->setEnabled(true); }
    // 页内进度行：查询线程已启动时显示忙碌滑块；结果由 poll() 取走时收起。
    if (m_inspection)
    {
        if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(this, pfnInspectProgressKey()))
        {
            strip->start(QStringLiteral("正在查询 PFN"));
        }
    }
}

void PhysicalPageAttributionPage::showMappings(std::uint64_t pfn)
{
    m_mappings->setRowCount(0);
    if (!m_mappingScan) { return; }
    const auto& rows = m_mappingScan->rows;
    auto first = std::lower_bound(rows.begin(), rows.end(), pfn, [](const Mapping& row, auto value) { return row.pfn < value; });
    auto last = first;
    while (last != rows.end() && last->pfn == pfn) { ++last; }
    auto document = m_pageEvidence->document();
    document.field(QStringLiteral("Observed mappings for this PFN"), QString::number(std::distance(first, last)));
    document.field(QStringLiteral("Mapping sample time"), m_mappingScan->sampledAt);
    document.note(L("First 300 mappings shown."));
    m_pageEvidence->setDocument(document);
    for (auto entry = first; entry != last && m_mappings->rowCount() < 300; ++entry) {
        const int row = m_mappings->rowCount();
        m_mappings->insertRow(row);
        const auto& backing = m_mappingScan->backing[entry->backingIndex];
        number(m_mappings, row, 0, entry->pid, false);
        m_mappings->setItem(row, 1, new QTableWidgetItem(hex(entry->address)));
        m_mappings->setItem(row, 2, new QTableWidgetItem(backing.process));
        m_mappings->setItem(row, 3, new QTableWidgetItem(backing.path));
        number(m_mappings, row, 4, entry->pageSize);
        m_mappings->setItem(row, 5, new QTableWidgetItem(entry->attributesKnown ? (entry->locked ? L("Yes") : L("No")) : L("Unavailable")));
        if (entry->attributesKnown) { number(m_mappings, row, 6, entry->shareCount, false); }
        else { m_mappings->setItem(row, 6, new QTableWidgetItem(L("Unavailable"))); }
        QString proof = backingProof(backing);
        if (entry->nativeIdentityKnown && nativeUse({entry->nativeFrame, entry->nativeBacking}) == 0
            && (backing.kind == MEM_MAPPED || backing.kind == MEM_IMAGE)) { proof += QStringLiteral(" | ") + L("Private mapped copy"); }
        m_mappings->setItem(row, 7, new QTableWidgetItem(proof));
        m_mappings->setItem(row, 8, new QTableWidgetItem(objectProof(backing)));
        m_mappings->setItem(row, 9, new QTableWidgetItem(entry->nativeIdentityKnown ? hex(entry->nativeBacking) : L("Unresolved")));
    }
    m_mappings->resizeColumnsToContents();
}

void PhysicalPageAttributionPage::exportEvidence()
{
    if (!m_scan || m_job || m_mappingJob || m_exportJob) { return; }
    const QPointer<PhysicalPageAttributionPage> page(this);
    const QString path = QFileDialog::getSaveFileName(this, L("Export PFN evidence"), QStringLiteral("pfn-evidence.json"), L("JSON files (*.json)"));
    if (page.isNull() || path.isEmpty()) { return; }
    if (!m_scan || m_job || m_mappingJob || m_exportJob) { return; }
    const auto normalizedFile = [](const QString& name) {
        const QFileInfo info(name);
        const QString canonical = info.canonicalFilePath();
        return canonical.isEmpty() ? info.absoluteFilePath() : canonical;
    };
    if (!m_scan->rawEvidencePath.isEmpty() && normalizedFile(path).compare(normalizedFile(m_scan->rawEvidencePath), Qt::CaseInsensitive) == 0) {
        m_summary->setText(L("Choose a manifest path different from the raw PFN evidence file.")); return;
    }
    m_exportJob = std::make_shared<ExportJob>(); m_exportJob->path = path;
    const auto job = m_exportJob;
    const auto scanPtr = m_scan;
    const auto mapsPtr = m_mappingScan;
    const auto lastAttempt = m_lastAttempt;
    const bool latestAttemptFailed = m_latestAttemptFailed, fullMappings = m_exportMappings->isChecked();
    const QString interpretation = m_evidence->plainText();
    const QJsonObject consumer = m_consumerPage->evidence();
    try { std::thread([job, scanPtr, mapsPtr, lastAttempt, latestAttemptFailed, fullMappings, interpretation, consumer, path] {
        struct Done { std::shared_ptr<ExportJob> job; ~Done() { job->done.store(true); } } done{job};
        try {
    const auto& scan = *scanPtr;
    QJsonObject root;
    root.insert(QStringLiteral("schema"), QStringLiteral("ksword.pfn.evidence"));
    root.insert(QStringLiteral("version"), 2);
    root.insert(QStringLiteral("pageBytes"), static_cast<int>(pageBytes));
    root.insert(QStringLiteral("started"), scan.started);
    root.insert(QStringLiteral("finished"), scan.finished);
    root.insert(QStringLiteral("complete"), scan.complete);
    root.insert(QStringLiteral("latestAttemptFailed"), latestAttemptFailed);
    if (latestAttemptFailed && lastAttempt && lastAttempt != scanPtr) {
        root.insert(QStringLiteral("failedAttemptFinished"), lastAttempt->finished);
        root.insert(QStringLiteral("failedAttemptRangeStatus"), status(lastAttempt->rangesStatus));
        root.insert(QStringLiteral("failedAttemptPageStatus"), status(lastAttempt->lastPageStatus));
    }
    root.insert(QStringLiteral("cancelled"), scan.cancelled);
    root.insert(QStringLiteral("reconciles"), scan.accounting.reconciles());
    root.insert(QStringLiteral("expectedPages"), QString::number(scan.accounting.expected));
    root.insert(QStringLiteral("unreadablePages"), QString::number(scan.accounting.unreadable));
    root.insert(QStringLiteral("unscannedPages"), QString::number(scan.accounting.notScanned()));
    root.insert(QStringLiteral("validPages"), QString::number(scan.accounting.valid));
    root.insert(QStringLiteral("unknownInUsePages"), QString::number(scan.accounting.inUse(Use::Unknown)));
    root.insert(QStringLiteral("recoveryQueries"), QString::number(scan.recoveryQueries));
    root.insert(QStringLiteral("recoveredPages"), QString::number(scan.recoveredPages));
    root.insert(QStringLiteral("resolvedPrivatePages"), QString::number(scan.resolvedPrivatePages));
    root.insert(QStringLiteral("unresolvedPrivatePages"), QString::number(scan.unresolvedPrivatePages));
    root.insert(QStringLiteral("ownerConflicts"), QString::number(scan.ownerConflicts));
    root.insert(QStringLiteral("ownersRechecked"), scan.ownersRechecked);
    root.insert(QStringLiteral("ownersRecheckStatus"), status(scan.ownersRecheckStatus));
    QJsonArray unknownUses;
    for (const auto& row : scan.accounting.unknownByNativeUse) {
        QJsonArray states;
        for (const auto amount : row) { states.append(QString::number(amount)); }
        unknownUses.append(states);
    }
    root.insert(QStringLiteral("unknownPagesByNativeUseAndState"), unknownUses);
    root.insert(QStringLiteral("interpretation"), interpretation);
    QJsonArray categories;
    for (std::size_t i = 0; i < useCount; ++i) {
        QJsonArray states;
        for (const auto pages : scan.accounting.byUseAndState[i]) { states.append(QString::number(pages)); }
        QJsonObject entry;
        entry.insert(QStringLiteral("use"), QString::fromLatin1(useNames[i]));
        entry.insert(QStringLiteral("pagesByState"), states);
        categories.append(entry);
    }
    root.insert(QStringLiteral("categories"), categories);
    QJsonArray ranges;
    for (const auto& range : scan.ranges) {
        QJsonObject entry;
        entry.insert(QStringLiteral("firstPfn"), hex(range.first));
        entry.insert(QStringLiteral("pageCount"), QString::number(range.count));
        ranges.append(entry);
    }
    root.insert(QStringLiteral("ranges"), ranges);
    QJsonArray groups;
    for (const auto& group : scan.groups) {
        QJsonObject entry;
        entry.insert(QStringLiteral("use"), QString::fromLatin1(useNames[static_cast<std::size_t>(group.use)]));
        entry.insert(QStringLiteral("key"), hex(group.key));
        entry.insert(QStringLiteral("pid"), static_cast<qint64>(group.pid));
        entry.insert(QStringLiteral("name"), group.name);
        entry.insert(QStringLiteral("pages"), QString::number(group.pages));
        entry.insert(QStringLiteral("activePages"), QString::number(group.activePages));
        entry.insert(QStringLiteral("ownerSeenBefore"), group.ownerSeenBefore);
        entry.insert(QStringLiteral("ownerSeenAfter"), group.ownerSeenAfter);
        entry.insert(QStringLiteral("ownerLifetimeVerified"), group.ownerLifetimeVerified);
        entry.insert(QStringLiteral("ownerCreateTime"), QString::number(group.ownerCreateTime));
        QJsonArray groupStates;
        for (const auto amount : group.pagesByState) { groupStates.append(QString::number(amount)); }
        entry.insert(QStringLiteral("pagesByState"), groupStates);
        entry.insert(QStringLiteral("firstPfn"), hex(group.firstPfn));
        groups.append(entry);
    }
    root.insert(QStringLiteral("groups"), groups);
    if (mapsPtr) {
        const auto& maps = *mapsPtr;
        QJsonObject mapping;
        mapping.insert(QStringLiteral("sampledAt"), maps.sampledAt);
        mapping.insert(QStringLiteral("virtualPagesProbed"), QString::number(maps.virtualPagesProbed));
        mapping.insert(QStringLiteral("regionQueryFailures"), static_cast<qint64>(maps.regionQueryFailures));
        mapping.insert(QStringLiteral("workingSetQueryFailures"), static_cast<qint64>(maps.workingSetQueryFailures));
        mapping.insert(QStringLiteral("workingSetProcesses"), static_cast<qint64>(maps.workingSetProcesses));
        mapping.insert(QStringLiteral("regionScannedProcesses"), static_cast<qint64>(maps.scannedProcesses));
        mapping.insert(QStringLiteral("changedMappings"), QString::number(maps.changedMappings));
        mapping.insert(QStringLiteral("conflictingFileKeys"), QString::number(maps.conflictingFileKeys));
        mapping.insert(QStringLiteral("cancelled"), maps.cancelled);
        mapping.insert(QStringLiteral("budgetReached"), maps.budgetReached);
        root.insert(QStringLiteral("mappingCoverage"), mapping);
    }

    root.insert(QStringLiteral("domain"), scan.domain);
    root.insert(QStringLiteral("epoch"), scan.epoch);
    root.insert(QStringLiteral("windowsBuild"), static_cast<qint64>(scan.windowsBuild));
    root.insert(QStringLiteral("windowsVersionKnown"), scan.windowsVersionKnown);
    root.insert(QStringLiteral("processArchitecture"), scan.processArchitecture);
    root.insert(QStringLiteral("nativeArchitecture"), scan.nativeArchitecture);
    root.insert(QStringLiteral("nativeAbi"), scan.nativeAbi);
    root.insert(QStringLiteral("nativeAbiObserved"), scan.nativeAbiObserved);
    root.insert(QStringLiteral("semanticsValidated"), scan.semanticsValidated);
    root.insert(QStringLiteral("semanticValidation"), scan.semanticValidation);
    root.insert(QStringLiteral("consumerEvidence"), consumer);
    const auto matrix = [](const auto& values) {
        QJsonArray rows;
        for (const auto& row : values) {
            QJsonArray cells; for (const auto count : row) { cells.append(QString::number(count)); } rows.append(cells);
        }
        return rows;
    };
    root.insert(QStringLiteral("ownerCoverage"), QJsonObject{{QStringLiteral("resolved"), matrix(scan.ownerCoverage.resolved)},
        {QStringLiteral("unresolved"), matrix(scan.ownerCoverage.unresolved)}, {QStringLiteral("notApplicable"), matrix(scan.ownerCoverage.notApplicable)},
        {QStringLiteral("objectKeyKnown"), matrix(scan.ownerCoverage.objectKeyKnown)}, {QStringLiteral("reconciles"), scan.ownerCoverage.reconciles(scan.accounting)}});
    QJsonArray batches;
    for (const auto& batch : scan.batches) {
        QJsonObject row{{QStringLiteral("ordinal"), QString::number(batch.ordinal)}, {QStringLiteral("operation"), batch.operation},
            {QStringLiteral("firstPfn"), hex(batch.firstPfn)}, {QStringLiteral("pageCount"), QString::number(batch.pageCount)},
            {QStringLiteral("started"), batch.started}, {QStringLiteral("finished"), batch.finished},
            {QStringLiteral("startUs"), QString::number(batch.startUs)}, {QStringLiteral("endUs"), QString::number(batch.endUs)},
            {QStringLiteral("status"), status(batch.status)}, {QStringLiteral("selectedPath"), batch.selectedPath},
            {QStringLiteral("driverInvoked"), batch.trace.driverInvoked}, {QStringLiteral("driverAvailable"), batch.trace.driverAvailable},
            {QStringLiteral("driverOperation"), static_cast<qint64>(batch.trace.driverOperation)},
            {QStringLiteral("driverStatus"), status(batch.trace.driverStatus)}, {QStringLiteral("driverTransportStatus"), status(batch.trace.driverTransportStatus)}};
        QJsonArray native;
        for (unsigned i = 0; i < batch.trace.nativeAttemptCount && i < batch.trace.nativeAttempts.size(); ++i) {
            const auto& attempt = batch.trace.nativeAttempts[i];
            native.append(QJsonObject{{QStringLiteral("informationClass"), static_cast<qint64>(attempt.informationClass)},
                {QStringLiteral("abiVersion"), static_cast<qint64>(attempt.abiVersion)}, {QStringLiteral("status"), status(attempt.status)},
                {QStringLiteral("invoked"), attempt.invoked}});
        }
        row.insert(QStringLiteral("nativeAttempts"), native); batches.append(row);
    }
    root.insert(QStringLiteral("queryBatches"), batches);
    root.insert(QStringLiteral("batchTimingOverflow"), QString::number(scan.batchTimingOverflow));
    root.insert(QStringLiteral("groupedOverflowPages"), QString::number(scan.groupedOverflowPages));
    root.insert(QStringLiteral("observer"), QJsonObject{{QStringLiteral("workingSetBefore"), QString::number(scan.observerWorkingSetBefore)},
        {QStringLiteral("workingSetAfter"), QString::number(scan.observerWorkingSetAfter)}, {QStringLiteral("workingSetMax"), QString::number(scan.observerWorkingSetMax)},
        {QStringLiteral("privateBefore"), QString::number(scan.observerPrivateBefore)}, {QStringLiteral("privateAfter"), QString::number(scan.observerPrivateAfter)},
        {QStringLiteral("privateMax"), QString::number(scan.observerPrivateMax)}, {QStringLiteral("beforeKnown"), scan.observerMemoryBeforeKnown},
        {QStringLiteral("afterKnown"), scan.observerMemoryAfterKnown}, {QStringLiteral("samples"), QString::number(scan.observerMemorySamples)},
        {QStringLiteral("rawEncodedBufferPeak"), QString::number(scan.rawBufferPeakBytes)}});
    const QString exportId = QUuid::createUuid().toString(QUuid::Id128);
    QJsonObject raw{{QStringLiteral("requested"), scan.rawEvidenceRequested}, {QStringLiteral("finalized"), scan.rawEvidenceFinalized},
        {QStringLiteral("complete"), scan.rawEvidenceComplete}, {QStringLiteral("failed"), scan.rawEvidenceFailed},
        {QStringLiteral("error"), scan.rawEvidenceError}, {QStringLiteral("ledgerPages"), QString::number(scan.rawEvidenceLedgerPages)}};
    if (scan.rawEvidenceRequested) {
        QFile source(scan.rawEvidencePath);
        const QFileInfo before(scan.rawEvidencePath);
        if (!source.open(QIODevice::ReadOnly) || before.size() != static_cast<qint64>(scan.rawEvidenceBytes)) {
            job->error = QStringLiteral("Retained raw PFN evidence is missing or has changed"); return;
        }
        const auto headerBytes = source.readLine(8 * 1024 * 1024 + 1);
        const auto headerDocument = QJsonDocument::fromJson(headerBytes);
        const auto header = headerDocument.object();
        if (!headerBytes.endsWith('\n') || !headerDocument.isObject()
            || header.value(QStringLiteral("schema")).toString() != QStringLiteral("ksword.pfn.raw")
            || header.value(QStringLiteral("version")).toInt() != 2
            || header.value(QStringLiteral("kind")).toString() != QStringLiteral("header")
            || header.value(QStringLiteral("domain")).toString() != scan.domain
            || header.value(QStringLiteral("epoch")).toString() != scan.epoch || !source.seek(0)) {
            job->error = QStringLiteral("Retained raw PFN evidence belongs to a different or invalid capture"); return;
        }
        const QString sidecar = path + QStringLiteral(".raw-") + exportId + QStringLiteral(".jsonl");
        QSaveFile copy(sidecar); QCryptographicHash hash(QCryptographicHash::Sha256);
        if (!copy.open(QIODevice::WriteOnly)) { job->error = copy.errorString(); return; }
        while (!source.atEnd() && !job->cancel.load()) {
            const auto chunk = source.read(1024 * 1024);
            if (chunk.isEmpty() && source.error() != QFileDevice::NoError) { job->error = source.errorString(); return; }
            if (copy.write(chunk) != chunk.size()) { job->error = copy.errorString(); return; }
            hash.addData(chunk);
        }
        const QFileInfo after(scan.rawEvidencePath);
        if (job->cancel.load()) { job->error = QStringLiteral("Evidence export cancelled"); return; }
        if (after.size() != before.size() || after.lastModified() != before.lastModified()) {
            job->error = QStringLiteral("Retained raw PFN evidence changed during export"); return;
        }
        if (!copy.commit()) { job->error = copy.errorString(); return; }
        raw.insert(QStringLiteral("file"), QFileInfo(sidecar).fileName());
        raw.insert(QStringLiteral("sha256"), QString::fromLatin1(hash.result().toHex()));
        raw.insert(QStringLiteral("bytes"), QString::number(before.size()));
    }
    root.insert(QStringLiteral("rawPfnEvidence"), raw);
    if (mapsPtr) {
        const auto& maps = *mapsPtr;
        QJsonObject metadata{{QStringLiteral("domain"), maps.domain}, {QStringLiteral("epoch"), maps.epoch},
            {QStringLiteral("ledgerContextEpoch"), maps.ledgerContextEpoch}, {QStringLiteral("started"), maps.sampledAt}, {QStringLiteral("finished"), maps.finished},
            {QStringLiteral("retainedRows"), QString::number(maps.rows.size())}, {QStringLiteral("retainedObjects"), QString::number(maps.backing.size())},
            {QStringLiteral("objectQueries"), static_cast<qint64>(maps.objectQueries)}, {QStringLiteral("verifiedObjectRelations"), static_cast<qint64>(maps.verifiedObjectRelations)},
            {QStringLiteral("objectBudgetReached"), maps.objectBudgetReached}, {QStringLiteral("cacheFileNameProviderStatus"), status(maps.cacheFileNameProviderStatus)},
            {QStringLiteral("anonymousSectionProviderStatus"), status(maps.anonymousSectionProviderStatus)},
            {QStringLiteral("cancelled"), maps.cancelled}, {QStringLiteral("budgetReached"), maps.budgetReached},
            {QStringLiteral("failedAllocation"), maps.failedAllocation}, {QStringLiteral("fullRetainedMappingExportRequested"), fullMappings},
            {QStringLiteral("tested"), QString::number(maps.tested)}, {QStringLiteral("failed"), QString::number(maps.failed)},
            {QStringLiteral("distinct"), QString::number(maps.distinct)}, {QStringLiteral("large"), QString::number(maps.large)},
            {QStringLiteral("locked"), QString::number(maps.locked)}, {QStringLiteral("multiplyMapped"), QString::number(maps.multiplyMapped)},
            {QStringLiteral("identityConflicted"), QString::number(maps.identityConflicted)},
            {QStringLiteral("virtualPagesProbed"), QString::number(maps.virtualPagesProbed)}, {QStringLiteral("changedMappings"), QString::number(maps.changedMappings)},
            {QStringLiteral("conflictingFileKeys"), QString::number(maps.conflictingFileKeys)},
            {QStringLiteral("regionQueryFailures"), static_cast<qint64>(maps.regionQueryFailures)}, {QStringLiteral("workingSetQueryFailures"), static_cast<qint64>(maps.workingSetQueryFailures)},
            {QStringLiteral("processes"), static_cast<qint64>(maps.processes)}, {QStringLiteral("inaccessible"), static_cast<qint64>(maps.inaccessible)},
            {QStringLiteral("workingSetProcesses"), static_cast<qint64>(maps.workingSetProcesses)}, {QStringLiteral("regionScannedProcesses"), static_cast<qint64>(maps.scannedProcesses)},
            {QStringLiteral("status"), status(maps.status)}, {QStringLiteral("driverAvailable"), maps.driverAvailable},
            {QStringLiteral("observer"), QJsonObject{{QStringLiteral("known"), maps.observerMemoryKnown},
                {QStringLiteral("beforeKnown"), maps.observerBeforeKnown}, {QStringLiteral("afterKnown"), maps.observerAfterKnown},
                {QStringLiteral("workingSetBefore"), QString::number(maps.observerWorkingSetBefore)}, {QStringLiteral("workingSetAfter"), QString::number(maps.observerWorkingSetAfter)},
                {QStringLiteral("workingSetMax"), QString::number(maps.observerWorkingSetMax)}, {QStringLiteral("privateBefore"), QString::number(maps.observerPrivateBefore)},
                {QStringLiteral("privateAfter"), QString::number(maps.observerPrivateAfter)}, {QStringLiteral("privateMax"), QString::number(maps.observerPrivateMax)},
                {QStringLiteral("samples"), static_cast<qint64>(maps.observerMemorySamples)}, {QStringLiteral("sampledMaximumOnly"), maps.observerMemoryPeakIsSampled}}},
            {QStringLiteral("limits"), QJsonObject{{QStringLiteral("mappingRows"), 2097152}, {QStringLiteral("virtualPageProbes"), 16777216},
                {QStringLiteral("recordBytes"), 8 * 1024 * 1024}, {QStringLiteral("backingChunkRows"), 16}, {QStringLiteral("mappingChunkRows"), 4096}}}};
        if (fullMappings) {
            const QString sidecar = path + QStringLiteral(".mappings-") + exportId + QStringLiteral(".jsonl");
            QSaveFile file(sidecar); QCryptographicHash hash(QCryptographicHash::Sha256);
            if (!file.open(QIODevice::WriteOnly)) { job->error = file.errorString(); return; }
            const auto write = [&](QJsonObject record) {
                record.insert(QStringLiteral("schema"), QStringLiteral("ksword.pfn.mappings"));
                record.insert(QStringLiteral("version"), 1); record.insert(QStringLiteral("domain"), maps.domain);
                record.insert(QStringLiteral("epoch"), maps.epoch); record.insert(QStringLiteral("ledgerContextEpoch"), maps.ledgerContextEpoch);
                const auto data = QJsonDocument(record).toJson(QJsonDocument::Compact) + '\n';
                if (data.size() > 8 * 1024 * 1024 || job->cancel.load() || file.write(data) != data.size()) {
                    job->error = job->cancel.load() ? QStringLiteral("Evidence export cancelled") : QStringLiteral("Mapping evidence write failed or exceeded its record bound");
                    return false;
                }
                hash.addData(data); return true;
            };
            auto header = metadata; header.insert(QStringLiteral("kind"), QStringLiteral("header"));
            if (!write(header)) { return; }
            for (std::size_t first = 0; first < maps.backing.size(); first += 16) {
                QJsonArray rows;
                for (std::size_t i = first; i < std::min(first + 16, maps.backing.size()); ++i) {
                    const auto& b = maps.backing[i];
                    rows.append(QJsonObject{{QStringLiteral("index"), QString::number(i)}, {QStringLiteral("pid"), static_cast<qint64>(b.pid)},
                        {QStringLiteral("processCreateTime"), QString::number(b.processCreateTime)}, {QStringLiteral("process"), b.process},
                        {QStringLiteral("path"), b.path}, {QStringLiteral("regionKind"), static_cast<qint64>(b.kind)},
                        {QStringLiteral("allocationBase"), hex(b.allocationBase)}, {QStringLiteral("regionBase"), hex(b.regionBase)}, {QStringLiteral("regionSize"), QString::number(b.regionSize)},
                        {QStringLiteral("pathStatus"), static_cast<int>(b.pathStatus)}, {QStringLiteral("pathError"), static_cast<qint64>(b.pathError)},
                        {QStringLiteral("regionInformationKnown"), b.regionInformationKnown}, {QStringLiteral("mappedPageFile"), b.mappedPageFile},
                        {QStringLiteral("mappedDataFile"), b.mappedDataFile}, {QStringLiteral("mappedImage"), b.mappedImage}, {QStringLiteral("mappedPhysical"), b.mappedPhysical},
                        {QStringLiteral("objectSource"), static_cast<int>(b.objectSource)}, {QStringLiteral("sectionObject"), hex(b.sectionObject)},
                        {QStringLiteral("controlArea"), hex(b.controlArea)}, {QStringLiteral("objectStatus"), status(b.objectStatus)},
                        {QStringLiteral("objectQueryStatus"), static_cast<qint64>(b.objectQueryStatus)}, {QStringLiteral("objectFieldFlags"), static_cast<qint64>(b.objectFieldFlags)},
                        {QStringLiteral("objectCapabilityMask"), hex(b.objectCapabilityMask)}, {QStringLiteral("creatorKnown"), b.creatorKnown},
                        {QStringLiteral("objectWitnessPfn"), hex(b.objectWitnessPfn)}, {QStringLiteral("objectWitnessVa"), hex(b.objectWitnessVa)},
                        {QStringLiteral("objectEvidence"), objectEvidenceJson(b.objectEvidence)}});
                }
                if (!write(QJsonObject{{QStringLiteral("kind"), QStringLiteral("backing_chunk")}, {QStringLiteral("firstIndex"), QString::number(first)}, {QStringLiteral("rows"), rows}})) { return; }
            }
            for (std::size_t first = 0; first < maps.rows.size(); first += 4096) {
                QJsonArray rows;
                for (std::size_t i = first; i < std::min(first + 4096, maps.rows.size()); ++i) {
                    const auto& m = maps.rows[i];
                    rows.append(QJsonObject{{QStringLiteral("pfn"), hex(m.pfn)}, {QStringLiteral("va"), hex(m.address)},
                        {QStringLiteral("pid"), static_cast<qint64>(m.pid)}, {QStringLiteral("processCreateTime"), QString::number(m.processCreateTime)},
                        {QStringLiteral("backingIndex"), static_cast<qint64>(m.backingIndex)}, {QStringLiteral("pageSize"), QString::number(m.pageSize)},
                        {QStringLiteral("locked"), m.locked}, {QStringLiteral("shared"), m.shared}, {QStringLiteral("shareCount"), static_cast<qint64>(m.shareCount)},
                        {QStringLiteral("attributesKnown"), m.attributesKnown}, {QStringLiteral("pfnRevalidated"), m.pfnRevalidated},
                        {QStringLiteral("nativeIdentityKnown"), m.nativeIdentityKnown}, {QStringLiteral("nativeFrameBefore"), hex(m.nativeFrameBefore)},
                        {QStringLiteral("nativeBackingBefore"), hex(m.nativeBackingBefore)}, {QStringLiteral("nativeFrame"), hex(m.nativeFrame)},
                        {QStringLiteral("nativeBacking"), hex(m.nativeBacking)}, {QStringLiteral("nativeFileKey"), hex(m.nativeFileKey)},
                        {QStringLiteral("nativeBeforeStatus"), status(m.nativeBeforeStatus)}, {QStringLiteral("nativeAfterStatus"), status(m.nativeAfterStatus)},
                        {QStringLiteral("mappingBeforeStatus"), status(m.mappingBeforeStatus)}, {QStringLiteral("mappingAfterStatus"), status(m.mappingAfterStatus)}});
                }
                if (!write(QJsonObject{{QStringLiteral("kind"), QStringLiteral("mapping_chunk")}, {QStringLiteral("firstIndex"), QString::number(first)}, {QStringLiteral("rows"), rows}})) { return; }
                job->rows.store(std::min(first + 4096, maps.rows.size()));
            }
            if (maps.consumers) {
                const auto& c = *maps.consumers;
                QJsonArray rows;
                for (const auto& r : c.relations) {
                    rows.append(QJsonObject{{QStringLiteral("kind"), static_cast<int>(r.kind)}, {QStringLiteral("pfn"), hex(r.pfn)},
                        {QStringLiteral("pid"), static_cast<qint64>(r.pid)}, {QStringLiteral("tid"), static_cast<qint64>(r.tid)},
                        {QStringLiteral("processCreateTime"), QString::number(r.processCreateTime)}, {QStringLiteral("processWitnessVa"), hex(r.processWitnessVa)},
                        {QStringLiteral("processWitnessPfn"), hex(r.processWitnessPfn)}, {QStringLiteral("threadObject"), hex(r.threadObject)},
                        {QStringLiteral("tableLevels"), static_cast<qint64>(r.tableLevels)}, {QStringLiteral("tag"), static_cast<qint64>(r.tag)},
                        {QStringLiteral("allocationVa"), hex(r.allocationVa)}, {QStringLiteral("allocationBytes"), QString::number(r.allocationBytes)},
                        {QStringLiteral("virtualAddress"), hex(r.virtualAddress)},
                        {QStringLiteral("nativeFrameBefore"), hex(r.nativeFrameBefore)}, {QStringLiteral("nativeBackingBefore"), hex(r.nativeBackingBefore)},
                        {QStringLiteral("nativeFrame"), hex(r.nativeFrame)}, {QStringLiteral("nativeBacking"), hex(r.nativeBacking)},
                        {QStringLiteral("processIdentityRevalidated"), r.processIdentityRevalidated}, {QStringLiteral("threadObjectRevalidated"), r.threadObjectRevalidated},
                        {QStringLiteral("threadCreationTimeKnown"), r.threadCreationTimeKnown}, {QStringLiteral("driverModuleKnown"), r.driverModuleKnown},
                        {QStringLiteral("translationBefore"), translationJson(r.translationBefore)}, {QStringLiteral("translationAfter"), translationJson(r.translationAfter)},
                        {QStringLiteral("translationFinal"), translationJson(r.translationFinal)}, {QStringLiteral("processWitnessBefore"), witnessJson(r.processWitnessBefore)},
                        {QStringLiteral("processWitnessAfter"), witnessJson(r.processWitnessAfter)}, {QStringLiteral("stackBefore"), stackJson(r.stackBefore)},
                        {QStringLiteral("stackAfter"), stackJson(r.stackAfter)}, {QStringLiteral("poolBefore"), poolJson(r.poolBefore)}, {QStringLiteral("poolAfter"), poolJson(r.poolAfter)}});
                }
                QJsonObject record{{QStringLiteral("kind"), QStringLiteral("consumer_relations")}, {QStringLiteral("observationEpoch"), c.epoch},
                    {QStringLiteral("observationDomain"), c.domain}, {QStringLiteral("ledgerContextEpoch"), c.ledgerContextEpoch},
                    {QStringLiteral("observationContextOnly"), true}, {QStringLiteral("tableProcesses"), static_cast<qint64>(c.tableProcesses)},
                    {QStringLiteral("threads"), static_cast<qint64>(c.threads)}, {QStringLiteral("bigPoolAllocations"), static_cast<qint64>(c.bigPoolAllocations)},
                    {QStringLiteral("started"), c.started}, {QStringLiteral("finished"), c.finished}, {QStringLiteral("rows"), rows},
                    {QStringLiteral("tableStatus"), status(c.tableStatus)}, {QStringLiteral("stackStatus"), status(c.stackStatus)},
                    {QStringLiteral("bigPoolStatus"), status(c.bigPoolStatus)}, {QStringLiteral("bigPoolRecheckStatus"), status(c.bigPoolRecheckStatus)},
                    {QStringLiteral("candidatePages"), QString::number(c.candidatePages)}, {QStringLiteral("failed"), QString::number(c.failed)},
                    {QStringLiteral("rejected"), QString::number(c.rejected)}, {QStringLiteral("distinct"), QString::number(c.distinct)},
                    {QStringLiteral("budgetReached"), c.budgetReached},
                    {QStringLiteral("cancelled"), c.cancelled}, {QStringLiteral("threadCreationProviderAvailable"), c.threadCreationProviderAvailable},
                    {QStringLiteral("lockOwnerProviderAvailable"), c.lockOwnerProviderAvailable}};
                if (!write(record)) { return; }
            }
            if (!write(QJsonObject{{QStringLiteral("kind"), QStringLiteral("footer")}, {QStringLiteral("retainedRowsWritten"), QString::number(maps.rows.size())},
                {QStringLiteral("retainedObjectsWritten"), QString::number(maps.backing.size())}, {QStringLiteral("retainedExportComplete"), true},
                {QStringLiteral("systemReferenceCoverageComplete"), false}})) { return; }
            if (!file.commit()) { job->error = file.errorString(); return; }
            metadata.insert(QStringLiteral("file"), QFileInfo(sidecar).fileName());
            metadata.insert(QStringLiteral("sha256"), QString::fromLatin1(hash.result().toHex()));
            metadata.insert(QStringLiteral("retainedExportComplete"), true);
        } else { metadata.insert(QStringLiteral("retainedExportComplete"), false); }
        root.insert(QStringLiteral("mappingEvidence"), metadata);
    }

    if (job->cancel.load()) { job->error = QStringLiteral("Evidence export cancelled"); return; }
    QSaveFile file(path); const auto data = QJsonDocument(root).toJson(QJsonDocument::Indented);
    if (!file.open(QIODevice::WriteOnly) || file.write(data) != data.size() || !file.commit()) { job->error = file.errorString(); return; }
    job->saved = true;
        } catch (...) { job->error = QStringLiteral("Evidence export worker failed"); }
    }).detach(); } catch (...) { m_exportJob.reset(); m_summary->setText(L("Unable to start evidence export.")); }
    // 页内进度行：导出线程已启动时显示忙碌滑块与用时（已写行数留在摘要文字里）；
    // 线程没能启动时 m_exportJob 已清空，随后的 poll() 会立即收起进度行。
    if (m_exportJob && m_progress != nullptr)
    {
        m_progress->start(QStringLiteral("正在导出 PFN 证据"));
    }
    poll();
}
