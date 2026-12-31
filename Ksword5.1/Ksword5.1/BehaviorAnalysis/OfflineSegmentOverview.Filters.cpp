#include "../Framework.h"
#include "OfflineSegmentOverview.h"
#include "SegmentEtwFilterProjection.h"
#include "../MainWindow.h"
#include "../MonitorDock/MonitorDock.h"
#include "../MonitorDock/WinAPIDock.h"
#include "../MonitorDock/WinAPIFilterRules.h"
#include "../NetworkDock/NetworkDock.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/DetailLayoutHost.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/TableContextMenu.h"
#include "../UI/TableCompleteExport.h"
#include "../UI/ThemedMessageBox.h"
#include "../UI/UI_All.h"
#include "../theme.h"

#include <QDialog>
#include <QDialogButtonBox>
#include <QHostAddress>
#include <QItemSelectionModel>
#include <QLabel>
#include <QMenu>
#include <QPersistentModelIndex>
#include <QTableView>
#include <QTabWidget>
#include <QVBoxLayout>
#include <algorithm>

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    // 仅保存原页面身份和原编译器生成的屏蔽谓词；无采集线程、规则解析或新文件格式。
    class OverviewMonitorFilters final
    {
    public:
        QPointer<MonitorDock> monitor; // 原监控Dock，API和ETW配置的唯一owner。
        QPointer<WinAPIDock> api; // 监控Dock惰性创建的同一个API页。
        QPointer<NetworkDock> network; // 主窗口已经登记的网络页。
        std::vector<MonitorDock::EtwFilterStageCompiledSnapshot> exclusions; // 原详细规则解释器的额外AND屏蔽条件。
    };

    namespace
    {
        // 输入子页，返回现有父链上的指定业务owner；不遍历隐藏页面或新建业务实例。
        template<class Owner>
        Owner* ParentOwner(QWidget* page)
        {
            for (auto* parent = page->parentWidget(); parent; parent = parent->parentWidget())
            {
                if (auto* owner = qobject_cast<Owner*>(parent))
                {
                    return owner;
                }
            }
            return nullptr;
        }

        // 将原网络地址转换为旧流量规则接收的数值文本，不更改端点或归属语义。
        std::string AddressText(const SegmentNetworkEvidence& evidence, bool local)
        {
            namespace archive = ks::cli::behavior_analysis::archive;
            const auto& flow = evidence.flow.observation; // 原归档中的方向决定本地和远端。
            const bool source = (flow.direction == archive::NetworkDirection::Outbound) == local;
            const auto& bytes = (source ? flow.sourceField : flow.destinationField).address; // 网络字节序。
            QHostAddress address; // 与原页面一致的标准数值地址格式。
            if (flow.family == archive::NetworkFamily::IPv4)
            {
                address.setAddress((quint32(bytes[0]) << 24) | (quint32(bytes[1]) << 16)
                    | (quint32(bytes[2]) << 8) | quint32(bytes[3]));
            }
            else
            {
                Q_IPV6ADDR ipv6{}; // IPv6地址不转换为IPv4范围。
                std::copy(bytes.begin(), bytes.end(), ipv6.c);
                address.setAddress(ipv6);
            }
            return address.toString().toStdString();
        }

        // 适配既有流量解释器；缺失端口/原始包长不能当作观测到零而匹配条件。
        bool MatchesNetwork(const SegmentNetworkEvidence& evidence,
            const std::vector<ks::r3::monitor::TrafficFilterGroup>& groups)
        {
            namespace archive = ks::cli::behavior_analysis::archive;
            const auto& flow = evidence.flow.observation; // 已核验的归档元数据。
            const bool outbound = flow.direction == archive::NetworkDirection::Outbound;
            const auto& local = outbound ? flow.sourceField : flow.destinationField; // 已采本地端点。
            const auto& remote = outbound ? flow.destinationField : flow.sourceField; // 已采远端端点。
            ks::network::PacketRecord packet{}; // 仅适配输入，未采字段不补造业务值。
            packet.processId = flow.processId;
            packet.localAddress = AddressText(evidence, true);
            packet.remoteAddress = AddressText(evidence, false);
            packet.localPort = local.port.value_or(0);
            packet.remotePort = remote.port.value_or(0);
            const auto& capture = evidence.flow.capture; // 包长条件只接受IP包原长。
            const bool packetLengthKnown = capture.layer == archive::NetworkCaptureLayer::IpPacket
                && capture.originalLength && *capture.originalLength <= UINT32_MAX;
            packet.totalPacketSize = packetLengthKnown ? static_cast<std::uint32_t>(*capture.originalLength) : 0;
            bool constrained = false; // 原语义：所有组空/禁用时显示全部。
            std::vector<ks::r3::monitor::TrafficFilterGroup> comparable; // 仅排除本档缺字段的组，匹配仍交原解释器。
            for (const auto& group : groups)
            {
                if (!group.enabled || !group.hasAnyCondition())
                {
                    continue;
                }
                constrained = true;
                if ((!local.port && !group.localPortRangeList.empty())
                    || (!remote.port && !group.remotePortRangeList.empty())
                    || (!packetLengthKnown && !group.packetSizeRangeList.empty()))
                {
                    continue;
                }
                comparable.push_back(group);
            }
            return !constrained || (!comparable.empty() && NetworkDock::matchesTrafficFilter(comparable, packet));
        }

        // 原ETW页以解码行匹配；优先使用归档或实时行已经生成的原MonitorDock投影。
        MonitorDock::EtwCapturedEventRow EtwFilterRow(const SegmentRow& row)
        {
            if (row.archivedEtw && row.archivedEtw->filterProjection)
            {
                return row.archivedEtw->filterProjection->row();
            }
            MonitorDock::EtwCapturedEventRow event; // 原筛选器的输入值对象，无现场查询。
            if (!row.liveEtw)
            {
                return event;
            }
            event.providerGuid = row.liveEtw->provider;
            event.eventId = row.liveEtw->eventId;
            event.opcode = row.liveEtw->opcode;
            event.timestampValue = row.liveEtw->fileTime;
            event.headerPid = row.pid.value_or(0);
            event.headerTid = row.tid.value_or(0);
            return event;
        }
    }

    // GUI线程从原页面冻结已应用规则；事件绘制/过滤只调用值谓词。
    void OfflineSegmentOverview::refreshMonitorFilters()
    {
        if (!m_monitorFilters)
        {
            m_monitorFilters = std::make_shared<OverviewMonitorFilters>();
            m_monitorFilters->monitor = ParentOwner<MonitorDock>(this); // 首次有结果时才取原筛选owner，构造空页不提前加载。
            if (m_monitorFilters->monitor)
            {
                m_monitorFilters->api = m_monitorFilters->monitor->winApiFilterOwner();
            }
        }
        if (!m_monitorFilters->network && m_snapshot && std::any_of(m_snapshot->rows.cbegin(), m_snapshot->rows.cend(),
            [](const SegmentRow& row) { return row.network.has_value(); }))
        {
            auto* main = ParentOwner<MainWindow>(this); // 首次真实流量结果复用已保存配置，不要求先打开弹窗。
            m_monitorFilters->network = main ? main->networkFilterOwner() : nullptr;
        }
        const auto& state = *m_monitorFilters; // 原owner可能已销毁，QPointer不延长其生命周期。
        const auto api = state.api ? state.api->eventFilterSnapshot() : nullptr; // 原前后置规则同一份快照。
        const auto etw = state.monitor ? state.monitor->etwFilterSnapshot(MonitorDock::EtwFilterStage::Post)
            : MonitorDock::EtwFilterStageCompiledSnapshot{}; // 原后置规则不停止采集。
        const auto groups = state.network ? state.network->trafficFilterSnapshot()
            : std::vector<ks::r3::monitor::TrafficFilterGroup>{}; // 与流量页相同已应用规则。
        m_monitorRowMatches = [api, etw, groups, exclusions = state.exclusions](const SegmentRow& row)
        {
            if (row.archivedApi && api && !row.archivedApi->module.isEmpty()
                && api->rejects(row.archivedApi->module, row.archivedApi->api, false))
            {
                return false;
            }
            if (row.liveEtw || (row.archivedEtw && row.archivedEtw->filterProjection))
            {
                const auto event = EtwFilterRow(row); // 原头字段适配一次，供全部原编译条件匹配。
                if (!MonitorDock::matchesEtwFilter(etw, event))
                {
                    return false;
                }
                for (const auto& exclusion : exclusions)
                {
                    if (!MonitorDock::matchesEtwFilter(exclusion, event))
                    {
                        return false;
                    }
                }
            }
            return !row.network || MatchesNetwork(*row.network, groups);
        };
    }

    // 输入无，输出清空临时屏蔽；持久化规则由原筛选器独立管理，不在此撤销。
    void OfflineSegmentOverview::clearMonitorExclusions()
    {
        if (m_monitorFilters)
        {
            m_monitorFilters->exclusions.clear();
        }
    }

    // 导航：行为分析→筛选器；二级配置窗口，Tab正文/文件操作完全借用原筛选UI。
    void OfflineSegmentOverview::showMonitorFilters()
    {
        if (m_monitorFiltersWindow)
        {
            m_monitorFiltersWindow->show();
            m_monitorFiltersWindow->raise();
            return;
        }
        if (!m_monitorFilters)
        {
            m_monitorFilters = std::make_shared<OverviewMonitorFilters>();
        }
        auto& state = *m_monitorFilters; // 原页继续管理草稿、应用与持久化。
        state.monitor = ParentOwner<MonitorDock>(this);
        state.api = state.monitor ? state.monitor->winApiFilterOwner() : nullptr;
        auto* main = ParentOwner<MainWindow>(this); // 只通过主窗口正式惰性入口取网络owner。
        state.network = main ? main->networkFilterOwner() : nullptr;
        auto* dialog = new QDialog(this); // 仅一个配置宿主，不创建第二业务模型。
        m_monitorFiltersWindow = dialog;
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle(sourceText(QStringLiteral("筛选器")));
        ks::ui::StyleSecondaryManagerWindow(dialog); // 原三页已拥有编辑/滚动结构；共享外壳只管理主题与顶部导航。
        auto* layout = new QVBoxLayout(dialog); // 窗口四边留白由这一层负责。
        ks::ui::StyleSecondaryContentLayout(layout);
        auto* tabs = new QTabWidget(dialog); // 对应既有三个筛选器，不嵌入采集或结果页。
        ks::ui::StyleSecondaryTabs(tabs);
        const auto add = [tabs](QWidget* panel, const QString& title)
        {
            if (!panel)
            {
                auto* unavailable = new QLabel(sourceText(QStringLiteral("这个筛选器暂时打不开，可能正在其它窗口编辑；关闭那个窗口后重试。")), tabs);
                unavailable->setWordWrap(true);
                panel = unavailable;
            }
            tabs->addTab(panel, title);
        };
        add(state.api ? state.api->borrowEventFilterPanel(dialog, tabs) : nullptr, QStringLiteral("API Monitor"));
        add(state.monitor ? state.monitor->borrowEtwFilterPanel(dialog, tabs) : nullptr, QStringLiteral("ETW"));
        add(state.network ? state.network->borrowTrafficFilterPanel(dialog, tabs) : nullptr, sourceText(QStringLiteral("流量")));
        layout->addWidget(tabs, 1);
        auto* footer = new QDialogButtonBox(QDialogButtonBox::Close, dialog); // 关闭仅归位，应用沿原筛选器入口。
        ks::ui::StyleSecondaryButtonBox(footer);
        layout->addWidget(footer);
        connect(footer, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
        connect(dialog, &QDialog::finished, this, [this]()
        {
            m_monitorFiltersWindow = nullptr;
            applyFilters(); // 借出的同一原控件先归位，再读已应用规则。
        });
        ks::ui::applyResponsiveWindowGeometry(dialog, this, QSize(960, 700), QSize(460, 360));
        dialog->show();
    }

    // 右键动作冻结原行，复制导出复用共享表实现，规则仍交原页面保存/编译。
    void OfflineSegmentOverview::showEventContextMenu(const QPoint& position, std::optional<SegmentRow> clickedRow)
    {
        const auto clicked = m_table->indexAt(position); // 不使用可能属于另一行的旧currentIndex。
        if (clicked.isValid())
        {
            m_table->selectionModel()->setCurrentIndex(clicked, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
        }
        pauseLiveView(); // 菜单循环不推进当前证据视窗；采集归档仍由原worker继续。
        QMenu menu(this); // 每次菜单使用明确不透明底色和完整文字状态。
        menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        menu.setToolTipsVisible(true);
        if (clickedRow && clicked.isValid())
        {
            const auto snapshot = m_snapshot; // 菜单开始时冻结采样/窗口，换代后不得借旧索引打开其它行。
            const QPersistentModelIndex detailIndex(clicked); // 过滤或模型reset会使索引失效。
            const auto row = *clickedRow; // 原始行与语义行都指向同一个完整原包。
            auto* details = menu.addAction(sourceText(QStringLiteral("详细信息"))); // 明确且可发现的原详情入口。
            details->setToolTip(sourceText(QStringLiteral("查看这条记录的全部字段。")));
            connect(details, &QAction::triggered, this, [this, snapshot, detailIndex, row]()
            {
                if (snapshot != m_snapshot || !detailIndex.isValid())
                {
                    return; // 原窗口已换代，不能把旧菜单动作解释为新记录。
                }
                selectRecord(RowAnchor(row), false); // 由原详情构造链发布完整文档，不复制另一套摘要窗口。
                if (auto* host = ks::ui::DetailLayoutRegistry::hostFor(m_details))
                {
                    host->showDetailsForIndex(detailIndex); // 保留用户已选择的行内/浮动/侧栏/底部方案。
                }
            });
            // 结果走到下一步：进程、文件、注册表、服务、内存地址跳转，以及“在规则管理中查看 / 查看原规则”。
            addEventRowActions(menu, row);
            menu.addSeparator();
        }
        ks::ui::PopulateTableContextMenu(&menu, m_table, clicked, clicked.isValid(), [this]()
        {
            ks::ui::CopyCompleteTableRows(m_table, ks::ui::CompleteTableScope::Selected);
        }, [this]()
        {
            ks::ui::ExportCompleteTableRows(m_table, ks::ui::CompleteTableScope::Selected, QStringLiteral("behavior-analysis"));
        });
        menu.addSeparator();
        if (clickedRow && clickedRow->network && clickedRow->evidenceLane == Ksword::BehaviorAnalysis::ProjectEvidenceLane::NetworkTraffic &&
            clickedRow->segmentOrdinal && clickedRow->sequence && m_activeArchiveSample && m_snapshot && !m_snapshot->live &&
            m_snapshot->projectId == m_activeArchiveSample->projectId &&
            m_snapshot->sampleId == m_activeArchiveSample->sample.id &&
            m_snapshot->sampleDescriptionHash == m_activeArchiveSample->sample.descriptionHash)
        {
            const auto sample = *m_activeArchiveSample; // 菜单打开即冻结已发布结果身份，后续目录选择不改写目标。
            const auto row = *clickedRow; // 原段号和Stored序号成对保留，不使用预览字节。
            const auto addExport = [this, &menu, sample, row](bool pcap)
            {
                auto* action = menu.addAction(sourceText(pcap ? QStringLiteral("导出此网络记录为 PCAP") :
                    QStringLiteral("导出此网络记录为 JSONL"))); // 复杂格式动作保留文字，菜单沿用不透明共享外壳。
                action->setEnabled(!m_fileExportBusy);
                action->setToolTip(sourceText(QStringLiteral("导出这条网络记录保存的全部字节；PCAP 打不开时可改用 JSONL。")));
                connect(action, &QAction::triggered, this, [this, sample, row, pcap]()
                {
                    exportNetworkRecord(sample, row, pcap);
                });
            };
            addExport(true);
            addExport(false);
            menu.addSeparator();
        }
        auto* filters = menu.addAction(sourceText(QStringLiteral("筛选器"))); // 空白区域同样可以打开配置。
        connect(filters, &QAction::triggered, this, &OfflineSegmentOverview::showMonitorFilters);
        if (clickedRow && clickedRow->archivedApi)
        {
            auto* monitor = ParentOwner<MonitorDock>(this); // 复用原API规则owner，不新建规则库。
            QPointer<WinAPIDock> owner = monitor ? monitor->winApiFilterOwner() : nullptr; // 菜单循环可能销毁原页。
            const auto module = clickedRow->archivedApi->module; // 原包模块名，不根据导出名猜测模块。
            const auto function = clickedRow->archivedApi->api; // 原包精确导出名，与显示释义分离。
            if (owner && !module.isEmpty() && !function.isEmpty())
            {
                if (!m_monitorFilters)
                {
                    m_monitorFilters = std::make_shared<OverviewMonitorFilters>();
                }
                m_monitorFilters->monitor = monitor;
                m_monitorFilters->api = owner;
                const auto addRule = [this, &menu, owner, module, function]
                    (const QString& text, bool pre, bool entireModule)
                {
                    auto* action = menu.addAction(text); // 原前置拒收和后置隐藏分别调用，不互换语义。
                    action->setToolTip(pre
                        ? sourceText(QStringLiteral("下次监控起不再采集；已保存的记录不变。"))
                        : sourceText(QStringLiteral("只在列表中隐藏，不影响采集；可在筛选器里撤销。")));
                    connect(action, &QAction::triggered, this, [this, owner, module, function, pre, entireModule]()
                    {
                        if (owner)
                        {
                            owner->applyEventRule(module, entireModule ? QString() : function, pre, true);
                            applyFilters();
                        }
                    });
                };
                addRule(sourceText(QStringLiteral("隐藏此函数")), false, false);
                addRule(sourceText(QStringLiteral("拒收此函数")), true, false);
                addRule(sourceText(QStringLiteral("隐藏此模块")), false, true);
                addRule(sourceText(QStringLiteral("拒收此模块")), true, true);
            }
        }
        if (clickedRow && clickedRow->liveEtw)
        {
            const auto header = *clickedRow->liveEtw; // provider/id仅取原事件，不取翻译文字。
            const auto addExclusion = [this, &menu, header](const QString& text, int eventId)
            {
                auto* action = menu.addAction(text); // 原解释器编译的额外AND谓词。
                action->setToolTip(sourceText(QStringLiteral("只在本页隐藏这类事件；点“清除筛选”恢复。")));
                connect(action, &QAction::triggered, this, [this, header, eventId]()
                {
                    auto* owner = ParentOwner<MonitorDock>(this); // 原ETW规则编译入口。
                    MonitorDock::EtwFilterStageCompiledSnapshot compiled; // 成功前不改变旧结果。
                    QString error; // 原编译器错误文案。
                    if (owner && owner->compileEtwEventExclusion(header.provider, eventId, compiled, error))
                    {
                        if (!m_monitorFilters)
                        {
                            m_monitorFilters = std::make_shared<OverviewMonitorFilters>();
                        }
                        m_monitorFilters->monitor = owner;
                        m_monitorFilters->exclusions.push_back(std::move(compiled));
                        applyFilters();
                    }
                    else if (!error.isEmpty())
                    {
                        ks::ui::OpenThemedTextMessage(this, QMessageBox::Warning, sourceText(QStringLiteral("筛选器")), error);
                    }
                });
            };
            addExclusion(sourceText(QStringLiteral("屏蔽此 Provider")), -1);
            addExclusion(sourceText(QStringLiteral("屏蔽此事件 ID")), header.eventId);
        }
        menu.exec(m_table->viewport()->mapToGlobal(position));
    }
}
