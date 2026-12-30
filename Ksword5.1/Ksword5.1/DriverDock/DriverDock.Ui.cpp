#include "../UI/KeyboardItemActivation.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/TableRowFilterSupport.h"
#include "../UI/TableContextMenu.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "DriverDock.Internal.h"
#include "../UI/CodeEditorWidget.h"
#include "../KernelDock/KernelThreadAuditTab.h"
#include "../KernelDock/KernelDock.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/DetailLayoutRegistry.h"
/* 统一入口：这一页不需要知道 GPA、EPT 叶或 ruleId。 */
#include "../UI/HvmWatchDialog.h"

#include <QAction>
#include <QMenu>

#include <functional>
#include <utility>

// 说明：由原聚合式实现迁移为独立 .cpp，成员函数实现保持原样。
using namespace ksword::driver_dock_internal;

namespace ksword::driver_dock_internal
{
    namespace
    {
        // 证据采集工作线程只生成稳定源文本；该标记按线程隔离，不改变 GUI 线程语言状态。
        thread_local bool driverEvidenceSourceTextOnly = false;
    }

    QString driverText(const char* const contextKey, const QString& sourceText)
    {
        if (driverEvidenceSourceTextOnly)
        {
            return sourceText;
        }
        return ks::i18n::contextText(QString::fromLatin1(contextKey), sourceText);
    }

    bool swapDriverEvidenceSourceTextMode(const bool sourceTextOnly)
    {
        const bool previousMode = driverEvidenceSourceTextOnly;
        driverEvidenceSourceTextOnly = sourceTextOnly;
        return previousMode;
    }

    QStringList driverServiceTableHeaders()
    {
        return {
            driverText("driver.header.service_name", QStringLiteral("服务名")),
            driverText("driver.header.display_name", QStringLiteral("显示名")),
            driverText("driver.header.status", QStringLiteral("状态")),
            driverText("driver.header.start_type", QStringLiteral("启动类型")),
            driverText("driver.header.error_control", QStringLiteral("错误控制")),
            driverText("driver.header.image_path", QStringLiteral("映像路径")),
            driverText("driver.header.description", QStringLiteral("描述"))
        };
    }

    QStringList driverModuleTableHeaders()
    {
        return {
            driverText("driver.header.module_name", QStringLiteral("模块名")),
            driverText("driver.header.base_address", QStringLiteral("基址")),
            driverText("driver.header.digital_signature", QStringLiteral("数字签名")),
            driverText("driver.header.driver_object", QStringLiteral("DriverObject")),
            driverText("driver.header.driver_start", QStringLiteral("DriverStart")),
            driverText("driver.header.major_function", QStringLiteral("MajorFunction")),
            driverText("driver.header.iat_eat", QStringLiteral("IAT/EAT")),
            driverText("driver.header.inline_hook", QStringLiteral("Inline Hook")),
            driverText("driver.header.callback", QStringLiteral("Callback")),
            driverText("driver.header.module_image_path", QStringLiteral("映像路径")),
            ks::i18n::sourceText(QStringLiteral("判定"))
        };
    }

    QStringList driverObjectEvidenceTableHeaders()
    {
        return {
            driverText("driver.header.field", QStringLiteral("字段")),
            driverText("driver.header.value", QStringLiteral("值"))
        };
    }

    QStringList driverDeviceObjectTableHeaders()
    {
        return {
            driverText("driver.header.relationship", QStringLiteral("关系")),
            driverText("driver.header.device_object", QStringLiteral("DeviceObject")),
            driverText("driver.header.device_name", QStringLiteral("设备名")),
            driverText("driver.header.type", QStringLiteral("Type")),
            driverText("driver.header.flags", QStringLiteral("Flags")),
            driverText("driver.header.characteristics", QStringLiteral("Characteristics")),
            driverText("driver.header.stack", QStringLiteral("Stack")),
            driverText("driver.header.next_device", QStringLiteral("NextDevice")),
            driverText("driver.header.attached_device", QStringLiteral("AttachedDevice")),
            driverText("driver.header.driver_object", QStringLiteral("DriverObject"))
        };
    }

    QStringList driverEvidenceTableHeaders()
    {
        return {
            driverText("driver.header.evidence", QStringLiteral("证据")),
            driverText("driver.header.object", QStringLiteral("对象")),
            driverText("driver.header.target", QStringLiteral("目标")),
            driverText("driver.header.risk", QStringLiteral("风险")),
            driverText("driver.header.confidence", QStringLiteral("置信度")),
            driverText("driver.header.detail", QStringLiteral("Detail"))
        };
    }

    QStringList driverIntegrityTableHeaders()
    {
        return {
            driverText("driver.header.class", QStringLiteral("类别")),
            driverText("driver.header.object", QStringLiteral("对象")),
            driverText("driver.header.target", QStringLiteral("目标")),
            driverText("driver.header.owner", QStringLiteral("Owner")),
            driverText("driver.header.cpu_vector", QStringLiteral("CPU/Vector")),
            driverText("driver.header.risk", QStringLiteral("风险")),
            driverText("driver.header.confidence", QStringLiteral("置信度")),
            driverText("driver.header.explanation", QStringLiteral("说明"))
        };
    }

    QStringList driverMajorFunctionTableHeaders()
    {
        return {
            driverText("driver.header.irp_mj", QStringLiteral("IRP_MJ")),
            driverText("driver.header.dispatch", QStringLiteral("Dispatch")),
            driverText("driver.header.module", QStringLiteral("模块")),
            driverText("driver.header.module_base", QStringLiteral("模块基址")),
            driverText("driver.header.location", QStringLiteral("位置"))
        };
    }

    QStringList driverModuleCrossViewTableHeaders()
    {
        return {
            driverText("driver.header.evidence", QStringLiteral("证据")),
            driverText("driver.header.object", QStringLiteral("对象")),
            driverText("driver.header.target", QStringLiteral("目标")),
            driverText("driver.header.risk", QStringLiteral("风险")),
            driverText("driver.header.source", QStringLiteral("来源")),
            driverText("driver.header.confidence", QStringLiteral("置信度")),
            driverText("driver.header.detail", QStringLiteral("Detail"))
        };
    }

    QStringList driverUnloadedDriverTableHeaders()
    {
        // 表头顺序与 issue 截图保持一致，三个来源缺失的字段由行 HAS_* 标志显示“-”。
        return {
            driverText("driver.unloaded.header.name", QStringLiteral("名称")),
            driverText("driver.unloaded.header.base", QStringLiteral("基址")),
            driverText("driver.unloaded.header.size", QStringLiteral("大小")),
            driverText("driver.unloaded.header.timestamp", QStringLiteral("时间戳")),
            driverText("driver.unloaded.header.load_status", QStringLiteral("加载状态")),
            driverText("driver.unloaded.header.unload_time", QStringLiteral("卸载时间"))
        };
    }
}

namespace
{
    // 只观察对象页宿主；隐藏期间保留 dirty，重新显示时在首帧前消费当前子页。
    class DriverObjectEvidenceShowObserver final : public QObject
    {
    public:
        DriverObjectEvidenceShowObserver(QWidget* page, std::function<void()> refresh)
            : QObject(page), m_refresh(std::move(refresh))
        {
            page->installEventFilter(this);
        }

    protected:
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (event != nullptr && event->type() == QEvent::Show)
            {
                const QPointer<QObject> guardWatched(watched);
                const auto refresh = m_refresh;
                refresh();
                // 回调可能触发宿主销毁，此时不能再把 Show 送给已销毁对象。
                return guardWatched.isNull();
            }
            return false;
        }

    private:
        std::function<void()> m_refresh;
    };

    QString driverTableCellText(QTableWidget* table, const int rowIndex, const int columnIndex)
    {
        // driverTableCellText：
        // - 输入：表格、行号和列号；
        // - 处理：安全读取单元格文本；
        // - 返回：空单元格返回空字符串。
        if (table == nullptr)
        {
            return QString();
        }
        const QTableWidgetItem* item = table->item(rowIndex, columnIndex);
        return item != nullptr ? item->text() : QString();
    }

    void copyDriverTableCurrentRow(QTableWidget* table)
    {
        // copyDriverTableCurrentRow：
        // - 输入：DriverDock 只读表格；
        // - 处理：复制当前行 TSV；
        // - 返回：无，剪贴板不可用或未选中时直接返回。
        if (table == nullptr || QGuiApplication::clipboard() == nullptr)
        {
            return;
        }

        const int rowIndex = table->currentRow();
        if (rowIndex < 0 || rowIndex >= table->rowCount())
        {
            return;
        }

        QStringList fields;
        fields.reserve(table->columnCount());
        for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
        {
            fields.push_back(driverTableCellText(table, rowIndex, columnIndex));
        }
        QGuiApplication::clipboard()->setText(fields.join(QLatin1Char('\t')));
    }

    void installDriverTableCopyMenu(QTableWidget* table)
    {
        // installDriverTableCopyMenu：
        // - 输入：无破坏动作的 DriverDock 只读证据表；
        // - 处理：安装复制当前行菜单；
        // - 返回：无，不触发 R0/R3 修改操作。
        if (table == nullptr)
        {
            return;
        }

        table->setContextMenuPolicy(Qt::CustomContextMenu);
        QObject::connect(table, &QTableWidget::customContextMenuRequested, table, [table](const QPoint& localPosition)
        {
            const QModelIndex clickedIndex = table->indexAt(localPosition);
            if (clickedIndex.isValid())
            {
                table->setCurrentCell(clickedIndex.row(), clickedIndex.column());
            }

            QMenu contextMenu(table);
            contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());
            QAction* copyRowAction = contextMenu.addAction(
                QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
                driverText("driver.menu.copy_row", QStringLiteral("复制当前行")));
            // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
            ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
            copyRowAction->setEnabled(table->currentRow() >= 0);
            if (contextMenu.exec(table->viewport()->mapToGlobal(localPosition)) == copyRowAction)
            {
                copyDriverTableCurrentRow(table);
            }
        });
    }
}

namespace
{
    struct DriverNavigationEntry { const char* id; const char* parent; const char* key; const char* source; };
    constexpr DriverNavigationEntry DriverNavigationEntries[] = {
        {"services","","driver.tab.services","驱动服务"},
        {"kernel_modules","","driver.tab.kernel_modules","内核模块"},
        {"operations","","driver.tab.operations","驱动操作"},
        {"debug_output","","driver.tab.debug_output","调试输出"},
        {"objects","","driver.tab.object_info","对象信息"},
        {"objects.driver","objects","","DriverObject"},
        {"objects.device","objects","","DeviceObject"},
        {"objects.extension","objects","","DriverExtension"},
        {"objects.major","objects","","MajorFunction"},
        {"objects.fastio","objects","","FastIo"},
        {"module_cross_view","","driver.tab.module_cross_view","Module Cross-View"},
        {"integrity","","driver.tab.integrity","驱动完整性"},
        {"unloaded","","driver.tab.unloaded_piddb","已卸载驱动"},
        {"system_threads","","driver.tab.system_threads","系统线程"},
        {"self_driver","","driver.tab.self_driver","Ksword自身驱动"}
    };
}

QString DriverDock::navigationTitle(const char* id)
{
    for (const auto& entry : DriverNavigationEntries)
        if (QString::fromLatin1(entry.id) == QString::fromLatin1(id))
            return *entry.key ? driverText(entry.key,QString::fromUtf8(entry.source)) : QString::fromUtf8(entry.source);
    return {};
}

int DriverDock::addNavigationPage(QTabWidget* tabs,QWidget* page,const char* id,const QIcon& icon)
{
    const auto title=navigationTitle(id);
    if (!tabs || !page || title.isEmpty()) return -1;
    page->setProperty("ksword_driver_navigation_id",QString::fromLatin1(id));
    return tabs->addTab(page,icon,title);
}

QWidget* DriverDock::navigationPage(const QString& id) const
{
    QWidget* const pages[] = {m_servicePage,m_kernelModulePage,m_operatePage,m_debugOutputPage,m_objectInfoPage,
        m_driverObjectPage,m_deviceObjectPage,m_driverExtensionPage,m_majorFunctionPage,m_fastIoPage,
        m_moduleCrossViewPage,m_integrityPage,m_unloadedPiddbPage,m_systemThreadAuditTab,m_kswordSelfDriverPage};
    static_assert(std::size(pages)==std::size(DriverNavigationEntries));
    for (std::size_t index=0;index<std::size(pages);++index)
        if (QString::fromLatin1(DriverNavigationEntries[index].id)==id) return pages[index];
    return nullptr;
}

ks::ui::PageNavigationCatalog DriverDock::navigationCatalog(const DriverDock* existing)
{
    ks::ui::PageNavigationCatalog result;
    for (const auto& entry : DriverNavigationEntries)
    {
        ks::ui::PageNavigationDescriptor page;
        page.id=QString::fromLatin1(entry.id);page.parentId=QString::fromLatin1(entry.parent);
        page.title=navigationTitle(entry.id);page.searchTexts={page.title,QString::fromUtf8(entry.source),page.id};
        // MainWindow already owns KernelDock and attaches its page immediately
        // after accepted DriverDock creation; standalone warm docks use real flags.
        if (existing)
        {
            auto* tabs=*entry.parent?existing->m_objectDetailTabWidget:existing->m_tabWidget;
            auto* widget=existing->navigationPage(page.id);
            const int index=tabs && widget?tabs->indexOf(widget):-1;
            page.visible=index>=0 && tabs->isTabVisible(index);page.enabled=index>=0 && tabs->isTabEnabled(index);
            page.current=index>=0 && tabs->currentIndex()==index;
            if (index>=0) {page.title=tabs->tabText(index);page.searchTexts.append(tabs->tabToolTip(index));}
        }
        result.push_back(std::move(page));
    }
    const auto* source = existing ? dynamic_cast<KernelDock*>(existing->m_kswordSelfDriverFallbackOwner.data()) : nullptr;
    const bool attached = existing && source && source->kswordSelfDriverPage() == existing->m_kswordSelfDriverPage;
    for (auto child : KernelDock::selfDriverNavigationCatalog(source))
    {
        child.id = QStringLiteral("self_driver.") + child.id;
        child.parentId = QStringLiteral("self_driver");
        if (existing && !attached) { child.visible=false;child.enabled=false;child.current=false; }
        result.push_back(std::move(child));
    }
    return result;
}

void DriverDock::focusKernelModuleByText(const QString& moduleText)
{
    // 先切到“内核模块”页；该页不存在或不可见时不再写过滤框，避免改到看不见的状态。
    if (activateNavigationDescriptor(QStringLiteral("kernel_modules")) == nullptr)
    {
        return;
    }
    // 过滤框的 textChanged 已连接到 queueDriverTableFilter，写入后表格会自动过滤。
    if (m_moduleFilterEdit != nullptr)
    {
        m_moduleFilterEdit->setText(moduleText.trimmed());
    }
}

QWidget* DriverDock::activateNavigationDescriptor(const QString& id)
{
    const auto allowed=[this,&id]() {
        const auto catalog=ks::ui::ResolvePageNavigationCatalog(navigationCatalog(this),QStringLiteral("DriverDock"));
        if (!catalog) return false;
        for (const auto& entry:*catalog) if(entry.page.id==id) return entry.page.visible && entry.page.enabled;
        return false;
    };
    if (!allowed()) return nullptr;
    if (id.startsWith(QStringLiteral("self_driver.")))
    {
        const QPointer<DriverDock> alive(this);
        const QPointer<KernelDock> source(dynamic_cast<KernelDock*>(m_kswordSelfDriverFallbackOwner.data()));
        const QPointer<QWidget> root(m_kswordSelfDriverPage);
        const QPointer<QTabWidget> tabs(m_tabWidget);
        const auto currentOwner = [&]() {
            return alive && source && root && tabs && m_tabWidget==tabs.data()
                && m_kswordSelfDriverFallbackOwner.data()==source.data() && m_kswordSelfDriverPage==root.data()
                && source->kswordSelfDriverPage()==root.data();
        };
        if (!currentOwner()) return nullptr;
        const int rootIndex=tabs->indexOf(root);
        if (rootIndex<0) return nullptr;
        tabs->setCurrentIndex(rootIndex);
        if (!currentOwner() || !allowed() || tabs->currentWidget()!=root.data()) return nullptr;
        const QPointer<QWidget> target(source->activateSelfDriverNavigationDescriptor(id.mid(12)));
        if (!currentOwner() || !target || !allowed() || tabs->currentWidget()!=root.data()) return nullptr;
        const auto fresh=ks::ui::ResolvePageNavigationCatalog(navigationCatalog(this),QStringLiteral("DriverDock"));
        if (fresh) for (const auto& entry:*fresh) if(entry.page.id==id && entry.page.current)return target.data();
        return nullptr;
    }
    const QPointer<DriverDock> guard(this);const QPointer<QWidget> target(navigationPage(id));
    const QPointer<QTabWidget> mainTabs(m_tabWidget),objectTabs(m_objectDetailTabWidget);
    if (!target) return nullptr;
    if (id.startsWith(QStringLiteral("objects.")))
    {
        const int parent=m_tabWidget->indexOf(m_objectInfoPage);if(parent<0)return nullptr;
        m_tabWidget->setCurrentIndex(parent);
        if (!guard || !target || !mainTabs || !objectTabs || !allowed() || navigationPage(id)!=target.data()) return nullptr;
    }
    auto* tabs=id.startsWith(QStringLiteral("objects."))?m_objectDetailTabWidget:m_tabWidget;
    const int index=tabs?tabs->indexOf(target):-1;if(index<0)return nullptr;
    tabs->setCurrentIndex(index);
    if (!guard || !target || !mainTabs || !objectTabs || !allowed() || navigationPage(id)!=target.data()) return nullptr;
    auto* currentTabs=id.startsWith(QStringLiteral("objects."))?m_objectDetailTabWidget:m_tabWidget;
    if (!currentTabs || currentTabs->currentWidget()!=target.data()) return nullptr;
    const auto fresh=ks::ui::ResolvePageNavigationCatalog(navigationCatalog(this),QStringLiteral("DriverDock"));
    if (fresh) for(const auto& entry:*fresh)if(entry.page.id==id && entry.page.current)return target.data();
    return nullptr;
}

namespace
{
    [[maybe_unused]] const bool DriverNavigationRegistered =
        ks::ui::RegisterTypedPageNavigationCatalog<DriverDock>(QStringLiteral("driver"));
}

void DriverDock::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event != nullptr && event->type() == QEvent::LanguageChange)
    {
        applyTranslatedHeaders();
        updateDebugCaptureButtonState();
        refreshDebugOutputLines();
        // 签名缓存只保存语义；切换语言时同步重建行文本、筛选结果、详情和摘要。
        rebuildLoadedModuleTable();
        updateLoadedModuleEvidenceStatusText();
        ++m_driverObjectLanguageRevision;
        refreshDriverObjectQueryPresentation();
        rebuildDriverObjectEvidenceViews();
    }
    else if (event != nullptr &&
        (event->type() == QEvent::PaletteChange || event->type() == QEvent::ApplicationPaletteChange))
    {
        refreshFastIoEvidenceTheme();
    }
}

void DriverDock::applyTranslatedHeaders()
{
    if (m_servicePage != nullptr && m_tabWidget != nullptr)
    {
        const int serviceTabIndex = m_tabWidget->indexOf(m_servicePage);
        if (serviceTabIndex >= 0)
        {
            m_tabWidget->setTabText(
                serviceTabIndex,
                driverText("driver.tab.services", QStringLiteral("驱动服务")));
        }
    }
    if (m_kernelModulePage != nullptr && m_tabWidget != nullptr)
    {
        const int kernelModuleTabIndex = m_tabWidget->indexOf(m_kernelModulePage);
        if (kernelModuleTabIndex >= 0)
        {
            m_tabWidget->setTabText(
                kernelModuleTabIndex,
                driverText("driver.tab.kernel_modules", QStringLiteral("内核模块")));
        }
    }
    if (m_serviceFilterEdit != nullptr)
    {
        m_serviceFilterEdit->setPlaceholderText(driverText(
            "driver.service.filter.placeholder", QStringLiteral("搜索驱动服务")));
        m_serviceFilterEdit->setToolTip(driverText(
            "driver.service.filter.tooltip", QStringLiteral("按服务名、显示名、描述和映像路径过滤")));
    }
    if (m_moduleFilterEdit != nullptr)
    {
        m_moduleFilterEdit->setPlaceholderText(driverText(
            "driver.kernel_module.filter.placeholder", QStringLiteral("搜索内核模块")));
        m_moduleFilterEdit->setToolTip(driverText(
            "driver.kernel_module.filter.tooltip", QStringLiteral("按模块名、签名状态和映像路径过滤")));
    }
    if (m_serviceTable != nullptr)
    {
        m_serviceTable->setHorizontalHeaderLabels(driverServiceTableHeaders());
    }
    if (m_moduleTable != nullptr)
    {
        m_moduleTable->setHorizontalHeaderLabels(driverModuleTableHeaders());
    }
    if (m_driverObjectEvidenceTable != nullptr)
    {
        m_driverObjectEvidenceTable->setHorizontalHeaderLabels(driverObjectEvidenceTableHeaders());
    }
    if (m_deviceObjectTable != nullptr)
    {
        m_deviceObjectTable->setHorizontalHeaderLabels(driverDeviceObjectTableHeaders());
    }
    if (m_driverExtensionEvidenceTable != nullptr)
    {
        m_driverExtensionEvidenceTable->setHorizontalHeaderLabels(driverEvidenceTableHeaders());
    }
    if (m_majorFunctionTable != nullptr)
    {
        m_majorFunctionTable->setHorizontalHeaderLabels(driverMajorFunctionTableHeaders());
    }
    if (m_fastIoEvidenceTable != nullptr)
    {
        m_fastIoEvidenceTable->setHorizontalHeaderLabels(driverEvidenceTableHeaders());
    }
    if (m_integrityTable != nullptr)
    {
        m_integrityTable->setHorizontalHeaderLabels(driverIntegrityTableHeaders());
    }
    if (m_moduleCrossViewTable != nullptr)
    {
        m_moduleCrossViewTable->setHorizontalHeaderLabels(driverModuleCrossViewTableHeaders());
    }
    if (m_unloadedPiddbTable != nullptr)
    {
        m_unloadedPiddbTable->setHorizontalHeaderLabels(driverUnloadedDriverTableHeaders());
    }
    if (m_unloadedPiddbDeleteButton != nullptr)
    {
        m_unloadedPiddbDeleteButton->setText(
            driverText(
                "driver.unloaded.delete_exact",
                QStringLiteral("删除选中 PiDDB 表项")));
    }
    if (m_systemThreadAuditTab != nullptr)
    {
        const int systemThreadTabIndex = m_tabWidget->indexOf(m_systemThreadAuditTab);
        if (systemThreadTabIndex >= 0)
        {
            m_tabWidget->setTabText(
                systemThreadTabIndex,
                driverText("driver.tab.system_threads", QStringLiteral("系统线程")));
            m_tabWidget->setTabToolTip(
                systemThreadTabIndex,
                driverText(
                    "driver.tab.system_threads.tooltip",
                    QStringLiteral("枚举 System(PID 4) 线程并提供受保护的第三方驱动线程管理")));
        }
    }
    if (m_kswordSelfDriverPage != nullptr && m_kswordSelfDriverTabIndex >= 0)
    {
        m_tabWidget->setTabText(
            m_kswordSelfDriverTabIndex,
            driverText("driver.tab.self_driver", QStringLiteral("Ksword自身驱动")));
        m_tabWidget->setTabToolTip(
            m_kswordSelfDriverTabIndex,
            driverText(
                "driver.tab.self_driver.tooltip",
                QStringLiteral("KswordARK 动态偏移与驱动状态")));
    }
}

void DriverDock::initializeUi()
{
    m_rootLayout = new QVBoxLayout(this);
    m_rootLayout->setContentsMargins(0, 0, 0, 0); // 外围留白由内容Tab统一提供一次。
    m_rootLayout->setSpacing(6);

    m_tabWidget = new QTabWidget(this);
    // 根布局只有主Tab，由它承接ADS方角；对象详情Tab不重复登记外角。
    ks::ui::StyleSquarePageTabsFrame(m_tabWidget);
    m_rootLayout->addWidget(m_tabWidget, 1);

    initializeServiceTab();
    initializeKernelModuleTab();
    initializeOperateTab();
    initializeDebugOutputTab();
    initializeObjectInfoTab();
    initializeModuleCrossViewTab();
    initializeIntegrityTab();
    initializeUnloadedPiddbTab();
    initializeSystemThreadTab();
}

void DriverDock::initializeSystemThreadTab()
{
    if (m_tabWidget == nullptr || m_systemThreadAuditTab != nullptr)
    {
        return;
    }

    // 系统线程页只负责展示与确认；所有 KswordARK 操作由组件内 ArkDriverClient 完成。
    m_systemThreadAuditTab = new KernelThreadAuditTab(
        KernelThreadAuditTab::Mode::SystemThreads,
        m_tabWidget);
    const int tabIndex = addNavigationPage(m_tabWidget,m_systemThreadAuditTab,"system_threads",QIcon(QStringLiteral(":/Icon/process_threads.svg")));
    m_tabWidget->setTabToolTip(
        tabIndex,
        driverText(
            "driver.tab.system_threads.tooltip",
            QStringLiteral("枚举 System(PID 4) 线程并提供受保护的第三方驱动线程管理")));
}

void DriverDock::initializeServiceTab()
{
    // 输入：无；处理：建立独立的驱动服务页；返回：无。
    m_servicePage = new QWidget(m_tabWidget);
    m_overviewPage = m_servicePage;
    m_serviceLayout = new QVBoxLayout(m_servicePage);
    m_overviewLayout = m_serviceLayout;
    m_serviceLayout->setContentsMargins(4, 4, 4, 4);
    m_serviceLayout->setSpacing(6);

    m_overviewToolLayout = new QHBoxLayout();
    m_overviewToolLayout->setContentsMargins(0, 0, 0, 0);
    m_overviewToolLayout->setSpacing(6);

    m_refreshServiceButton = new QPushButton(m_servicePage);
    m_refreshServiceButton->setIcon(QIcon(":/Icon/process_refresh.svg"));
    m_refreshServiceButton->setToolTip(driverText(
        "driver.toolbar.refresh_services.tooltip", QStringLiteral("刷新驱动服务列表")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshServiceButton);
    // 列表刷新工具保留可见的中性底面，不再依赖透明页面上的悬停才被发现。
    ks::ui::ApplyFlatButtonTheme(m_refreshServiceButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    m_serviceFilterEdit = new QLineEdit(m_servicePage);
    ks::ui::StyleSearchField(m_serviceFilterEdit);
    m_serviceFilterEdit->setPlaceholderText(driverText(
        "driver.service.filter.placeholder", QStringLiteral("搜索驱动服务")));
    m_serviceFilterEdit->setToolTip(driverText(
        "driver.service.filter.tooltip", QStringLiteral("按服务名、显示名、描述和映像路径过滤")));

    m_overviewStatusLabel = new QLabel(driverText(
        "driver.status.waiting_refresh", QStringLiteral("状态：等待刷新")), m_servicePage);
    m_overviewStatusLabel->setWordWrap(true);
    m_overviewToolLayout->addWidget(m_refreshServiceButton);
    m_overviewToolLayout->addWidget(m_serviceFilterEdit, 1);
    m_overviewToolLayout->addWidget(m_overviewStatusLabel);
    ks::ui::NormalizeToolbarRow(m_overviewToolLayout);
    m_serviceLayout->addLayout(m_overviewToolLayout);

    m_serviceTable = new ks::ui::VisibleTableWidget(m_servicePage);
    ks::ui::SetTableRowFilterBusinessOwnership(m_serviceTable,
        ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
    // 驱动服务清单的安装、卸载和状态变化需要跨次对比。
    ks::ui::SetTableActionBarMode(m_serviceTable, ks::ui::TableActionBarMode::Full);
    m_serviceTable->setColumnCount(7);
    m_serviceTable->setHorizontalHeaderLabels(driverServiceTableHeaders());
    m_serviceTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_serviceTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_serviceTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_serviceTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_serviceTable->setAlternatingRowColors(true);
    m_serviceTable->verticalHeader()->setVisible(false);
    m_serviceTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_serviceTable->horizontalHeader()->setSectionResizeMode(5, QHeaderView::Stretch);
    m_serviceTable->horizontalHeader()->setSectionResizeMode(6, QHeaderView::Stretch);
    m_serviceLayout->addWidget(m_serviceTable, 1);

    addNavigationPage(m_tabWidget,m_servicePage,"services",QIcon(":/Icon/process_list.svg"));
}

void DriverDock::initializeKernelModuleTab()
{
    // 输入：无；处理：建立模块列表和统一详情编辑器；返回：无。
    m_kernelModulePage = new QWidget(m_tabWidget);
    m_kernelModuleLayout = new QVBoxLayout(m_kernelModulePage);
    m_kernelModuleLayout->setContentsMargins(4, 4, 4, 4);
    m_kernelModuleLayout->setSpacing(6);
    m_kernelModuleToolLayout = new QHBoxLayout();
    m_kernelModuleToolLayout->setContentsMargins(0, 0, 0, 0);
    m_kernelModuleToolLayout->setSpacing(6);

    m_refreshModuleButton = new QPushButton(m_kernelModulePage);
    m_refreshModuleButton->setIcon(QIcon(":/Icon/process_refresh.svg"));
    m_refreshModuleButton->setToolTip(driverText(
        "driver.toolbar.refresh_modules.tooltip", QStringLiteral("刷新已加载内核模块")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshModuleButton);
    // 模块工具栏保持原紧凑尺寸，仅补齐共享按钮状态绑定。
    ks::ui::ApplyFlatButtonTheme(m_refreshModuleButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    m_refreshModuleEvidenceButton = new QPushButton(m_kernelModulePage);
    m_refreshModuleEvidenceButton->setIcon(QIcon(":/Icon/process_refresh.svg"));
    m_refreshModuleEvidenceButton->setToolTip(driverText(
        "driver.toolbar.refresh_module_evidence.tooltip", QStringLiteral("刷新内核模块证据")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshModuleEvidenceButton);
    ks::ui::ApplyFlatButtonTheme(m_refreshModuleEvidenceButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    m_moduleEvidenceStatusLabel = new QLabel(driverText(
        "driver.overview.evidence.status.waiting", QStringLiteral("证据：等待刷新")), m_kernelModulePage);
    m_moduleEvidenceStatusLabel->setWordWrap(true);
    m_moduleFilterEdit = new QLineEdit(m_kernelModulePage);
    ks::ui::StyleSearchField(m_moduleFilterEdit);
    m_moduleFilterEdit->setPlaceholderText(driverText(
        "driver.kernel_module.filter.placeholder", QStringLiteral("搜索内核模块")));
    m_moduleFilterEdit->setToolTip(driverText(
        "driver.kernel_module.filter.tooltip", QStringLiteral("按模块名、签名状态和映像路径过滤")));
    m_kernelModuleToolLayout->addWidget(m_refreshModuleButton);
    m_kernelModuleToolLayout->addWidget(m_refreshModuleEvidenceButton);
    m_kernelModuleToolLayout->addWidget(m_moduleFilterEdit, 1);
    m_kernelModuleToolLayout->addWidget(m_moduleEvidenceStatusLabel);
    ks::ui::NormalizeToolbarRow(m_kernelModuleToolLayout);
    m_kernelModuleLayout->addLayout(m_kernelModuleToolLayout);

    m_moduleTable = new ks::ui::VisibleTableWidget(m_kernelModulePage);
    ks::ui::SetTableRowFilterBusinessOwnership(m_moduleTable,
        ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
    // 加载模块证据需要保留新增/消失与来源变化的快照。
    ks::ui::SetTableActionBarMode(m_moduleTable, ks::ui::TableActionBarMode::Full);
    m_moduleTable->setColumnCount(ModuleTableColumnCount);
    m_moduleTable->setHorizontalHeaderLabels(driverModuleTableHeaders());
    m_moduleTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_moduleTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_moduleTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_moduleTable->setAlternatingRowColors(true);
    m_moduleTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_moduleTable->verticalHeader()->setVisible(false);
    m_moduleTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_moduleTable->horizontalHeader()->setSectionResizeMode(ModuleImagePathColumn, QHeaderView::Stretch);
    m_kernelModuleLayout->addWidget(m_moduleTable, 3);

    m_moduleEvidenceDetailEditor = new ks::ui::StructuredFieldView(m_kernelModulePage);

    m_moduleEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(driverText(
        "driver.overview.evidence.detail.initial", QStringLiteral("请选择一条已加载模块，或点击证据刷新按钮。"))));
    m_kernelModuleLayout->addWidget(m_moduleEvidenceDetailEditor, 2);
    ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_moduleTable, m_moduleEvidenceDetailEditor, m_kernelModulePage);
    // 统一列表骨架：判定徽章列、带计数筛选标签、下一步动作栏与页底摘要行。
    initializeModuleVerdictUi();
    addNavigationPage(m_tabWidget,m_kernelModulePage,"kernel_modules",QIcon(":/Icon/process_list.svg"));
}

void DriverDock::initializeOperateTab()
{
    m_operatePage = new QWidget(m_tabWidget);
    m_operateLayout = new QVBoxLayout(m_operatePage);
    m_operateLayout->setContentsMargins(4, 4, 4, 4);
    m_operateLayout->setSpacing(6);

    QGridLayout* formLayout = new QGridLayout();
    formLayout->setHorizontalSpacing(8);
    formLayout->setVerticalSpacing(6);
    formLayout->setColumnStretch(1, 1);
    formLayout->setColumnStretch(3, 1);

    m_serviceNameEdit = new QLineEdit(m_operatePage);
    m_serviceNameEdit->setPlaceholderText(
        driverText("driver.form.service_name.placeholder", QStringLiteral("例如 MyDriver")));
    m_displayNameEdit = new QLineEdit(m_operatePage);
    m_displayNameEdit->setPlaceholderText(
        driverText("driver.form.display_name.placeholder", QStringLiteral("例如 My Driver Service")));
    m_binaryPathEdit = new QLineEdit(m_operatePage);
    m_binaryPathEdit->setPlaceholderText(
        driverText(
            "driver.form.binary_path.placeholder",
            QStringLiteral("例如 C:\\Windows\\System32\\drivers\\mydrv.sys")));
    m_descriptionEdit = new QLineEdit(m_operatePage);
    m_descriptionEdit->setPlaceholderText(
        driverText("driver.form.description.placeholder", QStringLiteral("描述（可选）")));
    // 驱动操作页的四个编辑字段明确登记输入层，不改变服务参数或验证行为。
    for (QLineEdit* field : {m_serviceNameEdit, m_displayNameEdit, m_binaryPathEdit, m_descriptionEdit})
    {
        ks::ui::StyleStandaloneInput(field);
    }

    m_browsePathButton = new QPushButton(m_operatePage);
    m_browsePathButton->setIcon(QIcon(":/Icon/process_open_folder.svg"));
    m_browsePathButton->setToolTip(
        driverText("driver.form.browse_path.tooltip", QStringLiteral("浏览并选择 .sys 文件")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_browsePathButton);
    // 路径浏览仍是原表单工具，主题绑定不改输入与文件选择逻辑。
    ks::ui::ApplyFlatButtonTheme(m_browsePathButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    m_startTypeCombo = new QComboBox(m_operatePage);
    // 驱动参数使用完整输入底面，和上方文本字段保持同一层次。
    ks::ui::StylePrimaryCombo(m_startTypeCombo);
    m_startTypeCombo->addItem(
        driverText("driver.form.start_type.boot", QStringLiteral("引导启动（BOOT）")),
        static_cast<int>(SERVICE_BOOT_START));
    m_startTypeCombo->addItem(
        driverText("driver.form.start_type.system", QStringLiteral("系统启动（SYSTEM）")),
        static_cast<int>(SERVICE_SYSTEM_START));
    m_startTypeCombo->addItem(
        driverText("driver.form.start_type.auto", QStringLiteral("自动启动（AUTO）")),
        static_cast<int>(SERVICE_AUTO_START));
    m_startTypeCombo->addItem(
        driverText("driver.form.start_type.demand", QStringLiteral("手动启动（DEMAND）")),
        static_cast<int>(SERVICE_DEMAND_START));
    m_startTypeCombo->addItem(
        driverText("driver.form.start_type.disabled", QStringLiteral("禁用（DISABLED）")),
        static_cast<int>(SERVICE_DISABLED));

    m_errorControlCombo = new QComboBox(m_operatePage);
    ks::ui::StylePrimaryCombo(m_errorControlCombo);
    m_errorControlCombo->addItem(
        driverText("driver.form.error_control.ignore", QStringLiteral("忽略（IGNORE）")),
        static_cast<int>(SERVICE_ERROR_IGNORE));
    m_errorControlCombo->addItem(
        driverText("driver.form.error_control.normal", QStringLiteral("正常（NORMAL）")),
        static_cast<int>(SERVICE_ERROR_NORMAL));
    m_errorControlCombo->addItem(
        driverText("driver.form.error_control.severe", QStringLiteral("严重（SEVERE）")),
        static_cast<int>(SERVICE_ERROR_SEVERE));
    m_errorControlCombo->addItem(
        driverText("driver.form.error_control.critical", QStringLiteral("致命（CRITICAL）")),
        static_cast<int>(SERVICE_ERROR_CRITICAL));

    formLayout->addWidget(new QLabel(
        driverText("driver.form.label.service_name", QStringLiteral("服务名:")),
        m_operatePage), 0, 0);
    formLayout->addWidget(m_serviceNameEdit, 0, 1);
    formLayout->addWidget(new QLabel(
        driverText("driver.form.label.display_name", QStringLiteral("显示名:")),
        m_operatePage), 0, 2);
    formLayout->addWidget(m_displayNameEdit, 0, 3);
    formLayout->addWidget(new QLabel(
        driverText("driver.form.label.binary_path", QStringLiteral("驱动路径:")),
        m_operatePage), 1, 0);
    formLayout->addWidget(m_binaryPathEdit, 1, 1, 1, 2);
    formLayout->addWidget(m_browsePathButton, 1, 3);
    formLayout->addWidget(new QLabel(
        driverText("driver.form.label.start_type", QStringLiteral("启动类型:")),
        m_operatePage), 2, 0);
    formLayout->addWidget(m_startTypeCombo, 2, 1);
    formLayout->addWidget(new QLabel(
        driverText("driver.form.label.error_control", QStringLiteral("错误控制:")),
        m_operatePage), 2, 2);
    formLayout->addWidget(m_errorControlCombo, 2, 3);
    formLayout->addWidget(new QLabel(
        driverText("driver.form.label.description", QStringLiteral("描述:")),
        m_operatePage), 3, 0);
    formLayout->addWidget(m_descriptionEdit, 3, 1, 1, 3);
    m_operateLayout->addLayout(formLayout);
    // 表单与执行动作之间留出分区空隙，不改变日志的伸缩空间。
    m_operateLayout->addSpacing(8);

    QHBoxLayout* actionLayout = new QHBoxLayout();
    actionLayout->setContentsMargins(0, 0, 0, 0);
    actionLayout->setSpacing(6);

    m_registerOrUpdateButton = new QPushButton(m_operatePage);
    m_registerOrUpdateButton->setIcon(QIcon(":/Icon/codeeditor_save.svg"));
    m_registerOrUpdateButton->setToolTip(
        driverText("driver.form.register_update.tooltip", QStringLiteral("注册新服务或更新现有服务")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_registerOrUpdateButton);
    // 操作条的图标控件沿用原业务连接，统一实心底面和交互反馈。
    ks::ui::ApplyFlatButtonTheme(m_registerOrUpdateButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    m_loadDriverButton = new QPushButton(m_operatePage);
    m_loadDriverButton->setIcon(QIcon(":/Icon/process_start.svg"));
    m_loadDriverButton->setToolTip(
        driverText("driver.form.load.tooltip", QStringLiteral("挂载（启动）驱动服务")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_loadDriverButton);
    ks::ui::ApplyFlatButtonTheme(m_loadDriverButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    m_unloadDriverButton = new QPushButton(m_operatePage);
    m_unloadDriverButton->setIcon(QIcon(":/Icon/process_pause.svg"));
    m_unloadDriverButton->setToolTip(
        driverText("driver.form.unload.tooltip", QStringLiteral("卸载（停止）驱动服务")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_unloadDriverButton);
    ks::ui::ApplyFlatButtonTheme(m_unloadDriverButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    m_deleteServiceButton = new QPushButton(m_operatePage);
    // 与“清空调试输出”按钮区分；沿用项目中删除类操作（注册表值、引导项等）通用的图标。
    m_deleteServiceButton->setIcon(QIcon(":/Icon/process_terminate.svg"));
    m_deleteServiceButton->setToolTip(
        driverText("driver.form.delete.tooltip", QStringLiteral("删除驱动服务注册")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_deleteServiceButton);
    ks::ui::ApplyFlatButtonTheme(m_deleteServiceButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    m_refreshStateButton = new QPushButton(m_operatePage);
    m_refreshStateButton->setIcon(QIcon(":/Icon/process_refresh.svg"));
    m_refreshStateButton->setToolTip(
        driverText("driver.form.refresh_state.tooltip", QStringLiteral("刷新当前服务状态")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_refreshStateButton);
    ks::ui::ApplyFlatButtonTheme(m_refreshStateButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    actionLayout->addWidget(m_registerOrUpdateButton);
    actionLayout->addWidget(m_loadDriverButton);
    actionLayout->addWidget(m_unloadDriverButton);
    actionLayout->addWidget(m_deleteServiceButton);
    actionLayout->addWidget(m_refreshStateButton);
    actionLayout->addStretch(1);
    ks::ui::NormalizeToolbarRow(actionLayout);
    m_operateLayout->addLayout(actionLayout);

    m_operateLogOutput = new CodeEditorWidget(m_operatePage);
    m_operateLogOutput->setReadOnly(true);
    m_operateLogOutput->setMaximumBlockCount(1200);
    m_operateLogOutput->setPlaceholderText(
        driverText("driver.form.operation_log.placeholder", QStringLiteral("驱动操作日志显示在这里。")));
    m_operateLayout->addWidget(m_operateLogOutput, 1);

    addNavigationPage(m_tabWidget,m_operatePage,"operations",QIcon(":/Icon/process_main.svg"));
}

void DriverDock::initializeDebugOutputTab()
{
    m_debugOutputPage = new QWidget(m_tabWidget);
    m_debugOutputLayout = new QVBoxLayout(m_debugOutputPage);
    m_debugOutputLayout->setContentsMargins(4, 4, 4, 4);
    m_debugOutputLayout->setSpacing(6);

    m_debugToolLayout = new QHBoxLayout();
    m_debugToolLayout->setContentsMargins(0, 0, 0, 0);
    m_debugToolLayout->setSpacing(6);

    m_startCaptureButton = new QPushButton(m_debugOutputPage);
    m_startCaptureButton->setIcon(QIcon(":/Icon/process_start.svg"));
    // 捕获来源与筛选口径并入启动按钮，页首不再常驻一行说明。
    m_startCaptureButton->setToolTip(
        driverText(
            "driver.debug.start.tooltip",
            QStringLiteral("启动调试输出捕获。经 KswordARK R0 回调捕获 DbgPrint/DbgPrintEx/KdPrintEx，只显示通过当前内核调试筛选器的消息。")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_startCaptureButton);
    // 调试输出工具栏同样显式登记，不让透明容器覆盖悬停、按下与禁用状态。
    ks::ui::ApplyFlatButtonTheme(m_startCaptureButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    m_stopCaptureButton = new QPushButton(m_debugOutputPage);
    m_stopCaptureButton->setIcon(QIcon(":/Icon/process_pause.svg"));
    m_stopCaptureButton->setToolTip(
        driverText("driver.debug.stop.tooltip", QStringLiteral("停止调试输出捕获")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_stopCaptureButton);
    ks::ui::ApplyFlatButtonTheme(m_stopCaptureButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    m_clearDebugOutputButton = new QPushButton(m_debugOutputPage);
    m_clearDebugOutputButton->setIcon(QIcon(":/Icon/log_clear.svg"));
    m_clearDebugOutputButton->setToolTip(
        driverText("driver.debug.clear.tooltip", QStringLiteral("清空调试输出")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_clearDebugOutputButton);
    ks::ui::ApplyFlatButtonTheme(m_clearDebugOutputButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    m_copyDebugOutputButton = new QPushButton(m_debugOutputPage);
    m_copyDebugOutputButton->setIcon(QIcon(":/Icon/log_copy.svg"));
    m_copyDebugOutputButton->setToolTip(
        driverText("driver.debug.copy.tooltip", QStringLiteral("复制全部调试输出")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_copyDebugOutputButton);
    ks::ui::ApplyFlatButtonTheme(m_copyDebugOutputButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    m_debugCaptureStatusLabel = new QLabel(
        driverText("driver.debug.status.not_started", QStringLiteral("状态：未启动")),
        m_debugOutputPage);
    m_debugCaptureStatusLabel->setWordWrap(true);

    m_debugToolLayout->addWidget(m_startCaptureButton);
    m_debugToolLayout->addWidget(m_stopCaptureButton);
    m_debugToolLayout->addWidget(m_clearDebugOutputButton);
    m_debugToolLayout->addWidget(m_copyDebugOutputButton);
    m_debugToolLayout->addWidget(m_debugCaptureStatusLabel, 1);
    ks::ui::NormalizeToolbarRow(m_debugToolLayout);
    m_debugOutputLayout->addLayout(m_debugToolLayout);

    m_debugOutputEdit = new CodeEditorWidget(m_debugOutputPage);
    m_debugOutputEdit->installEventFilter(this);
    m_debugOutputEdit->setReadOnly(true);
    m_debugOutputEdit->setMaximumBlockCount(2000);
    m_debugOutputEdit->setPlaceholderText(
        driverText("driver.debug.output.placeholder", QStringLiteral("调试输出会实时显示在这里。")));
    m_debugOutputLayout->addWidget(m_debugOutputEdit, 1);

    addNavigationPage(m_tabWidget,m_debugOutputPage,"debug_output",QIcon(":/Icon/log_track.svg"));
}

void DriverDock::initializeObjectInfoTab()
{
    // Phase-9 对象信息页：
    // - 输入 DriverObject 名称，R0 侧自行引用对象；
    // - 页面拆成 DriverObject / DeviceObject / DriverExtension / MajorFunction / FastIo 五个子页；
    // - 所有展示均为只读诊断，不提供写入、补丁或卸载操作。
    m_objectInfoPage = new QWidget(m_tabWidget);
    m_objectInfoLayout = new QVBoxLayout(m_objectInfoPage);
    m_objectInfoLayout->setContentsMargins(4, 4, 4, 4);
    m_objectInfoLayout->setSpacing(6);

    // 对象查询与摘要作为结果头，专业字段视图仍只负责自身字段的绘制。
    auto* resultGroup = new QWidget(m_objectInfoPage);
    auto* resultLayout = new QVBoxLayout(resultGroup);
    resultLayout->setContentsMargins(0, 0, 0, 0);
    resultLayout->setSpacing(0);
    m_objectInfoLayout->addWidget(resultGroup, 1);
    auto* resultHeader = new QWidget(resultGroup);
    auto* headerLayout = new QVBoxLayout(resultHeader);
    headerLayout->setContentsMargins(0, 0, 0, 0);
    headerLayout->setSpacing(4);
    QHBoxLayout* queryLayout = new QHBoxLayout();
    queryLayout->setContentsMargins(8, 4, 8, 4);
    queryLayout->setSpacing(6);

    m_objectDriverNameEdit = new QLineEdit(m_objectInfoPage);
    ks::ui::StyleStandaloneInput(m_objectDriverNameEdit);
    m_objectDriverNameEdit->setPlaceholderText(
        driverText("driver.object.driver_name.placeholder", QStringLiteral("\\Driver\\Null 或 Null")));
    m_objectDriverNameEdit->setToolTip(
        driverText(
            "driver.object.driver_name.tooltip",
            QStringLiteral("只接受 DriverObject 名称；不要输入内核地址。")));

    m_fillObjectDriverNameButton = new QPushButton(QIcon(":/Icon/process_details.svg"), QString(), m_objectInfoPage);
    KswordTheme::ApplyCompactIconButtonMetrics(m_fillObjectDriverNameButton);
    // 对象页查询工具显式绑定，保留 DriverObject 名称输入和原图标资源。
    ks::ui::ApplyFlatButtonTheme(m_fillObjectDriverNameButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    // 与完整性页“填充”按钮相同：按最近一次在驱动服务或内核模块列表中的选择取目标。
    // 文案已改，换用新上下文键，避免语言包里旧键的英文继续显示旧说法。
    m_fillObjectDriverNameButton->setToolTip(
        driverText(
            "driver.object.fill_driver_name.selection_tooltip",
            QStringLiteral("按最近选中的驱动服务或内核模块填入 DriverObject 名称")));

    m_queryObjectInfoButton = new QPushButton(QIcon(":/Icon/process_refresh.svg"), QString(), m_objectInfoPage);
    KswordTheme::ApplyCompactIconButtonMetrics(m_queryObjectInfoButton);
    ks::ui::ApplyFlatButtonTheme(m_queryObjectInfoButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    m_queryObjectInfoButton->setToolTip(
        driverText(
            "driver.object.query.tooltip",
            QStringLiteral("通过 KswordARK 查询 DriverObject / DeviceObject")));

    m_objectEvidenceRefreshButton = new QPushButton(QIcon(":/Icon/process_details.svg"), QString(), m_objectInfoPage);
    KswordTheme::ApplyCompactIconButtonMetrics(m_objectEvidenceRefreshButton);
    ks::ui::ApplyFlatButtonTheme(m_objectEvidenceRefreshButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    m_objectEvidenceRefreshButton->setToolTip(
        driverText(
            "driver.object.refresh_evidence.tooltip",
            QStringLiteral("仅重建当前 DriverObject / Integrity 证据投影")));

    m_objectInfoStatusLabel = new QLabel(
        driverText("driver.object.status.waiting", QStringLiteral("状态：等待查询")),
        m_objectInfoPage);
    m_objectInfoStatusLabel->setWordWrap(true);

    queryLayout->addWidget(new QLabel(QStringLiteral("DriverObject:"), m_objectInfoPage));
    queryLayout->addWidget(m_objectDriverNameEdit, 1);
    queryLayout->addWidget(m_fillObjectDriverNameButton);
    queryLayout->addWidget(m_queryObjectInfoButton);
    queryLayout->addWidget(m_objectEvidenceRefreshButton);
    queryLayout->addWidget(m_objectInfoStatusLabel, 1);
    ks::ui::NormalizeToolbarRow(queryLayout);
    headerLayout->addLayout(queryLayout);

    // 摘要直接投影 DriverObject 快照字段，详细证据仍由下方表格承载。
    m_objectInfoSummaryEdit = new ks::ui::StructuredFieldView(m_objectInfoPage);
    m_objectInfoSummaryEdit->setMaximumHeight(145);
    m_objectInfoSummaryEdit->setDocument(ks::ui::FieldDocument{}.note(
        QStringLiteral("DriverObject 摘要显示在这里。")));
    headerLayout->addWidget(m_objectInfoSummaryEdit);
    resultLayout->addWidget(resultHeader);

    m_objectDetailTabWidget = new QTabWidget(m_objectInfoPage);
    // DriverObject 等五个结果页紧接查询摘要，表格与页签使用相同宽度。
    ks::ui::StyleChildPageTabs(m_objectDetailTabWidget);
    ks::ui::StyleJoinedResultTabs(m_objectDetailTabWidget, resultHeader);
    resultLayout->addWidget(m_objectDetailTabWidget, 1);

    auto configureReadOnlyTable = [](QTableWidget* table)
    {
        if (table == nullptr)
        {
            return;
        }
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setAlternatingRowColors(true);
        table->verticalHeader()->setVisible(false);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        installDriverTableCopyMenu(table);
    };

    // DriverObject 诊断页：只展示当前对象查询的基础字段和简要证据。
    m_driverObjectPage = new QWidget(m_objectDetailTabWidget);
    QVBoxLayout* driverObjectLayout = new QVBoxLayout(m_driverObjectPage);
    driverObjectLayout->setContentsMargins(0, 0, 0, 0);
    driverObjectLayout->setSpacing(4);
    // 子页摘要直接使用原生字段模型。
    m_driverObjectPageSummaryEdit = new ks::ui::StructuredFieldView(m_driverObjectPage);
    m_driverObjectPageSummaryEdit->setMaximumHeight(130);
    m_driverObjectPageSummaryEdit->setDocument(ks::ui::FieldDocument{}.note(
        QStringLiteral("DriverObject 页摘要显示在这里。")));
    driverObjectLayout->addWidget(m_driverObjectPageSummaryEdit);

    m_driverObjectEvidenceTable = new ks::ui::VisibleTableWidget(m_driverObjectPage);
    // 当前 DriverObject 的两列属性映射不需要额外快照栏。
    ks::ui::SetTableActionBarMode(m_driverObjectEvidenceTable, ks::ui::TableActionBarMode::None);
    m_driverObjectEvidenceTable->setColumnCount(2);
    m_driverObjectEvidenceTable->setHorizontalHeaderLabels(driverObjectEvidenceTableHeaders());
    configureReadOnlyTable(m_driverObjectEvidenceTable);
    m_driverObjectEvidenceTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    driverObjectLayout->addWidget(m_driverObjectEvidenceTable, 1);
    addNavigationPage(m_objectDetailTabWidget,m_driverObjectPage,"objects.driver",QIcon(":/Icon/process_details.svg"));

    // DeviceObject 诊断页：展示 DriverObject 下挂载的设备链。
    m_deviceObjectPage = new QWidget(m_objectDetailTabWidget);
    QVBoxLayout* deviceLayout = new QVBoxLayout(m_deviceObjectPage);
    deviceLayout->setContentsMargins(0, 0, 0, 0);
    deviceLayout->setSpacing(4);
    deviceLayout->addWidget(new QLabel(
        driverText(
            "driver.object.device_chain.title",
            QStringLiteral("DeviceObject / AttachedDevice 链")),
        m_deviceObjectPage));

    m_deviceObjectTable = new ks::ui::VisibleTableWidget(m_deviceObjectPage);
    // 单个驱动的设备链子表保留复制导出，收拢重复快照操作。
    ks::ui::SetTableActionBarMode(m_deviceObjectTable, ks::ui::TableActionBarMode::Compact);
    m_deviceObjectTable->setColumnCount(10);
    m_deviceObjectTable->setHorizontalHeaderLabels(driverDeviceObjectTableHeaders());
    configureReadOnlyTable(m_deviceObjectTable);
    m_deviceObjectTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    deviceLayout->addWidget(m_deviceObjectTable, 1);
    addNavigationPage(m_objectDetailTabWidget,m_deviceObjectPage,"objects.device",QIcon(":/Icon/process_list.svg"));

    // DriverExtension 诊断页：当前协议不直接暴露 DriverExtension 指针，因此展示关联证据。
    m_driverExtensionPage = new QWidget(m_objectDetailTabWidget);
    QVBoxLayout* driverExtensionLayout = new QVBoxLayout(m_driverExtensionPage);
    driverExtensionLayout->setContentsMargins(0, 0, 0, 0);
    driverExtensionLayout->setSpacing(4);
    m_driverExtensionStatusLabel = new QLabel(
        driverText(
            "driver.object.driver_extension.status.waiting",
            QStringLiteral("状态：等待 DriverObject 查询。")),
        m_driverExtensionPage);
    m_driverExtensionStatusLabel->setWordWrap(true);
    driverExtensionLayout->addWidget(m_driverExtensionStatusLabel);
    m_driverExtensionEvidenceTable = new ks::ui::VisibleTableWidget(m_driverExtensionPage);
    // 扩展字段是当前对象查询的简要证据，避免小表被工具条挤占。
    ks::ui::SetTableActionBarMode(m_driverExtensionEvidenceTable, ks::ui::TableActionBarMode::None);
    m_driverExtensionEvidenceTable->setColumnCount(6);
    m_driverExtensionEvidenceTable->setHorizontalHeaderLabels(driverEvidenceTableHeaders());
    configureReadOnlyTable(m_driverExtensionEvidenceTable);
    m_driverExtensionEvidenceTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_driverExtensionEvidenceTable->horizontalHeader()->setSectionResizeMode(5, QHeaderView::Stretch);
    driverExtensionLayout->addWidget(m_driverExtensionEvidenceTable, 1);
    addNavigationPage(m_objectDetailTabWidget,m_driverExtensionPage,"objects.extension",QIcon(":/Icon/process_critical.svg"));

    // MajorFunction 诊断页：展示 IRP 分发入口及其模块归属。
    m_majorFunctionPage = new QWidget(m_objectDetailTabWidget);
    QVBoxLayout* majorLayout = new QVBoxLayout(m_majorFunctionPage);
    majorLayout->setContentsMargins(0, 0, 0, 0);
    majorLayout->setSpacing(4);
    majorLayout->addWidget(new QLabel(
        driverText("driver.object.major_function.title", QStringLiteral("MajorFunction 表")),
        m_majorFunctionPage));

    m_majorFunctionTable = new ks::ui::VisibleTableWidget(m_majorFunctionPage);
    // 派遣入口指针变化是核心诊断目标，保留完整对比能力。
    ks::ui::SetTableActionBarMode(m_majorFunctionTable, ks::ui::TableActionBarMode::Full);
    m_majorFunctionTable->setColumnCount(5);
    m_majorFunctionTable->setHorizontalHeaderLabels(driverMajorFunctionTableHeaders());
    configureReadOnlyTable(m_majorFunctionTable);
    m_majorFunctionTable->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
    /*
     * 右键装一条 R-1 内存监视。
     *
     * 这一页能回答"这条 dispatch 现在指向哪儿"，但答不出"是谁把它改成这样的"
     * —— 那个动作已经过去了。监视回答的是下一次：装上之后继续正常用系统，
     * 等有人再动它时记下 RIP、模块与地址空间。
     *
     * 两项分别对应两个不同的问题，不要合并：
     * - 写入 DriverObject 所在页 = 谁在装 hook（MajorFunction 槽位与
     *   DriverObject 落在同一页上，EPT 页粒度下这本来就是同一件事）；
     * - 执行这条 dispatch = 谁在用它。
     */
    m_majorFunctionTable->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(
        m_majorFunctionTable,
        &QTableWidget::customContextMenuRequested,
        m_majorFunctionTable,
        [this](const QPoint& localPosition) {
            QTableWidget* const table = m_majorFunctionTable;
            if (table == nullptr)
            {
                return;
            }
            const QModelIndex clicked = table->indexAt(localPosition);
            if (clicked.isValid())
            {
                table->setCurrentCell(clicked.row(), clicked.column());
            }
            const int row = table->currentRow();
            const quint64 objectAddress =
                table->property("ks_driver_object_address").toULongLong();
            const QString driverName =
                table->property("ks_driver_object_name").toString();
            const quint64 dispatchAddress =
                (row >= 0 && table->item(row, 0) != nullptr)
                    ? table->item(row, 0)->data(Qt::UserRole).toULongLong()
                    : 0ULL;
            // 槽位地址：&DriverObject->MajorFunction[i]，由驱动逐项回报。
            const quint64 slotAddress =
                (row >= 0 && table->item(row, 0) != nullptr)
                    ? table->item(row, 0)->data(Qt::UserRole + 1).toULongLong()
                    : 0ULL;
            const QString majorName =
                (row >= 0 && table->item(row, 0) != nullptr)
                    ? table->item(row, 0)->text()
                    : QString();

            QMenu menu(table);
            menu.setStyleSheet(KswordTheme::ContextMenuStyle());
            // QMenu 默认不显示 QAction 的 tooltip；监视项的不可用原因写在 tooltip 里。
            menu.setToolTipsVisible(true);
            /*
             * 槽位监视排在最前面。
             *
             * 它才是 issue #195 第二十四节那条工作流的正中心：用户选中
             * MajorFunction[IRP_MJ_DEVICE_CONTROL] 这一项，问"下一次是谁改了
             * 它"。监视整个对象是它的退路而不是等价物——对象跨页时高位的几项
             * 根本不在被监视的那一页上。
             */
            QAction* const watchSlot = menu.addAction(driverText(
                "driver.object.major_function.menu.hvm_watch_slot",
                QStringLiteral("HVM 监视：下一次写入这一项槽位")));
            watchSlot->setEnabled(slotAddress != 0ULL);
            watchSlot->setToolTip(slotAddress != 0ULL
                ? driverText(
                    "driver.object.major_function.menu.hvm_watch_slot.tip",
                    QStringLiteral("只盯这一项（8 字节）的下一次写入，记下访问者的 RIP、模块与地址空间。硬件实际监视的是这一项所在的整个 4 KiB 页，安装对话框会把两套数字并排显示。"))
                : driverText(
                    "driver.object.major_function.menu.hvm_watch_slot.unavailable",
                    QStringLiteral("当前驱动没有回报槽位地址，无法只监视这一项；请更新驱动，或改用下面的整对象监视。")));
            QAction* const watchObject = menu.addAction(driverText(
                "driver.object.major_function.menu.hvm_watch_object",
                QStringLiteral("HVM 监视：下一次写入这个 DriverObject（含 MajorFunction 表）")));
            watchObject->setEnabled(objectAddress != 0ULL);
            watchObject->setToolTip(driverText(
                "driver.object.major_function.menu.hvm_watch_object.tip",
                QStringLiteral("只监视 DriverObject 基址所在页，落在下一页的 MajorFunction 表项不受监视。要盯住某一项，请用上一条。")));
            QAction* const watchDispatch = menu.addAction(driverText(
                "driver.object.major_function.menu.hvm_watch_dispatch",
                QStringLiteral("HVM 监视：下一次执行这条 dispatch 例程")));
            watchDispatch->setEnabled(dispatchAddress != 0ULL);

            QAction* const chosen =
                menu.exec(table->viewport()->mapToGlobal(localPosition));
            if (chosen == watchSlot && slotAddress != 0ULL)
            {
                ks::ui::HvmWatchRequest request;
                request.virtualAddress = true;
                request.address = slotAddress;
                // 一项就是一个 dispatch 函数指针，x64 上恒为 8 字节。
                request.length = sizeof(void*);
                request.access = KSWORD_ARK_HVM_EPT_ACCESS_WRITE;
                request.label = driverText(
                    "driver.object.major_function.menu.hvm_watch_slot.label",
                    QStringLiteral("%1 的 MajorFunction[%2]"))
                    .arg(driverName.isEmpty()
                        ? QStringLiteral("DriverObject 0x%1").arg(objectAddress, 0, 16)
                        : driverName)
                    .arg(majorName);
                ks::ui::openHvmWatch(this, request);
            }
            else if (chosen == watchObject && objectAddress != 0ULL)
            {
                ks::ui::HvmWatchRequest request;
                request.virtualAddress = true;
                request.address = objectAddress;
                /*
                 * 请求范围留 0（整页）而不是编一个 DRIVER_OBJECT 的大小：
                 * 那个结构的布局是版本相关的，写死一个偏移只会在某个版本上
                 * 悄悄把范围判据算错，而范围判据错了的表现是一句读起来正确
                 * 的错误结论。
                 */
                request.length = 0ULL;
                request.access = KSWORD_ARK_HVM_EPT_ACCESS_WRITE;
                request.label = driverText(
                    "driver.object.major_function.menu.hvm_watch_object.label",
                    QStringLiteral("DriverObject %1"))
                    .arg(driverName.isEmpty()
                        ? QStringLiteral("0x%1").arg(objectAddress, 0, 16)
                        : driverName);
                ks::ui::openHvmWatch(this, request);
            }
            else if (chosen == watchDispatch && dispatchAddress != 0ULL)
            {
                ks::ui::HvmWatchRequest request;
                request.virtualAddress = true;
                request.address = dispatchAddress;
                request.length = 1ULL;
                request.access = KSWORD_ARK_HVM_EPT_ACCESS_EXECUTE;
                request.label = driverText(
                    "driver.object.major_function.menu.hvm_watch_dispatch.label",
                    QStringLiteral("%1 的 %2 dispatch 例程"))
                    .arg(driverName.isEmpty()
                        ? QStringLiteral("DriverObject")
                        : driverName)
                    .arg(majorName);
                ks::ui::openHvmWatch(this, request);
            }
        });
    majorLayout->addWidget(m_majorFunctionTable, 1);
    addNavigationPage(m_objectDetailTabWidget,m_majorFunctionPage,"objects.major",QIcon(":/Icon/process_threads.svg"));

    // FastIo 诊断页：当前协议只回填完整性侧证据，因此以证据表方式展示。
    m_fastIoPage = new QWidget(m_objectDetailTabWidget);
    QVBoxLayout* fastIoLayout = new QVBoxLayout(m_fastIoPage);
    fastIoLayout->setContentsMargins(0, 0, 0, 0);
    fastIoLayout->setSpacing(4);
    m_fastIoStatusLabel = new QLabel(
        driverText(
            "driver.object.fast_io.status.waiting",
            QStringLiteral("状态：等待 Driver Integrity 证据。")),
        m_fastIoPage);
    m_fastIoStatusLabel->setWordWrap(true);
    fastIoLayout->addWidget(m_fastIoStatusLabel);
    m_fastIoEvidenceTable = new ks::ui::VisibleTableWidget(m_fastIoPage);
    // FastIo 回调地址与归属需要跨次快照比较。
    ks::ui::SetTableActionBarMode(m_fastIoEvidenceTable, ks::ui::TableActionBarMode::Full);
    m_fastIoEvidenceTable->setColumnCount(6);
    m_fastIoEvidenceTable->setHorizontalHeaderLabels(driverEvidenceTableHeaders());
    configureReadOnlyTable(m_fastIoEvidenceTable);
    m_fastIoEvidenceTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_fastIoEvidenceTable->horizontalHeader()->setSectionResizeMode(5, QHeaderView::Stretch);
    /*
     * FastIo 槽位的 HVM 监视入口。
     *
     * 两项对应两个不同的问题：写槽位问的是"谁改了这张表"，执行例程问的是
     * "下一次它真的被调用"。地址不从表格文本回解，而是取填表时随行存下的
     * 原始值（DriverDock.Operation.cpp 里 setData(Qt::UserRole, ...)）——从
     * 压缩过的地址文本反推，会在格式变一次之后悄悄监视错一页，而那种错误
     * 的表现是一句读起来完全正确的错误结论。
     */
    m_fastIoEvidenceTable->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(
        m_fastIoEvidenceTable,
        &QTableWidget::customContextMenuRequested,
        m_fastIoEvidenceTable,
        [this](const QPoint& localPosition) {
            QTableWidget* const table = m_fastIoEvidenceTable;
            if (table == nullptr)
            {
                return;
            }
            const QModelIndex clicked = table->indexAt(localPosition);
            if (clicked.isValid())
            {
                table->setCurrentCell(clicked.row(), clicked.column());
            }
            const int row = table->currentRow();
            // 这张表混装五类证据，只有 FAST_IO 行谈得上"FastIo 槽位"。
            const unsigned long evidenceClass =
                (row >= 0 && table->item(row, 0) != nullptr)
                    ? table->item(row, 0)->data(Qt::UserRole).toUInt()
                    : 0UL;
            const quint64 slotAddress =
                (row >= 0 && table->item(row, 1) != nullptr)
                    ? table->item(row, 1)->data(Qt::UserRole).toULongLong()
                    : 0ULL;
            const quint64 routineAddress =
                (row >= 0 && table->item(row, 2) != nullptr)
                    ? table->item(row, 2)->data(Qt::UserRole).toULongLong()
                    : 0ULL;
            const QString rowDescription =
                (row >= 0 && table->item(row, 5) != nullptr)
                    ? table->item(row, 5)->text()
                    : QString();
            const bool isFastIo =
                evidenceClass == KSWORD_ARK_DRIVER_INTEGRITY_CLASS_FAST_IO;

            QMenu menu(table);
            menu.setStyleSheet(KswordTheme::ContextMenuStyle());
            // QMenu 默认不显示 QAction 的 tooltip；监视项的说明写在 tooltip 里。
            menu.setToolTipsVisible(true);
            QAction* const watchSlot = menu.addAction(driverText(
                "driver.object.fast_io.menu.hvm_watch_slot",
                QStringLiteral("HVM 监视：下一次写入这个 FastIo 槽位")));
            watchSlot->setEnabled(isFastIo && slotAddress != 0ULL);
            watchSlot->setToolTip(driverText(
                "driver.object.fast_io.menu.hvm_watch_slot.tip",
                QStringLiteral("等下一次有人写这一项时记下访问者的 RIP、模块与地址空间。命中不阻止写入，也不会让常驻退出；硬件实际监视的是这一项所在的整个 4 KiB 页。")));
            QAction* const watchRoutine = menu.addAction(driverText(
                "driver.object.fast_io.menu.hvm_watch_routine",
                QStringLiteral("HVM 监视：下一次执行这条 FastIo 例程")));
            watchRoutine->setEnabled(isFastIo && routineAddress != 0ULL);
            watchRoutine->setToolTip(driverText(
                "driver.object.fast_io.menu.hvm_watch_routine.tip",
                QStringLiteral("等这条例程下一次真的被调用时记下现场。它回答的是“这个槽位现在指向的代码有没有在跑”，与“谁改了这个槽位”是两个不同的问题。")));

            QAction* const chosen =
                menu.exec(table->viewport()->mapToGlobal(localPosition));
            if (chosen == watchSlot && slotAddress != 0ULL)
            {
                ks::ui::HvmWatchRequest request;
                request.virtualAddress = true;
                request.address = slotAddress;
                // FastIo 表的每一项都是一个函数指针，x64 上恒为 8 字节。
                request.length = sizeof(void*);
                request.access = KSWORD_ARK_HVM_EPT_ACCESS_WRITE;
                request.label = driverText(
                    "driver.object.fast_io.menu.hvm_watch_slot.label",
                    QStringLiteral("FastIo 槽位 %1"))
                    .arg(rowDescription.isEmpty()
                        ? QStringLiteral("0x%1").arg(slotAddress, 0, 16)
                        : rowDescription);
                ks::ui::openHvmWatch(this, request);
            }
            else if (chosen == watchRoutine && routineAddress != 0ULL)
            {
                ks::ui::HvmWatchRequest request;
                request.virtualAddress = true;
                request.address = routineAddress;
                request.length = 1ULL;
                request.access = KSWORD_ARK_HVM_EPT_ACCESS_EXECUTE;
                request.label = driverText(
                    "driver.object.fast_io.menu.hvm_watch_routine.label",
                    QStringLiteral("FastIo 例程 %1"))
                    .arg(rowDescription.isEmpty()
                        ? QStringLiteral("0x%1").arg(routineAddress, 0, 16)
                        : rowDescription);
                ks::ui::openHvmWatch(this, request);
            }
        });
    fastIoLayout->addWidget(m_fastIoEvidenceTable, 1);
    addNavigationPage(m_objectDetailTabWidget,m_fastIoPage,"objects.fastio",QIcon(":/Icon/process_pause.svg"));

    if (m_objectDetailTabWidget != nullptr)
    {
        m_objectDetailTabWidget->setCurrentIndex(0);
    }

    const QPointer<DriverDock> guardThis(this);
    new DriverObjectEvidenceShowObserver(m_objectInfoPage, [guardThis]()
        {
            if (guardThis != nullptr)
            {
                guardThis->rebuildDriverObjectEvidenceViews();
            }
        });
    rebuildDriverObjectEvidenceViews();

    addNavigationPage(m_tabWidget,m_objectInfoPage,"objects",QIcon(":/Icon/process_details.svg"));
}

void DriverDock::initializeModuleCrossViewTab()
{
    // 模块 Cross-View 页：
    // - 仅从已缓存的 Driver Integrity 结果投影出 ModuleView / PsLoadedModules / DriverObject / DriverSection 等证据；
    // - 不额外发起危险操作，也不引入新 R0 协议。
    m_moduleCrossViewPage = new QWidget(m_tabWidget);
    m_moduleCrossViewLayout = new QVBoxLayout(m_moduleCrossViewPage);
    m_moduleCrossViewLayout->setContentsMargins(4, 4, 4, 4);
    m_moduleCrossViewLayout->setSpacing(6);

    m_moduleCrossViewToolLayout = new QHBoxLayout();
    m_moduleCrossViewToolLayout->setContentsMargins(0, 0, 0, 0);
    m_moduleCrossViewToolLayout->setSpacing(6);

    // 本页自己的对比目标：名称与基址至少填一项，刷新只读这两个输入框，与完整性页输入框互不覆盖。
    m_moduleCrossViewDriverNameEdit = new QLineEdit(m_moduleCrossViewPage);
    m_moduleCrossViewDriverNameEdit->setPlaceholderText(
        driverText("driver.cross_view.form.driver_name.placeholder", QStringLiteral("驱动名，如 \\Driver\\Name")));
    m_moduleCrossViewDriverNameEdit->setToolTip(
        driverText(
            "driver.cross_view.form.driver_name.tooltip",
            QStringLiteral("要对比的驱动对象名。驱动名和模块基址至少填写一项。")));
    m_moduleCrossViewModuleBaseEdit = new QLineEdit(m_moduleCrossViewPage);
    m_moduleCrossViewModuleBaseEdit->setPlaceholderText(
        driverText("driver.cross_view.form.module_base.placeholder", QStringLiteral("十六进制基址")));
    // 基址解析规则与完整性页相同，沿用同一条悬停说明。
    m_moduleCrossViewModuleBaseEdit->setToolTip(
        driverText(
            "driver.integrity.form.module_base.tooltip",
            QStringLiteral("模块基址，按十六进制解析，可以不写 0x。")));
    m_moduleCrossViewModuleBaseEdit->setMaximumWidth(150);
    // 与完整性页相同：名称与基址是独立参数输入，不能继承透明工具带而失去边界。
    ks::ui::StyleStandaloneInput(m_moduleCrossViewDriverNameEdit);
    ks::ui::StyleStandaloneInput(m_moduleCrossViewModuleBaseEdit);

    // 填入按钮与完整性页“填充”按钮同图标、同取目标规则，只填写不查询。
    m_moduleCrossViewFillFromSelectionButton = new QPushButton(
        QIcon(QStringLiteral(":/Icon/process_details.svg")), QString(), m_moduleCrossViewPage);
    KswordTheme::ApplyCompactIconButtonMetrics(m_moduleCrossViewFillFromSelectionButton);
    ks::ui::ApplyFlatButtonTheme(m_moduleCrossViewFillFromSelectionButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    m_moduleCrossViewFillFromSelectionButton->setToolTip(
        driverText(
            "driver.integrity.form.fill.tooltip",
            QStringLiteral("按最近选中的驱动服务或内核模块填入名称和基址")));

    m_moduleCrossViewRefreshButton = new QPushButton(m_moduleCrossViewPage);
    m_moduleCrossViewRefreshButton->setIcon(QIcon(":/Icon/process_refresh.svg"));
    // 刷新读取本页填写的目标；两页共用一份结果，完整性页表格会一起更新。
    m_moduleCrossViewRefreshButton->setToolTip(
        driverText(
            "driver.cross_view.refresh.target_tooltip",
            QStringLiteral("按本页的驱动名或模块基址重新查询，完整性页的结果会一起更新。")));
    KswordTheme::ApplyCompactIconButtonMetrics(m_moduleCrossViewRefreshButton);
    // Cross-View 证据重建入口仍走原连接，仅明确工具按钮的状态样式所有权。
    ks::ui::ApplyFlatButtonTheme(m_moduleCrossViewRefreshButton,
        ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);

    m_moduleCrossViewStatusLabel = new QLabel(
        driverText("driver.cross_view.status.waiting", QStringLiteral("状态：等待刷新")),
        m_moduleCrossViewPage);
    m_moduleCrossViewStatusLabel->setWordWrap(true);

    // 工具行按“目标 → 填入 → 刷新 → 状态”排列，与完整性页工具行顺序一致。
    m_moduleCrossViewToolLayout->addWidget(m_moduleCrossViewDriverNameEdit, 1);
    m_moduleCrossViewToolLayout->addWidget(m_moduleCrossViewModuleBaseEdit);
    m_moduleCrossViewToolLayout->addWidget(m_moduleCrossViewFillFromSelectionButton);
    m_moduleCrossViewToolLayout->addWidget(m_moduleCrossViewRefreshButton);
    m_moduleCrossViewToolLayout->addWidget(m_moduleCrossViewStatusLabel, 1);
    ks::ui::NormalizeToolbarRow(m_moduleCrossViewToolLayout);
    m_moduleCrossViewLayout->addLayout(m_moduleCrossViewToolLayout);

    m_moduleCrossViewTable = new ks::ui::VisibleTableWidget(m_moduleCrossViewPage);
    // 模块多来源视图属于核心现场证据，保留完整操作栏。
    ks::ui::SetTableActionBarMode(m_moduleCrossViewTable, ks::ui::TableActionBarMode::Full);
    m_moduleCrossViewTable->setColumnCount(7);
    m_moduleCrossViewTable->setHorizontalHeaderLabels(driverModuleCrossViewTableHeaders());
    m_moduleCrossViewTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_moduleCrossViewTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_moduleCrossViewTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_moduleCrossViewTable->setAlternatingRowColors(true);
    m_moduleCrossViewTable->verticalHeader()->setVisible(false);
    m_moduleCrossViewTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_moduleCrossViewTable->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
    m_moduleCrossViewTable->horizontalHeader()->setSectionResizeMode(6, QHeaderView::Stretch);
    installDriverTableCopyMenu(m_moduleCrossViewTable);
    m_moduleCrossViewLayout->addWidget(m_moduleCrossViewTable, 1);

    addNavigationPage(m_tabWidget,m_moduleCrossViewPage,"module_cross_view",QIcon(":/Icon/process_list.svg"));
    rebuildModuleCrossViewTable();

    // 每次显示本页时：本页目标为空而完整性页已填写，就带入完整性页的目标，只填写不查询。
    // 复用对象页的显示观察器（只在本页收到 Show 时回调，不扫描其它控件）。
    const QPointer<DriverDock> guardCrossView(this);
    new DriverObjectEvidenceShowObserver(m_moduleCrossViewPage, [guardCrossView]()
        {
            if (guardCrossView != nullptr)
            {
                guardCrossView->prefillModuleCrossViewTargetFromIntegrity();
            }
        });
}

void DriverDock::initializeConnections()
{
    // 概览页：刷新与过滤连接。
    connect(m_refreshServiceButton, &QPushButton::clicked, this, [this]()
        {
            refreshDriverServiceRecords();
        });
    connect(m_refreshModuleButton, &QPushButton::clicked, this, [this]()
        {
            refreshLoadedKernelModuleRecords();
        });
    connect(m_refreshModuleEvidenceButton, &QPushButton::clicked, this, [this]()
        {
            refreshLoadedModuleEvidenceAsync();
        });
    connect(m_serviceFilterEdit, &QLineEdit::textChanged, this, [this](const QString&)
        {
            queueDriverTableFilter(TableFilterTarget::Services);
        });
    connect(m_moduleFilterEdit, &QLineEdit::textChanged, this, [this](const QString&)
        {
            queueDriverTableFilter(TableFilterTarget::Modules);
        });

    // 内核模块页：刷新、过滤和统一详情布局连接。
    connect(m_serviceTable, &QTableWidget::itemSelectionChanged, this, [this]()
        {
            syncOperateFormBySelectedService();
        });
    ks::ui::InstallKeyboardItemActivation(m_serviceTable);
    connect(m_serviceTable, &QTableWidget::cellDoubleClicked, this, [this](const int, const int)
        {
            syncOperateFormBySelectedService();
            if (m_tabWidget != nullptr && m_operatePage != nullptr)
            {
                m_tabWidget->setCurrentWidget(m_operatePage);
            }
        });
    connect(m_serviceTable, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& localPosition)
        {
            showServiceTableContextMenu(localPosition);
        });
    connect(m_moduleTable, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& localPosition)
        {
            showModuleTableContextMenu(localPosition);
        });
    connect(m_moduleTable, &QTableWidget::itemSelectionChanged, this, [this]()
        {
            showSelectedModuleEvidenceDetail();
        });
    // 记录用户最近一次在哪张表里选中驱动，完整性页“填充”按钮据此取目标；
    // 只认持有焦点的表格，刷新或过滤自动选中的行不计入。
    connect(m_serviceTable, &QTableWidget::itemSelectionChanged, this, [this]()
        {
            noteDriverSelectionSource(m_serviceTable, DriverSelectionSource::Service);
        });
    connect(m_moduleTable, &QTableWidget::itemSelectionChanged, this, [this]()
        {
            noteDriverSelectionSource(m_moduleTable, DriverSelectionSource::Module);
        });

    // Revisions identify the exact form submitted, including programmatic selection fills.
    for (QLineEdit* edit : { m_serviceNameEdit, m_displayNameEdit,
             m_binaryPathEdit, m_descriptionEdit })
    {
        connect(edit, &QLineEdit::textChanged, this,
            [this]() { ++m_serviceFormRevision; });
    }
    for (QComboBox* combo : { m_startTypeCombo, m_errorControlCombo })
    {
        connect(combo, qOverload<int>(&QComboBox::currentIndexChanged), this,
            [this]() { ++m_serviceFormRevision; });
    }

    // 操作页：浏览路径、注册更新、挂载卸载、删除、状态查询。
    connect(m_browsePathButton, &QPushButton::clicked, this, [this]()
        {
            const QString filePath = QFileDialog::getOpenFileName(
                this,
                driverText("driver.dialog.select_file.title", QStringLiteral("选择驱动文件")),
                QString(),
                QStringLiteral("Driver Files (*.sys);;All Files (*.*)"));
            if (!filePath.isEmpty() && m_binaryPathEdit != nullptr)
            {
                m_binaryPathEdit->setText(filePath);
            }
        });
    connect(m_registerOrUpdateButton, &QPushButton::clicked, this, [this]()
        {
            registerOrUpdateDriverService();
        });
    connect(m_loadDriverButton, &QPushButton::clicked, this, [this]()
        {
            loadSelectedDriverService();
        });
    connect(m_unloadDriverButton, &QPushButton::clicked, this, [this]()
        {
            unloadSelectedDriverService();
        });
    connect(m_deleteServiceButton, &QPushButton::clicked, this, [this]()
        {
            deleteSelectedDriverService();
        });
    connect(m_refreshStateButton, &QPushButton::clicked, this, [this]()
        {
            refreshSelectedServiceStateToForm();
        });

    // 调试输出：启动、停止、清空、复制。
    connect(m_startCaptureButton, &QPushButton::clicked, this, [this]()
        {
            startDebugOutputCapture();
        });
    connect(m_stopCaptureButton, &QPushButton::clicked, this, [this]()
        {
            stopDebugOutputCapture();
        });
    connect(m_clearDebugOutputButton, &QPushButton::clicked, this, [this]()
        {
            clearDebugOutputLines();
        });
    connect(m_copyDebugOutputButton, &QPushButton::clicked, this, [this]()
        {
            if (m_debugOutputEdit == nullptr || QGuiApplication::clipboard() == nullptr)
            {
                return;
            }
            QGuiApplication::clipboard()->setText(m_debugOutputEdit->text());
        });

    // 对象信息页：按最近选中的驱动服务或内核模块填充 DriverObject 名称；查询由查询按钮或回车发起。
    connect(m_fillObjectDriverNameButton, &QPushButton::clicked, this, [this]()
        {
            fillObjectDriverNameFromSelection();
        });
    connect(m_queryObjectInfoButton, &QPushButton::clicked, this, [this]()
        {
            querySelectedDriverObjectInfo();
        });
    connect(m_objectDriverNameEdit, &QLineEdit::returnPressed, this, [this]()
        {
            querySelectedDriverObjectInfo();
        });
    connect(m_objectEvidenceRefreshButton, &QPushButton::clicked, this, [this]()
        {
            // 显式刷新继续重新投影完整缓存；隐藏子页在首次可见时消费同一最新代次。
            ++m_driverObjectEvidenceRevision;
            rebuildDriverObjectEvidenceViews();
        });
    connect(m_objectDetailTabWidget, &QTabWidget::currentChanged, this, [this](int)
        {
            rebuildDriverObjectEvidenceViews();
        });

    // 驱动完整性页：所有动作均为只读查询或本地过滤，不提供修复/写入按钮。
    connect(m_integrityRefreshButton, &QPushButton::clicked, this, [this]()
        {
            refreshDriverIntegrityAsync(false);
        });
    connect(m_integrityCpuOnlyButton, &QPushButton::clicked, this, [this]()
        {
            refreshDriverIntegrityAsync(true);
        });
    connect(m_integrityRiskOnlyCheck, &QCheckBox::toggled, this, [this]()
        {
            rebuildDriverIntegrityTable();
            showSelectedDriverIntegrityDetail();
        });
    connect(m_integrityFillFromSelectionButton, &QPushButton::clicked, this, [this]()
        {
            // 按最近一次选择的驱动服务或内核模块填入名称与基址，留在完整性页。
            fillIntegrityTargetFromSelection();
        });
    connect(m_integrityTable, &QTableWidget::currentCellChanged, this, [this](int, int, int, int)
        {
            showSelectedDriverIntegrityDetail();
        });

    // 证据投影页：只读刷新和表内选择，不触发任何修复动作。
    connect(m_moduleCrossViewRefreshButton, &QPushButton::clicked, this, [this]()
        {
            // 读取 Cross-View 页自己的名称框和基址框，输入问题写在本页状态栏。
            refreshDriverIntegrityAsync(false, true);
        });
    connect(m_moduleCrossViewFillFromSelectionButton, &QPushButton::clicked, this, [this]()
        {
            // 按最近一次选择的驱动服务或内核模块填入本页目标，留在本页且不查询。
            fillModuleCrossViewTargetFromSelection();
        });
    connect(m_moduleCrossViewTable, &QTableWidget::currentCellChanged, this, [this](int, int, int, int)
        {
            // 状态栏正在说明问题或写明了结果对应的驱动时，选中行不改写这段文字。
            if (m_moduleCrossViewStatusHoldsProblem || !m_driverIntegrityResultTarget.isEmpty())
            {
                return;
            }
            if (m_moduleCrossViewStatusLabel != nullptr && m_moduleCrossViewTable != nullptr)
            {
                m_moduleCrossViewStatusLabel->setText(
                    driverText("driver.cross_view.status.projected", QStringLiteral("状态：当前显示 %1 条投影证据。"))
                    .arg(m_moduleCrossViewTable->rowCount()));
            }
        });

    // 已卸载驱动页本身仍由 DriverDock.Unloaded.cpp 唯一构建和连接。
    // 这里仅附加远端已有的 PiDDB 精确管理动作，不重复查询、过滤、详情或复制连接。
    if (m_unloadedPiddbPage != nullptr &&
        m_unloadedPiddbSourceLayout != nullptr &&
        m_unloadedPiddbTable != nullptr &&
        m_unloadedPiddbRefreshButton != nullptr &&
        m_unloadedPiddbMmSourceRadio != nullptr &&
        m_unloadedPiddbPiDdbSourceRadio != nullptr &&
        m_unloadedPiddbCiSourceRadio != nullptr)
    {
        m_unloadedPiddbDeleteButton = new QPushButton(
            driverText(
                "driver.unloaded.delete_exact",
                QStringLiteral("删除选中 PiDDB 表项")),
            m_unloadedPiddbPage);
        m_unloadedPiddbDeleteButton->setStyleSheet(
            KswordTheme::ThemedButtonStyle());
        m_unloadedPiddbDeleteButton->setEnabled(false);
        m_unloadedPiddbSourceLayout->insertWidget(
            m_unloadedPiddbSourceLayout->indexOf(
                m_unloadedPiddbRefreshButton),
            m_unloadedPiddbDeleteButton);

        connect(
            m_unloadedPiddbDeleteButton,
            &QPushButton::clicked,
            this,
            &DriverDock::deleteSelectedPiDdbEntry);
        connect(
            m_unloadedPiddbTable,
            &QTableWidget::currentCellChanged,
            this,
            [this](int, int, int, int) {
                updatePiDdbDeleteButtonState();
            });
        connect(
            m_unloadedPiddbRefreshButton,
            &QPushButton::clicked,
            this,
            [this]() {
                if (m_unloadedPiddbDeleteButton != nullptr)
                {
                    m_unloadedPiddbDeleteButton->setEnabled(false);
                }
            });
        const auto disableDeleteOnSourceChange =
            [this](const bool) {
                if (m_unloadedPiddbDeleteButton != nullptr)
                {
                    m_unloadedPiddbDeleteButton->setEnabled(false);
                }
            };
        connect(
            m_unloadedPiddbMmSourceRadio,
            &QRadioButton::toggled,
            this,
            disableDeleteOnSourceChange);
        connect(
            m_unloadedPiddbPiDdbSourceRadio,
            &QRadioButton::toggled,
            this,
            disableDeleteOnSourceChange);
        connect(
            m_unloadedPiddbCiSourceRadio,
            &QRadioButton::toggled,
            this,
            disableDeleteOnSourceChange);
    }
}
