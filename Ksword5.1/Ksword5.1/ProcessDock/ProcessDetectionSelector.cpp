#include "ProcessDetectionSelector.h"
#include "ProcessResearchCatalog.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/UI_All.h"
#include "../UI/TablePresentation.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/FlowLayout.h"
#include "../UI/TableColumnAutoFit.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLineEdit>
#include <QTabWidget>
#include <QHeaderView>
#include <QVBoxLayout>
#include <QCheckBox>
#include <QComboBox>

namespace
{
    // createSelectorSection：
    // - 作用：创建枚举方案窗口里的一个分区（二级窗口细线标题 + 一行用途说明 + 字段表单）；
    // - 调用方式：ProcessDetectionSelector::edit 中基础设置与三个采集输入分区各调用一次；
    // - 传入：title 分区标题中文源文；description 分区说明中文源文；parent 父控件；
    //         sectionOut 接收分区控件指针，由调用方加入所在布局；
    // - 传出：分区内的 ParameterForm，调用方随后 addField。
    ks::ui::ParameterForm* createSelectorSection(
        const QString& title,
        const QString& description,
        QWidget* parent,
        QGroupBox** sectionOut)
    {
        // section：分区外框，留白与标题样式由二级窗口共享入口负责。
        auto* section = new QGroupBox(title, parent);
        auto* sectionLayout = new QVBoxLayout(section); // sectionLayout：分区内布局，说明行插在最上方。
        ks::ui::StyleSecondarySection(section);
        ks::ui::SetParameterSectionDescription(section, description);

        // form：字段表单，只取自然高度，窄窗口自动改为标签在上。
        auto* form = new ks::ui::ParameterForm(section);
        sectionLayout->addWidget(form);
        if (sectionOut != nullptr)
        {
            *sectionOut = section;
        }
        return form;
    }
}

namespace ksword::detection
{
    using ks::i18n::sourceText;

    ProcessDetectionSelector::ProcessDetectionSelector(bool deep, QWidget* parent)
        : QPushButton(parent), m_deep(deep), m_selected(DetectionDefaults(deep))
    {
        setObjectName(QStringLiteral("process_detection_selector"));
        connect(this, &QPushButton::clicked, this, &ProcessDetectionSelector::edit);
        updateCaption();
    }

    void ProcessDetectionSelector::updateCaption()
    {
        setText(sourceText(QStringLiteral("枚举方案")));
    }

    void ProcessDetectionSelector::edit()
    {
        auto* dialog = new QDialog(window());
        dialog->setWindowModality(Qt::WindowModal);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle(sourceText(QStringLiteral("枚举方案")));
        ks::ui::StyleSecondaryManagerWindow(dialog);
        ks::ui::applyResponsiveWindowGeometry(dialog, this, {830, 660}, {360, 320});
        auto* outer = new QVBoxLayout(dialog);
        ks::ui::StyleSecondaryContentLayout(outer);
        auto* tabs = new QTabWidget(dialog);
        ks::ui::StyleSecondaryTabs(tabs);
        // 1) “基础设置”分区：遍历接口与内核对比开关，每个字段带一行说明。
        QGroupBox* baseSection = nullptr; // baseSection：基础设置分区，位于检测方法页签上方。
        ks::ui::ParameterForm* baseForm = createSelectorSection( // baseForm：基础设置字段表单。
            QStringLiteral("基础设置"),
            QStringLiteral("进程列表刷新时使用的遍历接口与隐藏进程对比"),
            dialog,
            &baseSection);
        // strategy：遍历策略下拉框，取值 0/1 与 ProcessDock 的 toStrategy 下标一致，只能选列表项。
        auto* strategy = new ks::ui::EnumValueCombo(baseForm);
        strategy->setRawInputAllowed(false);
        strategy->setValueDisplayRadix(0);
        strategy->addOption(
            0,
            ks::i18n::text(QStringLiteral("process.strategy.toolhelp"), QStringLiteral("Toolhelp Snapshot / Process32First / Process32Next")),
            QStringLiteral("用 Toolhelp 快照逐个遍历进程"));
        strategy->addOption(
            1,
            QStringLiteral("NtQuerySystemInformation"),
            QStringLiteral("一次读取系统进程信息表，默认方式"));
        strategy->setMaximumWidth(390);
        strategy->setValue(m_strategyIndex);
        // 字段说明取当前选项的说明，切换选项时自动更新。
        baseForm->addField(QStringLiteral("遍历策略"), strategy);
        // kernel：刷新时是否额外读取内核进程表并对比，用于标出普通遍历看不到的进程。
        auto* kernel = new QCheckBox(sourceText(QStringLiteral("刷新时对比内核进程（查隐藏）")), baseForm);
        kernel->setChecked(m_compareKernel);
        baseForm->addWideField(kernel, QStringLiteral("额外读取内核进程表，标出普通遍历看不到的进程"));
        outer->addWidget(baseSection);
        outer->addWidget(tabs, 1);
        auto makeList = [&](const QString& title, bool showSource) {
            auto* page = new QWidget(tabs);
            auto* column = new QVBoxLayout(page);
            column->setContentsMargins(0, 6, 0, 0);
            auto* filterRow = new ks::ui::FlowLayout(nullptr, 0, 8, 4);
            auto* filter = new QLineEdit(page);
            filter->setPlaceholderText(sourceText(QStringLiteral("搜索编号、检测方法或耗时")));
            filter->setClearButtonEnabled(true);
            ks::ui::StyleSearchField(filter);
            auto* all = new QPushButton(sourceText(QStringLiteral("选中可见项")), page);
            auto* none = new QPushButton(sourceText(QStringLiteral("清除可见项")), page);
            filter->setMinimumWidth(160);
            filterRow->addWidget(filter);
            filterRow->addWidget(all);
            filterRow->addWidget(none);
            ks::ui::NormalizeToolbarLayout(filterRow);
            column->addLayout(filterRow);
            auto* table = new ks::ui::VisibleTableWidget(page);
            QStringList headers{sourceText(QStringLiteral("检测方法")), sourceText(QStringLiteral("预计耗时"))};
            if (showSource) headers.append(sourceText(QStringLiteral("数据来源")));
            table->setColumnCount(headers.size());
            table->setHorizontalHeaderLabels(headers);
            table->verticalHeader()->hide();
            ks::ui::SetTableColumnAutoFitEnabled(table, false);
            table->setWordWrap(false);
            table->setAlternatingRowColors(true);
            table->horizontalHeader()->setDefaultAlignment(Qt::AlignLeft | Qt::AlignVCenter);
            table->horizontalHeader()->setStretchLastSection(false);
            table->verticalHeader()->setDefaultSectionSize(qMax(26, table->fontMetrics().height() + 8));
            table->setEditTriggers(QAbstractItemView::NoEditTriggers);
            table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
            table->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
            if (showSource) table->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
            ks::ui::SetTableActionBarMode(table, ks::ui::TableActionBarMode::None);
            ks::ui::ApplyTablePresentation(table);
            column->addWidget(table, 1);
            connect(filter, &QLineEdit::textChanged, table, [table](const QString& text) {
                for (int r = 0; r < table->rowCount(); ++r)
                {
                    bool matched = false;
                    for (int col = 0; col < table->columnCount(); ++col)
                        matched |= table->item(r,col)->text().contains(text.trimmed(), Qt::CaseInsensitive);
                    table->setRowHidden(r, !matched);
                }
            });
            const auto checkVisible = [table](Qt::CheckState state) {
                for (int r = 0; r < table->rowCount(); ++r)
                    if (!table->isRowHidden(r)) table->item(r,0)->setCheckState(state);
            };
            connect(all, &QPushButton::clicked, table, [checkVisible] { checkVisible(Qt::Checked); });
            connect(none, &QPushButton::clicked, table, [checkVisible] { checkVisible(Qt::Unchecked); });
            tabs->addTab(page, title);
            return table;
        };
        auto addMethod = [](QTableWidget* table, const QString& title, Cost cost, bool checked, const QString& origin = {}) {
            const int row = table->rowCount();
            table->insertRow(row);
            auto* item = new QTableWidgetItem(title);
            item->setFlags(Qt::ItemIsEnabled | Qt::ItemIsSelectable | Qt::ItemIsUserCheckable);
            item->setToolTip(title);
            item->setCheckState(checked ? Qt::Checked : Qt::Unchecked);
            table->setItem(row, 0, item);
            const auto duration = cost == Cost::Fast ? QStringLiteral("预计较快") :
                cost == Cost::Moderate ? QStringLiteral("预计中等耗时") : QStringLiteral("预计较慢");
            table->setItem(row, 1, new QTableWidgetItem(sourceText(duration)));
            if (table->columnCount() == 3) table->setItem(row, 2, new QTableWidgetItem(sourceText(origin)));
        };
        auto* research = makeList(sourceText(QStringLiteral("检测方法")), true);
        QVector<ResearchPoint> points;
        for (const auto& point : ResearchCatalog())
            if (m_deep || point.cost == Cost::Fast) points.append(point);
        for (const auto& point : points)
            addMethod(research, QStringLiteral("%1. %2").arg(point.id).arg(sourceText(point.name)), point.cost,
                m_selected.research.test(point.id-1), ResearchSource(point));
        auto* sourcesTable = makeList(sourceText(QStringLiteral("按采集来源选择")), false);
        auto methods = Methods();
        if (!m_deep) methods.removeIf([](const auto& method) { return method.cost != Cost::Fast; });
        for (const auto& method : methods)
            addMethod(sourcesTable, sourceText(method.name), method.cost, (m_selected.sources & method.bit) != 0);

        // 2) “采集输入”页：外部工具与离线文件的路径，按来源分三个分区；仅深度检测显示此页。
        // sources：采集输入页正文，分区之间留 24px；非深度检测时仍创建以便确认时原样写回。
        auto* sources = new QWidget(tabs);
        auto* sourcesLayout = new QVBoxLayout(sources); // sourcesLayout：三个分区自上而下排列。
        sourcesLayout->setContentsMargins(0, 0, 0, 0);
        sourcesLayout->setSpacing(24);

        // addPath：在指定表单追加“路径输入 + 浏览…”一行。
        // 输入：form 目标表单；label 标签中文源文；help 一行说明中文源文；current 当前值；
        //       directory 为 true 时选择目录，否则选择文件；filter 文件选择器过滤条件。
        // 输出：路径输入框，确认时读取其文本。
        auto addPath = [dialog](ks::ui::ParameterForm* form, const QString& label, const QString& help,
            const QString& current, bool directory, const QString& filter)
        {
            // edit：路径草稿，只在点“确定”时写回 m_inputs。
            auto* edit = new QLineEdit(current, form);
            edit->setClearButtonEnabled(true);
            // browse：打开系统文件/目录选择器，选中后只改写草稿。
            auto* browse = new QPushButton(sourceText(QStringLiteral("浏览…")), form);
            browse->setToolTip(sourceText(label));
            QObject::connect(browse, &QPushButton::clicked, dialog, [dialog, edit, label, directory, filter]()
            {
                const QString title = sourceText(label); // title：选择器窗口标题，沿用字段标签。
                const QString path = directory
                    ? QFileDialog::getExistingDirectory(dialog, title, edit->text())
                    : QFileDialog::getOpenFileName(dialog, title, edit->text(), filter);
                if (!path.isEmpty())
                {
                    edit->setText(path);
                }
            });
            form->addField(label, ks::ui::ParameterForm::combineFields({ edit, browse }, 0, form), help);
            return edit;
        };

        // 2.1) 内存挂载分区：MemProcFS、虚拟机与 DMA 挂载，以及离线保存态。
        QGroupBox* mountSection = nullptr; // mountSection：内存挂载分区。
        ks::ui::ParameterForm* mountForm = createSelectorSection( // mountForm：内存挂载字段表单。
            QStringLiteral("内存挂载"),
            QStringLiteral("MemProcFS 等工具挂载的内存视图与离线保存态"),
            sources,
            &mountSection);
        auto* mount = addPath(mountForm, QStringLiteral("MemProcFS 挂载目录"),
            QStringLiteral("MemProcFS 挂载的驱动器根目录；VMI、DMA 挂载留空时沿用此项"),
            m_inputs.memProcFsRoot, true, {});
        auto* vmm = addPath(mountForm, QStringLiteral("MemProcFS 的 vmm.dll"),
            QStringLiteral("MemProcFS x64 目录的 vmm.dll，用于核对挂载和读取保存态"),
            m_inputs.memProcFsLibrary, false, QStringLiteral("*.dll"));
        auto* vmiMount = addPath(mountForm, QStringLiteral("VMI 挂载目录"),
            QStringLiteral("虚拟机内存挂载的驱动器根目录，留空时用 MemProcFS 挂载目录"),
            m_inputs.vmiMountRoot, true, {});
        // vmx：VMI 目标，VMware 虚拟机进程 PID 或 Hyper-V 虚拟机名称，原样作为文本保存。
        auto* vmx = new QLineEdit(m_inputs.vmwareProcessId, mountForm);
        vmx->setClearButtonEnabled(true);
        mountForm->addField(QStringLiteral("VMI 目标"), vmx,
            QStringLiteral("VMware 进程 PID 或 Hyper-V 虚拟机名、GUID，需与挂载一致"));
        auto* dmaMount = addPath(mountForm, QStringLiteral("只读 DMA 挂载目录"),
            QStringLiteral("FPGA 设备只读采集的挂载根目录，留空时用 MemProcFS 挂载目录"),
            m_inputs.dmaMountRoot, true, {});
        auto* savedState = addPath(mountForm, QStringLiteral("Hyper-V 已保存状态（.vmrs）"),
            QStringLiteral("离线保存态文件；VMI 挂载目录留空时改从此文件读取"),
            m_inputs.hypervSavedState, false, QStringLiteral("*.vmrs"));
        sourcesLayout->addWidget(mountSection);

        // 2.2) 跟踪文件分区：ETW、Intel PT 与 Xen 的离线跟踪及解码器。
        QGroupBox* traceSection = nullptr; // traceSection：跟踪文件分区。
        ks::ui::ParameterForm* traceForm = createSelectorSection( // traceForm：跟踪文件字段表单。
            QStringLiteral("跟踪文件"),
            QStringLiteral("离线录制的事件跟踪与处理器跟踪"),
            sources,
            &traceSection);
        auto* etl = addPath(traceForm, QStringLiteral("ETW 跟踪文件"),
            QStringLiteral("已录制的 ETW 跟踪（.etl），供 ETW 进程与线程记录检测读取"),
            m_inputs.eventTraceFile, false, QStringLiteral("*.etl"));
        auto* pt = addPath(traceForm, QStringLiteral("Intel PT 原始跟踪"),
            QStringLiteral("Intel PT 原始跟踪文件，需同时选择下方的解码器"),
            m_inputs.processorTraceFile, false, {});
        auto* ptTool = addPath(traceForm, QStringLiteral("Intel PT 解码器 ptdump.exe"),
            QStringLiteral("Intel libipt 的 ptdump.exe，用于解码上方的跟踪文件"),
            m_inputs.processorTraceTool, false, QStringLiteral("*.exe"));
        auto* xen = addPath(traceForm, QStringLiteral("Xen HVM 原始跟踪"),
            QStringLiteral("xentrace 录制的原始跟踪，按地址空间切换比对进程，可留空"),
            m_inputs.xenTraceFile, false, {});
        sourcesLayout->addWidget(traceSection);

        // 2.3) 来宾与调试器分区：来宾导出的进程表与本机内核调试服务。
        QGroupBox* guestSection = nullptr; // guestSection：来宾与调试器分区。
        ks::ui::ParameterForm* guestForm = createSelectorSection( // guestForm：来宾与调试器字段表单。
            QStringLiteral("来宾与调试器"),
            QStringLiteral("来宾系统导出的进程表与已运行的内核调试服务"),
            sources,
            &guestSection);
        auto* guest = addPath(guestForm, QStringLiteral("来宾 WMI 进程 CSV"),
            QStringLiteral("需含 CSName、ProcessId、Name、CreationDate 列"),
            m_inputs.guestProcessFile, false, QStringLiteral("*.csv"));
        auto* debugger = addPath(guestForm, QStringLiteral("Windows 内核调试工具"),
            QStringLiteral("选择 kd.exe 或 windbg.exe，同目录需有 dbgeng.dll"),
            m_inputs.debuggerProgram, false, QStringLiteral("*.exe"));
        // server：本机 DbgEng 调试服务器的管道名，原样作为文本保存。
        auto* server = new QLineEdit(m_inputs.debuggerTarget, guestForm);
        server->setClearButtonEnabled(true);
        guestForm->addField(QStringLiteral("本机 DbgEng 服务管道名"), server,
            QStringLiteral("已运行的调试服务器管道名，只含字母、数字、点、下划线和连字符"));
        sourcesLayout->addWidget(guestSection);
        sourcesLayout->addStretch(1);

        // 三个分区的标签列取同一宽度，字段左边对齐。
        ks::ui::ParameterForm::alignLabelColumns({ mountForm, traceForm, guestForm });
        if (m_deep)
        {
            tabs->addTab(ks::ui::CreateSecondaryFormScroll(sources, tabs), sourceText(QStringLiteral("采集输入")));
        }
        else
        {
            sources->hide();
        }
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel | QDialogButtonBox::RestoreDefaults, dialog);
        ks::ui::StyleSecondaryButtonBox(buttons);
        buttons->button(QDialogButtonBox::RestoreDefaults)->setText(sourceText(QStringLiteral("恢复默认")));
        buttons->button(QDialogButtonBox::Ok)->setText(sourceText(QStringLiteral("确定")));
        buttons->button(QDialogButtonBox::Cancel)->setText(sourceText(QStringLiteral("取消")));
        outer->addWidget(buttons);
        connect(buttons->button(QDialogButtonBox::RestoreDefaults), &QPushButton::clicked, this, [=, this]() {
            const auto defaults = DetectionDefaults(m_deep);
            strategy->setValue(1);
            kernel->setChecked(true);
            for (int i = 0; i < points.size(); ++i)
                research->item(i,0)->setCheckState(defaults.research.test(points[i].id-1) ? Qt::Checked : Qt::Unchecked);
            for (int i=0; i<methods.size(); ++i)
                sourcesTable->item(i,0)->setCheckState((defaults.sources & methods[i].bit) ? Qt::Checked : Qt::Unchecked);
        });
        connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
        connect(buttons, &QDialogButtonBox::accepted, dialog, &QDialog::accept);
        connect(dialog, &QDialog::accepted, this, [=, this]() {
            m_selected = {};
            m_strategyIndex = static_cast<int>(strategy->value());
            m_compareKernel = kernel->isChecked();
            for (int i = 0; i < points.size(); ++i)
                m_selected.research.set(points[i].id-1, research->item(i,0)->checkState() == Qt::Checked);
            for (int i=0; i<methods.size(); ++i)
                if (sourcesTable->item(i,0)->checkState() == Qt::Checked) m_selected.sources |= methods[i].bit;
            m_inputs.memProcFsRoot = mount->text().trimmed();
            m_inputs.eventTraceFile = etl->text().trimmed();
            m_inputs.guestProcessFile = guest->text().trimmed();
            m_inputs.processorTraceFile = pt->text().trimmed();
            m_inputs.xenTraceFile = xen->text().trimmed();
            m_inputs.processorTraceTool = ptTool->text().trimmed();
            m_inputs.debuggerProgram = debugger->text().trimmed();
            m_inputs.debuggerTarget = server->text().trimmed();
            m_inputs.memProcFsLibrary = vmm->text().trimmed();
            m_inputs.vmiMountRoot = vmiMount->text().trimmed();
            m_inputs.dmaMountRoot = dmaMount->text().trimmed();
            m_inputs.hypervSavedState = savedState->text().trimmed();
            m_inputs.vmwareProcessId = vmx->text().trimmed();
            updateCaption();
            if (m_applied) m_applied();
        });
        dialog->open();
    }
}
