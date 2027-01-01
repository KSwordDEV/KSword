#include "../Framework.h"
#include "ProcessModulePickerDialog.h"
#include "BehaviorInputFormat.h"
#include "ModuleExportPane.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ProcessSelector.h"
#include "../UI/ResultTableHost.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/TablePresentation.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/UI_All.h"

#include <QComboBox>
#include <QDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSplitter>
#include <QStandardItemModel>
#include <QVBoxLayout>

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    namespace
    {
        // ModuleListRequest：后台枚举请求，只含值，不持有任何控件。
        struct ModuleListRequest
        {
            std::uint32_t pid = 0; // 目标 PID。
            std::uint64_t creation = 0; // 与 PID 配对的创建时间，枚举期间核对实例。
        };

        // ModuleListResult：后台枚举结果与本次请求身份。
        struct ModuleListResult
        {
            ModuleListRequest request; // 本次结果对应的请求。
            ks::process::ProcessModuleSnapshot snapshot; // 模块与线程快照；身份不符时为空。
        };

        // ListModules：在线程池中按 PID + 创建时间枚举模块；不做签名检查，可随时取消。
        ModuleListResult ListModules(const ModuleListRequest& request, const ks::ui::AsyncOperationToken& token)
        {
            ModuleListResult result; // 值结果，回到界面线程后再写表格。
            result.request = request;
            result.snapshot = ks::process::EnumerateProcessModulesAndThreadsIfIdentityMatches(
                request.pid, request.creation, false, [token] { return token.isCanceled(); });
            return result;
        }

        // ModuleRoles：表格第一列存放的模块数据角色。
        constexpr int kModulePathRole = Qt::UserRole + 1; // 模块完整路径。
        constexpr int kModuleBaseRole = Qt::UserRole + 2; // 模块基址。
        constexpr int kModuleSizeRole = Qt::UserRole + 3; // 模块大小。
    }

    // 模态选择窗：参数区选进程与筛选，结果区显示模块列表（需要时右侧再列出导出函数），
    // 固定动作栏放“列出模块/使用/取消”。
    std::optional<PickedProcessModule> PickProcessModule(QWidget* parent, std::uint32_t pid,
        std::uint64_t creation, const QString& preferredModule, ModuleExportUse exportUse, const QString& preferredExport)
    {
        const bool withExports = exportUse != ModuleExportUse::None; // 是否列出导出函数。
        QDialog dialog(parent); // 局部模态窗口，关闭即释放。
        dialog.setObjectName(QStringLiteral("behavior_analysis_module_picker"));
        dialog.setWindowTitle(sourceText(QStringLiteral("选择进程中的模块")));
        dialog.setProperty("ksword_secondary_keep_layout", true); // 结构由 ParameterWorkspace 拥有，详情框架不重排。
        ks::ui::StyleSecondaryWindow(&dialog); // 不透明底色及菜单各状态。
        auto* root = new QVBoxLayout(&dialog); // 页根留白交给 ParameterWorkspace。
        root->setContentsMargins(0, 0, 0, 0);
        auto* workspace = new ks::ui::ParameterWorkspace(&dialog, 360);
        workspace->useStackedLayout();
        root->addWidget(workspace);

        // 参数：目标进程、身份行、模块名筛选；需要导出函数时再加导出筛选。
        auto* form = new QFormLayout();
        form->setRowWrapPolicy(QFormLayout::WrapLongRows);
        auto* selector = new ks::ui::ProcessSelector(workspace);
        if (pid != 0)
        {
            selector->setPidText(pid);
        }
        auto* identity = new QLabel(workspace); // 已锁定的进程身份。
        identity->setWordWrap(true);
        identity->setTextFormat(Qt::PlainText);
        auto* filter = new QLineEdit(workspace); // 按模块名或路径筛选列表。
        filter->setPlaceholderText(sourceText(QStringLiteral("按模块名或路径筛选")));
        filter->setClearButtonEnabled(true);
        form->addRow(sourceText(QStringLiteral("目标进程")), selector);
        form->addRow(identity);
        form->addRow(withExports ? sourceText(QStringLiteral("筛选模块")) : sourceText(QStringLiteral("筛选")), filter);
        ModuleExportPane* exportPane = nullptr; // 导出函数栏；不需要导出时为空。
        if (withExports)
        {
            exportPane = new ModuleExportPane(workspace, exportUse, preferredExport);
            form->addRow(sourceText(QStringLiteral("筛选导出函数")), exportPane->searchField());
        }
        workspace->parameters()->addLayout(form);
        if (!preferredModule.isEmpty())
        {
            auto* hint = new QLabel(sourceText(QStringLiteral("列出模块后会自动选中 %1。")).arg(preferredModule), workspace);
            hint->setWordWrap(true);
            ks::ui::StyleParameterSecondaryText(hint);
            workspace->parameters()->addWidget(hint);
        }
        if (withExports)
        {
            auto* exportHint = new QLabel(sourceText(QStringLiteral(
                "选中模块后，右侧列出它的导出函数；选中一项会一并带回，不选则只带回模块。")), workspace);
            exportHint->setWordWrap(true);
            ks::ui::StyleParameterSecondaryText(exportHint);
            workspace->parameters()->addWidget(exportHint);
        }

        // 结果：状态行 + 模块表；表格只用于选择，操作条为 None。
        // 需要导出函数时，模块列（状态行 + 模块表）在左，导出函数栏在右，中间可拖动分隔。
        QWidget* moduleColumn = withExports ? new QWidget(workspace) : nullptr; // 左侧模块列容器。
        QVBoxLayout* moduleLayout = workspace->results(); // 状态行与模块表所在的布局。
        if (moduleColumn != nullptr)
        {
            moduleLayout = new QVBoxLayout(moduleColumn);
            moduleLayout->setContentsMargins(0, 0, 0, 0);
        }
        auto* status = new QLabel(workspace);
        status->setWordWrap(true);
        status->setTextFormat(Qt::PlainText);
        moduleLayout->addWidget(status);
        auto* table = new ks::ui::TableActionTableView(workspace);
        table->setObjectName(QStringLiteral("behavior_analysis_module_picker_table"));
        auto* model = new QStandardItemModel(0, 4, table);
        model->setHorizontalHeaderLabels({sourceText(QStringLiteral("模块")), sourceText(QStringLiteral("基址")),
            sourceText(QStringLiteral("大小")), sourceText(QStringLiteral("路径"))});
        table->setSelectionMode(QAbstractItemView::SingleSelection);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->verticalHeader()->hide();
        ks::ui::ResultTableCapabilities capabilities; // 选择器不需要快照或导出操作条。
        capabilities.actionBar = ks::ui::TableActionBarMode::None;
        capabilities.headerClickSorting = false; // 行号与模型行一一对应，选中行可直接取模型数据。
        ks::ui::ResultTableHost::ensure(table)->bindModel(model,
            {{0, QStringLiteral("module")}, {1, QStringLiteral("base")}, {2, QStringLiteral("size")}, {3, QStringLiteral("path")}},
            capabilities);
        ks::ui::ApplyTablePresentation(table);
        moduleLayout->addWidget(table, 1);
        if (moduleColumn != nullptr)
        {
            // 左右两栏按 1:1 起步，不允许把任一栏拖到看不见。
            auto* split = new QSplitter(Qt::Horizontal, workspace);
            split->setObjectName(QStringLiteral("behavior_analysis_module_picker_split"));
            split->setChildrenCollapsible(false);
            split->setHandleWidth(6);
            split->addWidget(moduleColumn);
            split->addWidget(exportPane);
            split->setStretchFactor(0, 1);
            split->setStretchFactor(1, 1);
            workspace->results()->addWidget(split, 1);
        }

        // 动作：列出模块、使用所选模块、取消。
        auto* list = new QPushButton(sourceText(QStringLiteral("列出模块")), workspace);
        list->setToolTip(sourceText(QStringLiteral("读取所选进程当前已加载的模块，只读，不附加调试。")));
        auto* accept = new QPushButton(sourceText(QStringLiteral("使用此模块")), workspace);
        ks::ui::ApplyFlatButtonTheme(accept, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        auto* cancel = new QPushButton(sourceText(QStringLiteral("取消")), workspace);
        cancel->setToolTip(sourceText(QStringLiteral("关闭窗口，不做任何修改。")));
        workspace->actions()->addWidget(list);
        workspace->actions()->addStretch();
        workspace->actions()->addWidget(accept);
        workspace->actions()->addWidget(cancel);

        auto* operation = new ks::ui::AsyncOperation(&dialog); // 单个在途枚举，换进程时由新请求替代。
        ModuleListRequest shown; // 当前表格内容对应的进程实例。
        std::optional<PickedProcessModule> picked; // 用户确认的结果。

        // currentIdentity：读取选择器当前解析出的 PID 与创建时间。
        const auto currentIdentity = [selector]() {
            const auto selectedPid = selector->resolvedSinglePid(); // 当前输入解释出的 PID。
            return ModuleListRequest{selectedPid, selectedPid ? selector->resolvedSingleCreationTime() : 0};
        };
        // currentModuleTarget：把当前唯一选中的模块行转成导出栏的目标；没有选中时返回空。
        const auto currentModuleTarget = [&]() -> std::optional<ModuleExportTarget> {
            const auto rows = table->selectionModel()->selectedRows(); // 唯一选中行。
            if (rows.size() != 1 || shown.pid == 0)
            {
                return std::nullopt;
            }
            const auto* item = model->item(rows.front().row(), 0); // 存放模块数据的单元格。
            if (item == nullptr)
            {
                return std::nullopt;
            }
            ModuleExportTarget target; // 交给导出栏的模块值。
            target.pid = shown.pid;
            target.creation = shown.creation;
            target.moduleName = item->text();
            target.modulePath = item->data(kModulePathRole).toString();
            target.baseAddress = item->data(kModuleBaseRole).toULongLong();
            target.sizeBytes = item->data(kModuleSizeRole).toUInt();
            return target;
        };
        // updateActions：按选区、身份是否一致及所选导出能否使用，更新“使用此模块”的可用性与释义。
        const auto updateActions = [&]() {
            const auto current = currentIdentity(); // 当前选择器身份。
            const bool sameProcess = current.pid != 0 && current.pid == shown.pid && current.creation == shown.creation;
            const bool selected = table->selectionModel()->selectedRows().size() == 1;
            const QString exportBlocked = exportPane != nullptr ? exportPane->blockedReason() : QString(); // 所选导出不能用的原因。
            const bool withExport = exportPane != nullptr && exportPane->selectedExport().has_value(); // 是否一并带回导出。
            accept->setEnabled(sameProcess && selected && exportBlocked.isEmpty());
            accept->setToolTip(accept->isEnabled()
                ? (withExport ? sourceText(QStringLiteral("把所选模块和导出函数带回，不会立即设置断点。"))
                    : sourceText(QStringLiteral("把所选模块带回断点页，不会立即设置断点。")))
                : !sameProcess ? sourceText(QStringLiteral("请先为当前进程列出模块。"))
                : !selected ? sourceText(QStringLiteral("请先在列表中选择一个模块。"))
                : exportBlocked);
            list->setEnabled(current.pid != 0 && current.creation != 0);
        };
        // updateIdentity：刷新身份行；换了进程时清空旧列表，避免把旧进程的模块用于新进程。
        const auto updateIdentity = [&]() {
            const auto current = currentIdentity(); // 当前选择器身份。
            identity->setText(current.pid == 0 ? sourceText(QStringLiteral("从列表选择进程，或输入 PID。"))
                : current.creation == 0
                ? sourceText(QStringLiteral("读不到 PID %1 的启动时间：进程可能已退出，或需要管理员权限。")).arg(current.pid)
                : FormatProcessInstance(current.pid, current.creation, selector->chosenCandidateName().isEmpty()
                    ? SameInstanceProcessName(current.pid, current.creation) : selector->chosenCandidateName()));
            if (current.pid != shown.pid || current.creation != shown.creation)
            {
                model->removeRows(0, model->rowCount());
                shown = {};
                if (exportPane != nullptr)
                {
                    exportPane->setTarget(std::nullopt); // 旧进程的导出列表一并清空。
                }
                status->setText(sourceText(QStringLiteral("选好进程后点击“列出模块”。")));
                ks::ui::ApplyStatusRole(status, ks::ui::StatusRole::Idle);
            }
            updateActions();
        };
        // applyFilter：按模块名或路径隐藏不匹配的行，不重新枚举。
        const auto applyFilter = [&]() {
            const auto text = filter->text().trimmed(); // 筛选关键字。
            for (int row = 0; row < model->rowCount(); ++row)
            {
                const auto name = model->item(row, 0)->text(); // 模块名。
                const auto path = model->item(row, 3)->text(); // 模块路径。
                table->setRowHidden(row, !text.isEmpty() && !name.contains(text, Qt::CaseInsensitive)
                    && !path.contains(text, Qt::CaseInsensitive));
            }
        };
        // listModules：提交后台枚举；结果回到界面线程后只在身份仍一致时写入表格。
        const auto listModules = [&]() {
            const auto request = currentIdentity(); // 点击时冻结的进程实例。
            if (request.pid == 0 || request.creation == 0)
            {
                return;
            }
            status->setText(sourceText(QStringLiteral("正在读取模块列表…")));
            ks::ui::ApplyStatusRole(status, ks::ui::StatusRole::Info);
            operation->submit<ModuleListRequest, ModuleListResult>(request, ListModules,
                [&](const ModuleListResult& result, std::uint64_t) {
                    const auto current = currentIdentity(); // 回投时再次核对选择器身份。
                    if (current.pid != result.request.pid || current.creation != result.request.creation)
                    {
                        return true; // 用户已换进程，丢弃旧结果。
                    }
                    model->removeRows(0, model->rowCount());
                    shown = result.request;
                    int preferredRow = -1; // 与期望模块同名的第一行。
                    for (const auto& module : result.snapshot.modules)
                    {
                        const auto name = QString::fromStdString(module.moduleName); // 模块文件名。
                        const auto path = QString::fromStdString(module.modulePath); // 模块完整路径。
                        QList<QStandardItem*> items{new QStandardItem(name),
                            new QStandardItem(QStringLiteral("0x%1").arg(QString::number(module.moduleBaseAddress, 16).toUpper())),
                            new QStandardItem(QString::number(module.moduleSizeBytes)), new QStandardItem(path)};
                        items[0]->setData(path, kModulePathRole);
                        items[0]->setData(QVariant::fromValue<qulonglong>(module.moduleBaseAddress), kModuleBaseRole);
                        items[0]->setData(module.moduleSizeBytes, kModuleSizeRole);
                        for (auto* item : items)
                        {
                            item->setEditable(false);
                            item->setToolTip(path);
                        }
                        model->appendRow(items);
                        if (preferredRow < 0 && !preferredModule.isEmpty() &&
                            (name.compare(preferredModule, Qt::CaseInsensitive) == 0 ||
                                QFileInfo(path).fileName().compare(preferredModule, Qt::CaseInsensitive) == 0))
                        {
                            preferredRow = model->rowCount() - 1;
                        }
                    }
                    applyFilter();
                    if (result.snapshot.modules.empty())
                    {
                        status->setText(sourceText(QStringLiteral("读不到模块列表：进程可能已退出、PID 已被复用，或需要管理员权限。")) +
                            (result.snapshot.diagnosticText.empty() ? QString()
                                : QStringLiteral("（%1）").arg(QString::fromStdString(result.snapshot.diagnosticText))));
                        ks::ui::ApplyStatusRole(status, ks::ui::StatusRole::Error);
                    }
                    else if (preferredRow >= 0)
                    {
                        table->selectRow(preferredRow); // 选区变化会让导出栏开始读取该模块。
                        table->scrollTo(model->index(preferredRow, 0));
                        status->setText(sourceText(QStringLiteral("共 %1 个模块，已自动选中 %2。"))
                            .arg(model->rowCount()).arg(preferredModule));
                        ks::ui::ApplyStatusRole(status, ks::ui::StatusRole::Success);
                    }
                    else
                    {
                        status->setText(preferredModule.isEmpty()
                            ? sourceText(QStringLiteral("共 %1 个模块，请选择一个。")).arg(model->rowCount())
                            : sourceText(QStringLiteral("共 %1 个模块，没有找到 %2：该进程可能尚未加载它。")).arg(model->rowCount()).arg(preferredModule));
                        ks::ui::ApplyStatusRole(status, preferredModule.isEmpty() ? ks::ui::StatusRole::Idle : ks::ui::StatusRole::Warning);
                    }
                    updateActions();
                    return true;
                },
                [&](std::exception_ptr) {
                    status->setText(sourceText(QStringLiteral("读取模块列表时出错，请重试。")));
                    ks::ui::ApplyStatusRole(status, ks::ui::StatusRole::Error);
                });
        };
        // acceptSelection：冻结所选行、所选导出与当前身份，关闭窗口。
        const auto acceptSelection = [&]() {
            const auto rows = table->selectionModel()->selectedRows(); // 唯一选中行。
            const auto current = currentIdentity(); // 确认时的进程身份。
            if (rows.size() != 1 || current.pid != shown.pid || current.creation != shown.creation || shown.pid == 0)
            {
                return;
            }
            if (exportPane != nullptr && !exportPane->blockedReason().isEmpty())
            {
                return; // 选了不能用的导出时不确认，原因已在状态行与按钮释义里。
            }
            const auto* item = model->item(rows.front().row(), 0); // 存放模块数据的单元格。
            PickedProcessModule result; // 返回给调用页的值。
            result.pid = shown.pid;
            result.creation = shown.creation;
            result.processName = selector->chosenCandidateName().isEmpty()
                ? SameInstanceProcessName(shown.pid, shown.creation) : selector->chosenCandidateName();
            result.moduleName = item->text();
            result.modulePath = item->data(kModulePathRole).toString();
            result.baseAddress = item->data(kModuleBaseRole).toULongLong();
            result.sizeBytes = item->data(kModuleSizeRole).toUInt();
            if (exportPane != nullptr)
            {
                result.exportEntry = exportPane->selectedExport(); // 导出栏只在对应当前模块时给出可用项。
            }
            picked = result;
            dialog.accept();
        };

        QObject::connect(selector->comboBox(), &QComboBox::editTextChanged, &dialog, [&] { updateIdentity(); });
        QObject::connect(filter, &QLineEdit::textChanged, &dialog, [&] { applyFilter(); });
        QObject::connect(list, &QPushButton::clicked, &dialog, [&] { listModules(); });
        QObject::connect(accept, &QPushButton::clicked, &dialog, [&] { acceptSelection(); });
        QObject::connect(cancel, &QPushButton::clicked, &dialog, &QDialog::reject);
        QObject::connect(table, &QTableView::doubleClicked, &dialog, [&] { acceptSelection(); });
        QObject::connect(table->selectionModel(), &QItemSelectionModel::selectionChanged, &dialog, [&] {
            if (exportPane != nullptr)
            {
                exportPane->setTarget(currentModuleTarget()); // 换模块时重新列出导出函数。
            }
            updateActions();
        });
        if (exportPane != nullptr)
        {
            exportPane->selectionChanged = [&] { updateActions(); };
            exportPane->activated = [&] { acceptSelection(); };
        }

        workspace->finish();
        ks::ui::applyResponsiveWindowGeometry(&dialog, parent,
            withExports ? QSize(1040, 660) : QSize(860, 600), withExports ? QSize(640, 420) : QSize(520, 380));
        updateIdentity();
        if (pid != 0 && creation != 0)
        {
            listModules(); // 已知进程时直接列出，结果在 exec 期间回投。
        }
        dialog.exec();
        operation->close(); // 先关闭回投门禁，迟到的枚举结果不再访问已销毁的局部控件。
        // 局部 lambda 先于 dialog 销毁：断开选区信号并清空导出栏回调，销毁子控件时不再回调它们。
        QObject::disconnect(table->selectionModel(), nullptr, &dialog, nullptr);
        if (exportPane != nullptr)
        {
            exportPane->selectionChanged = {};
            exportPane->activated = {};
        }
        return picked;
    }
}
