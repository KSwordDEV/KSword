#include "../Framework.h"
#include "ModuleExportPane.h"
#include "PrivateAddressWatchFields.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/ResultTableHost.h"
#include "../UI/TablePresentation.h"
#include "../UI/ThemeStatusRole.h"

#include <QHeaderView>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QStandardItemModel>
#include <QVBoxLayout>

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;
    namespace control = ks::cli::behavior_analysis::control;

    namespace
    {
        // kEntryIndexRole：导出表第一列保存的 m_entries 下标。
        constexpr int kEntryIndexRole = Qt::UserRole + 1;

        // ReadExports：在线程池中解析模块导出表；取消令牌转成后端的取消回调。
        // 入参 request：值请求；token：本次请求的取消令牌；返回后端结果（值）。
        control::ModuleExportListResult ReadExports(const control::ModuleExportListRequest& request,
            const ks::ui::AsyncOperationToken& token)
        {
            return control::ListModuleExports(request, [token] { return token.isCanceled(); });
        }

        // HexRva：把 RVA 写成“0x1A2B”（大写、无补零），与模块基址列写法一致。
        QString HexRva(std::uint32_t rva)
        {
            return QStringLiteral("0x%1").arg(QString::number(rva, 16).toUpper());
        }
    }

    // 构造：创建状态行、筛选框与导出表；筛选框由宿主放进参数区。
    ModuleExportPane::ModuleExportPane(QWidget* parent, ModuleExportUse use, const QString& preferredExport)
        : QWidget(parent)
        , m_use(use == ModuleExportUse::None ? ModuleExportUse::Rva : use)
        , m_preferredExport(preferredExport.trimmed())
    {
        auto* root = new QVBoxLayout(this); // 栏内留白交给外层结果区。
        root->setContentsMargins(0, 0, 0, 0);

        // 状态行：与左侧模块列表的状态行同一高度起排。
        m_status = new QLabel(this);
        m_status->setWordWrap(true);
        m_status->setTextFormat(Qt::PlainText);
        root->addWidget(m_status);

        // 筛选框：不进本栏布局，宿主在显示窗口前 addRow 把它改挂到参数区；
        // 外观与同一表单里的模块筛选框一致（标准主题输入框 + 清除按钮）。
        m_search = new QLineEdit(this);
        m_search->setObjectName(QStringLiteral("behavior_analysis_module_export_filter"));
        m_search->setPlaceholderText(sourceText(QStringLiteral("按导出名、序号或 RVA 筛选")));
        m_search->setClearButtonEnabled(true);

        // 导出函数表：只用于选择，操作条为 None，不按表头排序，行号与 m_entries 一一对应。
        m_table = new ks::ui::TableActionTableView(this);
        m_table->setObjectName(QStringLiteral("behavior_analysis_module_export_table"));
        m_model = new QStandardItemModel(0, 4, m_table);
        m_model->setHorizontalHeaderLabels({sourceText(QStringLiteral("导出名")), sourceText(QStringLiteral("序号")),
            QStringLiteral("RVA"), sourceText(QStringLiteral("类型"))});
        m_table->setSelectionMode(QAbstractItemView::SingleSelection);
        m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_table->verticalHeader()->hide();
        ks::ui::ResultTableCapabilities capabilities; // 选择器不需要快照或导出操作条。
        capabilities.actionBar = ks::ui::TableActionBarMode::None;
        capabilities.headerClickSorting = false;
        ks::ui::ResultTableHost::ensure(m_table)->bindModel(m_model,
            {{0, QStringLiteral("export_name")}, {1, QStringLiteral("ordinal")}, {2, QStringLiteral("rva")},
                {3, QStringLiteral("export_kind")}},
            capabilities);
        ks::ui::ApplyTablePresentation(m_table);
        root->addWidget(m_table, 1);

        // 后台解析：单个在途，换模块时新请求替代旧请求。
        m_operation = new ks::ui::AsyncOperation(this);

        // 信号：筛选只隐藏行；选区变化刷新状态并通知宿主；双击可用行直接确认。
        connect(m_search, &QLineEdit::textChanged, this, [this] { applyFilter(); });
        connect(m_table->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this] {
            refreshStatus();
            notifySelection();
        });
        connect(m_table, &QTableView::doubleClicked, this, [this] {
            if (selectedExport() && activated)
            {
                activated();
            }
        });
        setTarget(std::nullopt);
    }

    ModuleExportPane::~ModuleExportPane()
    {
        // 先关门禁再清回调：迟到的解析结果和子控件销毁时的选区信号都不再回到宿主。
        m_operation->close();
        selectionChanged = {};
        activated = {};
    }

    QLineEdit* ModuleExportPane::searchField() const
    {
        return m_search;
    }

    // 换模块：相同模块不重复解析；空值或读不到路径时只显示原因。
    void ModuleExportPane::setTarget(const std::optional<ModuleExportTarget>& target)
    {
        if (target && m_target && *target == *m_target)
        {
            return;
        }
        m_target = target;
        m_operation->cancel();
        clearRows();
        m_summaryWarning = false;
        m_summaryError = false;
        if (!m_target)
        {
            m_summary = sourceText(QStringLiteral("选中左侧模块后，这里会列出它的导出函数。"));
        }
        else if (m_target->modulePath.isEmpty())
        {
            m_summary = sourceText(QStringLiteral("读不到 %1 的文件路径，无法列出导出函数，可以回到页面手动填写。"))
                .arg(m_target->moduleName);
            m_summaryError = true;
        }
        else
        {
            submit();
            return;
        }
        refreshStatus();
        notifySelection();
    }

    // 提交后台解析；请求只含值，回投时再核对模块是否仍是当前模块。
    void ModuleExportPane::submit()
    {
        const ModuleExportTarget requested = *m_target; // 点击时冻结的模块。
        control::ModuleExportListRequest request; // 后端请求。
        request.pid = requested.pid;
        request.creation = requested.creation;
        request.modulePath = requested.modulePath.toStdWString();
        request.moduleBase = requested.baseAddress;
        request.moduleSize = requested.sizeBytes;
        m_summary = sourceText(QStringLiteral("正在读取 %1 的导出函数…")).arg(requested.moduleName);
        refreshStatus();
        notifySelection();
        m_operation->submit<control::ModuleExportListRequest, control::ModuleExportListResult>(request, ReadExports,
            [this, requested](const control::ModuleExportListResult& result, std::uint64_t) {
                applyResult(requested, result);
                return true;
            },
            [this, requested](std::exception_ptr) {
                if (m_target && *m_target == requested)
                {
                    m_summary = sourceText(QStringLiteral("读取导出函数时出错，请重新选择模块。"));
                    m_summaryError = true;
                    refreshStatus();
                }
            });
    }

    // 写入解析结果：模块已变化或被取消时丢弃；失败写原因，成功写表格与概要。
    void ModuleExportPane::applyResult(const ModuleExportTarget& requested, const Result& result)
    {
        if (!m_target || !(*m_target == requested) || result.status == control::ModuleExportListStatus::Canceled)
        {
            return;
        }
        clearRows();
        const QString name = requested.moduleName; // 状态文字里的模块名。
        const QString code = QString::number(result.win32Error); // 原始错误码文字。
        m_summaryWarning = false;
        m_summaryError = true; // 下列失败分支默认失败色，成功分支再改回。
        switch (result.status)
        {
        case control::ModuleExportListStatus::InvalidRequest:
            m_summary = sourceText(QStringLiteral("模块路径无效，无法列出导出函数。"));
            break;
        case control::ModuleExportListStatus::ProcessGone:
            m_summary = sourceText(QStringLiteral("进程已退出或 PID 已被复用，请重新选择进程。"));
            break;
        case control::ModuleExportListStatus::ProcessAccess:
            m_summary = sourceText(QStringLiteral("无法打开进程核对身份，可以回到页面手动填写（错误 %1）。")).arg(code);
            break;
        case control::ModuleExportListStatus::FileOpenFailed:
            m_summary = sourceText(QStringLiteral("打不开模块文件 %1，可以回到页面手动填写（错误 %2）。"))
                .arg(requested.modulePath, code);
            break;
        case control::ModuleExportListStatus::NotPe:
            m_summary = sourceText(QStringLiteral("%1 不是有效的 PE 文件，可以回到页面手动填写。")).arg(name);
            break;
        case control::ModuleExportListStatus::ReadFailed:
            m_summary = result.win32Error != 0U
                ? sourceText(QStringLiteral("读取 %1 的导出表失败，可以回到页面手动填写（错误 %2）。")).arg(name, code)
                : sourceText(QStringLiteral("读取 %1 的导出表失败，可以回到页面手动填写。")).arg(name);
            break;
        case control::ModuleExportListStatus::Canceled:
            return; // 已在开头丢弃，这里只为覆盖全部枚举值。
        case control::ModuleExportListStatus::Ok:
            m_summaryError = false;
            break;
        }
        if (m_summaryError)
        {
            refreshStatus();
            notifySelection();
            return;
        }

        // 成功：逐项写入表格，第一列保存下标；转发导出在提示里写出目标。
        m_entries = result.exports;
        for (std::size_t index = 0; index < m_entries.size(); ++index)
        {
            const Entry& entry = m_entries[index]; // 当前导出项。
            const QString forwarder = QString::fromStdWString(entry.forwarder); // 转发目标原文。
            const QString kind = entry.forwarded
                ? (forwarder.isEmpty() ? sourceText(QStringLiteral("转发")) : sourceText(QStringLiteral("转发到 %1")).arg(forwarder))
                : entry.executable ? sourceText(QStringLiteral("代码")) : sourceText(QStringLiteral("数据")); // 类型列文字。
            QList<QStandardItem*> items{
                new QStandardItem(entry.name.empty() ? sourceText(QStringLiteral("（无名称）")) : QString::fromStdWString(entry.name)),
                new QStandardItem(QString::number(entry.ordinal)),
                new QStandardItem(HexRva(entry.rva)),
                new QStandardItem(kind)};
            items[0]->setData(static_cast<qulonglong>(index), kEntryIndexRole);
            const QString reason = reasonFor(entry); // 不可用原因，用作整行提示。
            for (auto* item : items)
            {
                item->setEditable(false);
                item->setToolTip(reason.isEmpty() ? displayName(entry) : reason);
            }
            m_model->appendRow(items);
        }

        // 概要：数量 + 部分读取 / 大小不一致的提醒。
        QStringList notes; // 概要后追加的提醒。
        if (result.truncated)
        {
            notes.append(sourceText(QStringLiteral("导出项过多，只列出了一部分。")));
        }
        if (result.malformed)
        {
            notes.append(sourceText(QStringLiteral("导出表有损坏，只列出了能读取的部分。")));
        }
        if (result.imageSizeMismatch)
        {
            notes.append(sourceText(QStringLiteral("磁盘上的文件与已加载的模块大小不同，文件可能已被替换，偏移可能不准。")));
        }
        m_summary = m_entries.empty() ? sourceText(QStringLiteral("%1 没有导出函数。")).arg(name)
            : sourceText(QStringLiteral("%1 共 %2 个导出函数。")).arg(name, QString::number(static_cast<qulonglong>(m_entries.size())));
        if (!notes.isEmpty())
        {
            m_summary += QLatin1Char(' ') + notes.join(QLatin1Char(' '));
            m_summaryWarning = true;
        }
        applyFilter();
        selectPreferred();
        refreshStatus();
        notifySelection();
    }

    // 清空表格与导出项副本；不改变当前模块。
    void ModuleExportPane::clearRows()
    {
        m_model->removeRows(0, m_model->rowCount());
        m_entries.clear();
    }

    // 筛选：导出名、序号、RVA 或转发目标包含关键字即显示；选中行被隐藏时清除选择。
    void ModuleExportPane::applyFilter()
    {
        const QString text = m_search->text().trimmed(); // 筛选关键字。
        for (int row = 0; row < m_model->rowCount(); ++row)
        {
            bool match = text.isEmpty(); // 本行是否保留。
            for (int column = 0; column < m_model->columnCount() && !match; ++column)
            {
                match = m_model->item(row, column)->text().contains(text, Qt::CaseInsensitive);
            }
            m_table->setRowHidden(row, !match);
        }
        const auto rows = m_table->selectionModel()->selectedRows(); // 当前选中行。
        if (rows.size() == 1 && m_table->isRowHidden(rows.front().row()))
        {
            m_table->clearSelection();
        }
    }

    // 自动选中：先按导出名精确匹配（区分大小写），RVA 用途再按十六进制 RVA 匹配可用项。
    void ModuleExportPane::selectPreferred()
    {
        if (m_preferredExport.isEmpty() || m_entries.empty())
        {
            return;
        }
        int found = -1; // 命中的行。
        const std::wstring wanted = m_preferredExport.toStdWString(); // 期望导出名。
        for (std::size_t index = 0; index < m_entries.size() && found < 0; ++index)
        {
            if (m_entries[index].name == wanted)
            {
                found = static_cast<int>(index);
            }
        }
        const auto rva = found < 0 && m_use == ModuleExportUse::Rva
            ? ParseImageExecutionRva(m_preferredExport) : std::nullopt; // 期望 RVA。
        for (std::size_t index = 0; rva && index < m_entries.size() && found < 0; ++index)
        {
            if (m_entries[index].rva == *rva && reasonFor(m_entries[index]).isEmpty())
            {
                found = static_cast<int>(index);
            }
        }
        if (found >= 0 && !m_table->isRowHidden(found))
        {
            m_table->selectRow(found);
            m_table->scrollTo(m_model->index(found, 0));
        }
    }

    const ModuleExportPane::Entry* ModuleExportPane::selectedEntry() const
    {
        const auto rows = m_table->selectionModel()->selectedRows(); // 唯一选中行。
        if (rows.size() != 1)
        {
            return nullptr;
        }
        const auto* item = m_model->item(rows.front().row(), 0); // 保存下标的单元格。
        if (item == nullptr)
        {
            return nullptr;
        }
        const auto index = item->data(kEntryIndexRole).toULongLong(); // 导出项下标。
        return index < m_entries.size() ? &m_entries[static_cast<std::size_t>(index)] : nullptr;
    }

    QString ModuleExportPane::displayName(const Entry& entry) const
    {
        return entry.name.empty() ? sourceText(QStringLiteral("序号 %1")).arg(entry.ordinal)
            : QString::fromStdWString(entry.name);
    }

    // 按用途判断：转发导出、数据导出不可用；导出名用途还要求有名称。
    QString ModuleExportPane::reasonFor(const Entry& entry) const
    {
        const QString name = displayName(entry); // 提示里的导出名。
        if (entry.forwarded)
        {
            return entry.forwarder.empty()
                ? sourceText(QStringLiteral("%1 是转发导出，本模块里没有它的代码。")).arg(name)
                : sourceText(QStringLiteral("%1 转发到 %2，本模块里没有它的代码。")).arg(name, QString::fromStdWString(entry.forwarder));
        }
        if (!entry.executable)
        {
            return sourceText(QStringLiteral("%1 位于数据节，不能设执行断点。")).arg(name);
        }
        if (m_use == ModuleExportUse::Name && entry.name.empty())
        {
            return sourceText(QStringLiteral("序号 %1 没有名称，这里需要导出名。")).arg(entry.ordinal);
        }
        return {};
    }

    std::optional<PickedModuleExport> ModuleExportPane::selectedExport() const
    {
        const auto* entry = selectedEntry(); // 当前选中项。
        if (entry == nullptr || !reasonFor(*entry).isEmpty())
        {
            return std::nullopt;
        }
        PickedModuleExport picked; // 返回给选择窗的值。
        picked.name = QString::fromStdWString(entry->name);
        picked.ordinal = entry->ordinal;
        picked.rva = entry->rva;
        return picked;
    }

    QString ModuleExportPane::blockedReason() const
    {
        const auto* entry = selectedEntry(); // 当前选中项。
        return entry == nullptr ? QString() : reasonFor(*entry);
    }

    void ModuleExportPane::setStatus(const QString& text, bool warning, bool error)
    {
        m_status->setText(text);
        ks::ui::ApplyStatusRole(m_status, error ? ks::ui::StatusRole::Error
            : warning ? ks::ui::StatusRole::Warning : ks::ui::StatusRole::Idle);
    }

    // 状态行：选中可用项时写出名称与偏移，选中不可用项时写原因，否则显示概要。
    void ModuleExportPane::refreshStatus()
    {
        const auto* entry = selectedEntry(); // 当前选中项。
        if (entry == nullptr)
        {
            setStatus(m_summary, m_summaryWarning, m_summaryError);
            return;
        }
        const QString reason = reasonFor(*entry); // 不可用原因。
        if (!reason.isEmpty())
        {
            setStatus(reason, true, false);
            return;
        }
        setStatus(sourceText(QStringLiteral("已选择 %1，偏移 %2。")).arg(displayName(*entry), HexRva(entry->rva)),
            m_summaryWarning, false);
    }

    void ModuleExportPane::notifySelection()
    {
        if (selectionChanged)
        {
            selectionChanged();
        }
    }
}
