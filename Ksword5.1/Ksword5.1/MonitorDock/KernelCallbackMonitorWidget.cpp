#include "MonitorTableExport.h"
#include <QMessageBox>
#include "../UI/StructuredFieldView.h"
#include "KernelCallbackMonitorWidget.h"
#include "../Framework/BackgroundTaskRegistry.h" // 登记内核回调监控会话与入表定时器。
#include "../UI/CodeEditorWidget.h"
#include "../UI/ThemeBinding.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/MainWindowNavigation.h"
#include "MonitorNavigationSchema.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/ParameterForm.h"
#include "../UI/FlagMaskEditor.h"
#include "../UI/InlineProgressStripHost.h" // 导出进度行登记在页面名下，不扩充页面头文件成员。
#include "../theme.h"

#include <QAbstractTableModel>
#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QFileDialog>
#include <QFileInfo>
#include <QGridLayout>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QIcon>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QPushButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QScrollBar>
#include <QSortFilterProxyModel>
#include <QSpinBox>
#include <QSplitter>
#include <QTextStream>
#include <QStringConverter>
#include <QTimer>
#include <QTimeZone>
#include <QVariant>
#include <QVBoxLayout>

#include <algorithm>
#include <chrono>
#include <limits>

namespace
{
    enum CallbackColumn
    {
        CallbackColumnSequence = 0,
        CallbackColumnTime,
        CallbackColumnCategory,
        CallbackColumnOperation,
        CallbackColumnProcess,
        CallbackColumnPidTid,
        CallbackColumnTarget,
        CallbackColumnResult,
        CallbackColumnPath,
        CallbackColumnSummary,
        CallbackColumnCount
    };

    QString callbackCategoryText(const std::uint32_t category)
    {
        switch (category)
        {
        case KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_PROCESS:
            return QStringLiteral("进程");
        case KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD:
            return QStringLiteral("线程");
        case KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_IMAGE:
            return QStringLiteral("镜像");
        case KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_REGISTRY:
            return QStringLiteral("注册表");
        case KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT:
            return QStringLiteral("对象");
        case KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_MINIFILTER:
            return QStringLiteral("文件");
        default:
            return QStringLiteral("未知");
        }
    }

    QString callbackOperationText(const ksword::ark::CallbackMonitorEventRow& row)
    {
        if (row.category == KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_PROCESS)
        {
            return row.operation == KSWORD_ARK_CALLBACK_MONITOR_PROCESS_OP_EXIT
                ? QStringLiteral("退出")
                : QStringLiteral("创建");
        }
        if (row.category == KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD)
        {
            return row.operation == KSWORD_ARK_THREAD_OP_EXIT
                ? QStringLiteral("退出")
                : QStringLiteral("创建");
        }
        if (row.category == KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_IMAGE)
        {
            return QStringLiteral("加载");
        }
        if (row.category == KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_REGISTRY)
        {
            switch (row.operation)
            {
            case KSWORD_ARK_REG_OP_CREATE_KEY: return QStringLiteral("创建键");
            case KSWORD_ARK_REG_OP_OPEN_KEY: return QStringLiteral("打开键");
            case KSWORD_ARK_REG_OP_DELETE_KEY: return QStringLiteral("删除键");
            case KSWORD_ARK_REG_OP_SET_VALUE: return QStringLiteral("设置值");
            case KSWORD_ARK_REG_OP_DELETE_VALUE: return QStringLiteral("删除值");
            case KSWORD_ARK_REG_OP_RENAME_KEY: return QStringLiteral("重命名键");
            case KSWORD_ARK_REG_OP_SET_INFO: return QStringLiteral("设置键信息");
            case KSWORD_ARK_REG_OP_QUERY_VALUE: return QStringLiteral("查询值");
            default: break;
            }
        }
        if (row.category == KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT)
        {
            const QString objectText = (row.operation & KSWORD_ARK_OBJECT_OP_TYPE_THREAD) != 0UL
                ? QStringLiteral("线程句柄")
                : QStringLiteral("进程句柄");
            const QString actionText = (row.operation & KSWORD_ARK_OBJECT_OP_HANDLE_DUPLICATE) != 0UL
                ? QStringLiteral("复制")
                : QStringLiteral("创建");
            return QStringLiteral("%1%2").arg(actionText, objectText);
        }
        if (row.category == KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_MINIFILTER)
        {
            switch (row.operation)
            {
            case KSWORD_ARK_FILE_MONITOR_OPERATION_CREATE: return QStringLiteral("创建/打开");
            case KSWORD_ARK_FILE_MONITOR_OPERATION_READ: return QStringLiteral("读取");
            case KSWORD_ARK_FILE_MONITOR_OPERATION_WRITE: return QStringLiteral("写入");
            case KSWORD_ARK_FILE_MONITOR_OPERATION_SETINFO: return QStringLiteral("设置信息");
            case KSWORD_ARK_FILE_MONITOR_OPERATION_RENAME: return QStringLiteral("重命名");
            case KSWORD_ARK_FILE_MONITOR_OPERATION_DELETE: return QStringLiteral("删除");
            case KSWORD_ARK_FILE_MONITOR_OPERATION_CLEANUP: return QStringLiteral("清理");
            case KSWORD_ARK_FILE_MONITOR_OPERATION_CLOSE: return QStringLiteral("关闭");
            case KSWORD_ARK_FILE_MONITOR_OPERATION_FSCTL: return QStringLiteral("FSCTL");
            default: break;
            }
        }
        return QStringLiteral("0x%1").arg(row.operation, 8, 16, QLatin1Char('0')).toUpper();
    }

    QString callbackTimeText(const std::int64_t timeUtc100ns)
    {
        constexpr std::int64_t windowsToUnix100ns = 116444736000000000LL;
        const std::int64_t unixMilliseconds = (timeUtc100ns - windowsToUnix100ns) / 10000LL;
        return QDateTime::fromMSecsSinceEpoch(unixMilliseconds, QTimeZone::UTC)
            .toLocalTime()
            .toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"));
    }

    QString callbackProcessText(const ksword::ark::CallbackMonitorEventRow& row)
    {
        const QString fullText = QString::fromStdWString(row.processName);
        const QString fileName = QFileInfo(fullText).fileName();
        return fileName.isEmpty() ? fullText : fileName;
    }

    QString callbackPidTidText(const ksword::ark::CallbackMonitorEventRow& row)
    {
        return QStringLiteral("%1 / %2")
            .arg(row.originatingProcessId)
            .arg(row.originatingThreadId);
    }

    QString callbackTargetText(const ksword::ark::CallbackMonitorEventRow& row)
    {
        if (row.targetProcessId == 0U && row.targetThreadId == 0U)
        {
            return QStringLiteral("-");
        }
        return QStringLiteral("%1 / %2")
            .arg(row.targetProcessId)
            .arg(row.targetThreadId);
    }

    QString callbackResultText(const ksword::ark::CallbackMonitorEventRow& row)
    {
        if ((row.flags & KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_STATUS_PRESENT) == 0UL)
        {
            return QStringLiteral("-");
        }
        return QStringLiteral("0x%1")
            .arg(static_cast<quint32>(row.resultStatus), 8, 16, QLatin1Char('0'))
            .toUpper();
    }

    QString callbackSummaryText(const ksword::ark::CallbackMonitorEventRow& row)
    {
        if ((row.flags & KSWORD_ARK_CALLBACK_MONITOR_EVENT_FLAG_ACCESS_PRESENT) != 0UL)
        {
            return QStringLiteral("访问 0x%1 → 0x%2")
                .arg(row.originalAccess, 8, 16, QLatin1Char('0'))
                .arg(row.desiredAccess, 8, 16, QLatin1Char('0'))
                .toUpper();
        }
        if (row.category == KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_IMAGE)
        {
            return QStringLiteral("地址 0x%1，大小 0x%2")
                .arg(row.address, 0, 16)
                .arg(row.regionSize, 0, 16)
                .toUpper();
        }
        if (row.category == KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_MINIFILTER)
        {
            return QStringLiteral("Major/Minor 0x%1/0x%2")
                .arg((row.detailCode >> 8) & 0xFFU, 2, 16, QLatin1Char('0'))
                .arg(row.detailCode & 0xFFU, 2, 16, QLatin1Char('0'))
                .toUpper();
        }
        return QStringLiteral("父 PID %1，Session %2")
            .arg(row.parentProcessId)
            .arg(row.sessionId);
    }

    QPushButton* createCallbackIconButton(
        QWidget* parent,
        const QString& iconPath,
        const QString& toolTip)
    {
        QPushButton* button = new QPushButton(parent);
        button->setIcon(QIcon(iconPath));
        button->setToolTip(toolTip);
        KswordTheme::ApplyCompactIconButtonMetrics(button);
        return button;
    }

    struct CallbackRegistryJumpTarget
    {
        QString keyPath;
        bool ambiguous = false;
    };

    // 只按历史记录确定键路径。同名子键可以与值共存，当前能否打开键也不能证明事件发生时的值名。
    CallbackRegistryJumpTarget callbackRegistryJumpTarget(
        const ksword::ark::CallbackMonitorEventRow& row,
        const QString& pathText)
    {
        if (row.operation == KSWORD_ARK_REG_OP_SET_VALUE
            || row.operation == KSWORD_ARK_REG_OP_DELETE_VALUE
            || row.operation == KSWORD_ARK_REG_OP_QUERY_VALUE)
        {
            // 默认值没有后缀。命名值本身也可以含反斜杠，必须在原始 UTF-16 路径上按记录的边界截取。
            const qsizetype keyChars = static_cast<qsizetype>(row.detailCode);
            if (keyChars <= 0 || keyChars > pathText.size()
                || (keyChars < pathText.size() && pathText.at(keyChars) != QLatin1Char('\\')))
            {
                return {QString(), true};
            }
            const QString key = pathText.left(keyChars);
            const QString validated = ks::monitor::ResultJumpRegistryKeyPath(key);
            if (validated != key) return {QString(), true};
            return {validated, false};
        }

        QString keyPath = ks::monitor::ResultJumpRegistryKeyPath(pathText);
        if (row.operation == KSWORD_ARK_REG_OP_RENAME_KEY)
        {
            // 重命名记录的最后一段是新键名。
            const qsizetype separator = keyPath.lastIndexOf(QLatin1Char('\\'));
            if (separator <= 0) return {};
            keyPath = ks::monitor::ResultJumpRegistryKeyPath(keyPath.left(separator));
        }
        return {keyPath, false};
    }
}

struct CallbackTableExportSnapshot
{
    using Ref = std::shared_ptr<const ksword::ark::CallbackMonitorEventRow>;
    std::vector<Ref> rows;
    QStringList headers;
    ks::i18n::SourceTextSnapshot language;
    std::shared_ptr<const ks::monitor::CompiledEventFilter> filter;
    std::uint64_t archiveRevision = 0;
    int sortColumn = -1;
    Qt::SortOrder sortOrder = Qt::AscendingOrder;
    QStringList displayedCells(const Ref& row) const
    {
        return {QString::number(row->sequence), callbackTimeText(row->timeUtc100ns),
            language.sourceText(callbackCategoryText(row->category)), language.sourceText(callbackOperationText(*row)),
            callbackProcessText(*row), callbackPidTidText(*row), callbackTargetText(*row), callbackResultText(*row),
            QString::fromStdWString(row->path), language.sourceText(callbackSummaryText(*row))};
    }
    bool matches(const Ref& row) const
    {
        const auto operationSource = callbackOperationText(*row);
        const auto operationDisplay = language.sourceText(operationSource);
        const auto operationSearch = operationDisplay == operationSource ? operationSource : QStringLiteral("%1 %2").arg(operationSource, operationDisplay);
        ks::monitor::EventFilterRow fields;
        fields.type = QString::number(row->category);
        fields.fields = {operationSearch, QStringLiteral("%1 %2 %3 %4 %5").arg(row->originatingProcessId).arg(row->originatingThreadId).arg(row->targetProcessId).arg(row->targetThreadId).arg(row->parentProcessId),
            QStringLiteral("%1 %2").arg(QString::fromStdWString(row->processName), callbackProcessText(*row)), QString::fromStdWString(row->path), callbackResultText(*row)};
        return !filter || filter->matches(fields);
    }
    auto orderedRows() const
    {
        auto ordered = rows;
        const auto less = [this](const auto& left, const auto& right) {
            const auto compare = [](const auto& a, const auto& b) { return a < b ? -1 : a > b ? 1 : 0; };
            int order = 0;
            switch (sortColumn) {
            case CallbackColumnSequence: order = compare(left->sequence, right->sequence); break;
            case CallbackColumnTime: order = compare(left->timeUtc100ns, right->timeUtc100ns); break;
            case CallbackColumnCategory: order = compare(left->category, right->category); break;
            case CallbackColumnOperation: order = compare(left->operation, right->operation); break;
            case CallbackColumnPidTid: order = compare(left->originatingProcessId, right->originatingProcessId); break;
            case CallbackColumnTarget: order = compare(left->targetProcessId, right->targetProcessId); break;
            case CallbackColumnResult: order = compare(static_cast<qlonglong>(left->resultStatus), static_cast<qlonglong>(right->resultStatus)); break;
            default: break; // Original sortRole returns invalid QVariant here.
            }
            return sortOrder == Qt::AscendingOrder ? order < 0 : order > 0;
        };
        if (sortColumn >= 0) std::stable_sort(ordered.begin(), ordered.end(), less);
        return ordered;
    }
};

class KernelCallbackEventModel final : public QAbstractTableModel
{
public:
    explicit KernelCallbackEventModel(QObject* parent = nullptr)
        : QAbstractTableModel(parent)
    {
    }

    int rowCount(const QModelIndex& parent = QModelIndex()) const override
    {
        return parent.isValid() ? 0 : static_cast<int>(m_rows.size());
    }

    int columnCount(const QModelIndex& parent = QModelIndex()) const override
    {
        return parent.isValid() ? 0 : CallbackColumnCount;
    }

    QVariant headerData(
        const int section,
        const Qt::Orientation orientation,
        const int role) const override
    {
        if (orientation != Qt::Horizontal || role != Qt::DisplayRole)
        {
            return {};
        }
        static const QStringList headers{
            QStringLiteral("序号"),
            QStringLiteral("时间"),
            QStringLiteral("类别"),
            QStringLiteral("操作"),
            QStringLiteral("进程"),
            QStringLiteral("PID / TID"),
            QStringLiteral("目标 PID / TID"),
            QStringLiteral("结果"),
            QStringLiteral("路径"),
            QStringLiteral("摘要")
        };
        return section >= 0 && section < headers.size()
            ? ks::i18n::sourceText(headers.at(section))
            : QVariant();
    }

    QVariant data(const QModelIndex& index, const int role) const override
    {
        const ksword::ark::CallbackMonitorEventRow* row = rowAt(index.row());
        if (row == nullptr || index.column() < 0 || index.column() >= CallbackColumnCount)
        {
            return {};
        }
        if (role == Qt::UserRole)
        {
            switch (index.column())
            {
            case CallbackColumnSequence: return QVariant::fromValue<qulonglong>(row->sequence);
            case CallbackColumnTime: return QVariant::fromValue<qlonglong>(row->timeUtc100ns);
            case CallbackColumnCategory: return row->category;
            case CallbackColumnOperation: return row->operation;
            case CallbackColumnPidTid: return row->originatingProcessId;
            case CallbackColumnTarget: return row->targetProcessId;
            case CallbackColumnResult: return static_cast<qlonglong>(row->resultStatus);
            default: break;
            }
        }
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole)
        {
            return {};
        }

        switch (index.column())
        {
        case CallbackColumnSequence: return QString::number(row->sequence);
        case CallbackColumnTime: return callbackTimeText(row->timeUtc100ns);
        case CallbackColumnCategory: return ks::i18n::sourceText(callbackCategoryText(row->category));
        case CallbackColumnOperation: return ks::i18n::sourceText(callbackOperationText(*row));
        case CallbackColumnProcess: return callbackProcessText(*row);
        case CallbackColumnPidTid: return callbackPidTidText(*row);
        case CallbackColumnTarget: return callbackTargetText(*row);
        case CallbackColumnResult: return callbackResultText(*row);
        case CallbackColumnPath: return QString::fromStdWString(row->path);
        case CallbackColumnSummary: return ks::i18n::sourceText(callbackSummaryText(*row));
        default: return {};
        }
    }

    const ksword::ark::CallbackMonitorEventRow* rowAt(const int row) const
    {
        if (row < 0 || row >= static_cast<int>(m_rows.size()))
        {
            return nullptr;
        }
        return m_rows[static_cast<std::size_t>(row)].get();
    }

    void appendRows(
        std::vector<ksword::ark::CallbackMonitorEventRow> rows,
        const int maximumRows)
    {
        if (rows.empty())
        {
            return;
        }
        const auto batch = ks::ui::RetainCompleteExportSnapshot<std::vector<ksword::ark::CallbackMonitorEventRow>>(
            std::make_shared<const std::vector<ksword::ark::CallbackMonitorEventRow>>(std::move(rows)));
        const int firstRow = static_cast<int>(m_rows.size());
        beginInsertRows(QModelIndex(), firstRow, firstRow + static_cast<int>(batch->size()) - 1);
        for (const auto& row : *batch) m_rows.emplace_back(batch, &row);
        ++m_exportRevision;
        endInsertRows();
        trimRows(maximumRows);
    }

    void trimRows(const int maximumRows)
    {
        const int removeCount = std::max(0, static_cast<int>(m_rows.size()) - maximumRows);
        if (removeCount == 0)
        {
            return;
        }
        beginRemoveRows(QModelIndex(), 0, removeCount - 1);
        m_rows.erase(m_rows.begin(), m_rows.begin() + removeCount); ++m_exportRevision;
        endRemoveRows();
    }

    void clearRows()
    {
        if (m_rows.empty())
        {
            return;
        }
        beginResetModel();
        m_rows.clear(); ++m_exportRevision;
        endResetModel();
    }

    auto snapshot() const { return std::vector<std::shared_ptr<const ksword::ark::CallbackMonitorEventRow>>(m_rows.begin(), m_rows.end()); }
    std::uint64_t exportRevision() const { return m_exportRevision; }
private:
    std::deque<std::shared_ptr<const ksword::ark::CallbackMonitorEventRow>> m_rows;
    std::uint64_t m_exportRevision = 0;
};

class KernelCallbackFilterModel final : public QSortFilterProxyModel
{
public:
    explicit KernelCallbackFilterModel(QObject* parent = nullptr)
        : QSortFilterProxyModel(parent)
    {
        setDynamicSortFilter(true);
        setSortRole(Qt::UserRole);
    }

    void setFilters(
        const std::uint32_t category,
        const QString& operation,
        const QString& pid,
        const QString& process,
        const QString& path,
        const QString& result,
        const bool regex)
    {
        const QString normalizedOperation = operation.trimmed();
        const QString normalizedPid = pid.trimmed();
        const QString normalizedProcess = process.trimmed();
        const QString normalizedPath = path.trimmed();
        const QString normalizedResult = result.trimmed();
        if (m_category == category &&
            m_operation == normalizedOperation &&
            m_pid == normalizedPid &&
            m_process == normalizedProcess &&
            m_path == normalizedPath &&
            m_result == normalizedResult &&
            m_regex == regex)
        {
            return;
        }

        m_category = category;
        m_operation = normalizedOperation;
        m_pid = normalizedPid;
        m_process = normalizedProcess;
        m_path = normalizedPath;
        m_result = normalizedResult;
        m_regex = regex;
        m_invalidRegex = false;
        if (m_regex)
        {
            m_operationRegex = QRegularExpression(m_operation, QRegularExpression::CaseInsensitiveOption);
            m_pidRegex = QRegularExpression(m_pid, QRegularExpression::CaseInsensitiveOption);
            m_processRegex = QRegularExpression(m_process, QRegularExpression::CaseInsensitiveOption);
            m_pathRegex = QRegularExpression(m_path, QRegularExpression::CaseInsensitiveOption);
            m_resultRegex = QRegularExpression(m_result, QRegularExpression::CaseInsensitiveOption);
            m_invalidRegex =
                (!m_operation.isEmpty() && !m_operationRegex.isValid()) ||
                (!m_pid.isEmpty() && !m_pidRegex.isValid()) ||
                (!m_process.isEmpty() && !m_processRegex.isValid()) ||
                (!m_path.isEmpty() && !m_pathRegex.isValid()) ||
                (!m_result.isEmpty() && !m_resultRegex.isValid());
        }
        invalidateRowsFilter();
    }

    CallbackTableExportSnapshot freezeForExport(const KernelCallbackEventModel& model) const
    {
        CallbackTableExportSnapshot snapshot;
        snapshot.rows = model.snapshot(); snapshot.archiveRevision = model.exportRevision();
        snapshot.language = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
        for (int column = 0; column < CallbackColumnCount; ++column)
            snapshot.headers.push_back(model.headerData(column, Qt::Horizontal, Qt::DisplayRole).toString());
        ks::monitor::EventFilterSpec spec;
        spec.type = m_category ? QString::number(m_category) : QString();
        spec.patterns = {m_operation, m_pid, m_process, m_path, m_result}; spec.fieldIndexes = {0,1,2,3,4};
        spec.regex = m_regex;
        snapshot.filter = std::make_shared<const ks::monitor::CompiledEventFilter>(std::move(spec));
        snapshot.sortColumn = sortColumn(); snapshot.sortOrder = sortOrder();
        return snapshot;
    }

    bool invalidRegex() const
    {
        return m_invalidRegex;
    }

protected:
    bool filterAcceptsRow(const int sourceRow, const QModelIndex& sourceParent) const override
    {
        Q_UNUSED(sourceParent);
        const auto* model = static_cast<const KernelCallbackEventModel*>(sourceModel());
        const auto* row = model != nullptr ? model->rowAt(sourceRow) : nullptr;
        if (row == nullptr || m_invalidRegex)
        {
            return false;
        }
        if (m_category != 0U && row->category != m_category)
        {
            return false;
        }
        const QString pidText = QStringLiteral("%1 %2 %3 %4 %5")
            .arg(row->originatingProcessId)
            .arg(row->originatingThreadId)
            .arg(row->targetProcessId)
            .arg(row->targetThreadId)
            .arg(row->parentProcessId);
        const QString processText = QStringLiteral("%1 %2")
            .arg(QString::fromStdWString(row->processName), callbackProcessText(*row));
        const QString operationSourceText = callbackOperationText(*row);
        const QString operationDisplayText = ks::i18n::sourceText(operationSourceText);
        const QString operationSearchText = operationDisplayText == operationSourceText
            ? operationSourceText
            : QStringLiteral("%1 %2").arg(operationSourceText, operationDisplayText);
        return matches(m_operation, operationSearchText, m_operationRegex) &&
            matches(m_pid, pidText, m_pidRegex) &&
            matches(m_process, processText, m_processRegex) &&
            matches(m_path, QString::fromStdWString(row->path), m_pathRegex) &&
            matches(m_result, callbackResultText(*row), m_resultRegex);
    }

private:
    bool matches(
        const QString& pattern,
        const QString& value,
        const QRegularExpression& expression) const
    {
        if (pattern.isEmpty())
        {
            return true;
        }
        if (!m_regex)
        {
            return value.contains(pattern, Qt::CaseInsensitive);
        }
        return expression.match(value).hasMatch();
    }

    std::uint32_t m_category = 0;
    QString m_operation;
    QString m_pid;
    QString m_process;
    QString m_path;
    QString m_result;
    QRegularExpression m_operationRegex;
    QRegularExpression m_pidRegex;
    QRegularExpression m_processRegex;
    QRegularExpression m_pathRegex;
    QRegularExpression m_resultRegex;
    bool m_regex = false;
    bool m_invalidRegex = false;
};

KernelCallbackMonitorWidget::KernelCallbackMonitorWidget(QWidget* parent)
    : QWidget(parent)
{
    initializeUi();
    initializeConnections();
    updateActionState();
    updateStatusLabel();

    // 后台任务登记：监控会话由后台线程读取驱动回调事件，页面切走也不停；
    // 入表定时器从构造起一直运行。会话暂停复用页面原有的“暂停事件入表”（后台继续读取），停止仍在本页。
    auto& taskRegistry = ks::ui::BackgroundTaskRegistry::instance(); // taskRegistry：全局后台任务登记表。
    ks::ui::BackgroundTaskRegistry::External captureSession; // captureSession：读取运行/暂停状态并委托原暂停入口。
    captureSession.running = [this]() { return m_captureRunning.load(); };
    captureSession.paused = [this]() { return m_paused.load(); };
    captureSession.pause = [this](const bool paused) {
        if (!m_captureRunning.load()) return false;
        setPaused(paused);
        return m_paused.load() == paused;
    };
    taskRegistry.addExternal(QStringLiteral("monitor.kernel_callback"), QStringLiteral("内核回调监控"),
        QStringLiteral("监控"), this, std::move(captureSession),
        QStringLiteral("通过页面原有的暂停按钮暂停或继续；停止仍在所属页面操作。"));
    ks::ui::BackgroundTaskRegistry::Policy drainPolicy; // drainPolicy：事件入表定时器不能暂停或改间隔。
    drainPolicy.canPause = false;
    drainPolicy.canChangeInterval = false;
    drainPolicy.allowMultipleInstances = false;
    drainPolicy.minimumIntervalMs = 1;
    drainPolicy.restriction = QStringLiteral("事件队列必须随会话排空；请使用所属页面的停止入口。");
    taskRegistry.addTimer(QStringLiteral("monitor.kernel_callback_drain"), QStringLiteral("内核回调事件排空"),
        QStringLiteral("监控"), m_uiTimer, std::move(drainPolicy));
}

KernelCallbackMonitorWidget::~KernelCallbackMonitorWidget()
{
    if (m_tableExport) m_tableExport->close();
    if (m_uiTimer != nullptr)
    {
        m_uiTimer->stop();
    }
    stopCapture(true);
}

void KernelCallbackMonitorWidget::initializeUi()
{
    m_rootLayout = new QVBoxLayout(this);
    m_rootLayout->setContentsMargins(6, 6, 6, 6);
    m_rootLayout->setSpacing(6);

    QWidget* controlPanel = new QWidget(this);
    // 逐页引导目标：采集设置区（类别、最大行数与采集按钮）
    controlPanel->setProperty("ks_tour_target", QStringLiteral("ks_kernel_callback_settings"));
    ks::ui::StylePrimaryToolbar(controlPanel);
    // controlLayout：采集设置表单 → 采集动作行 → 状态行，自上而下排列。
    QVBoxLayout* controlLayout = new QVBoxLayout(controlPanel);
    controlLayout->setContentsMargins(6, 6, 6, 6);
    controlLayout->setSpacing(6);

    // settingsForm：采集类别与最大行数两行字段，每行下方一行释义；
    // 工具带横跨整页，限制字段最大宽度，避免数值框被拉满整行。
    ks::ui::ParameterForm* settingsForm = new ks::ui::ParameterForm(controlPanel);
    settingsForm->setMaximumFieldWidth(640);

    // 采集类别：位标志编辑器的取值就是下发给驱动的类别掩码；原始数值对使用者没有意义，隐藏原始值行。
    m_categoryEditor = new ks::ui::FlagMaskEditor(settingsForm);
    m_categoryEditor->setFlags({
        { KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_PROCESS, QStringLiteral("进程"), QStringLiteral("进程创建与退出") },
        { KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD, QStringLiteral("线程"), QStringLiteral("线程创建与退出") },
        { KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_IMAGE, QStringLiteral("镜像"), QStringLiteral("模块映像加载") },
        { KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_REGISTRY, QStringLiteral("注册表"), QStringLiteral("注册表读写操作") },
        { KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT, QStringLiteral("对象"), QStringLiteral("进程、线程句柄的打开与复制") },
        { KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_MINIFILTER, QStringLiteral("文件（高频）"), QStringLiteral("文件系统读写操作，事件量很大") }
    });
    m_categoryEditor->setRawEditVisible(false);
    // 默认勾选与改造前一致：除文件外的五类。
    m_categoryEditor->setValue(KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_CORE);
    settingsForm->addField(
        QStringLiteral("采集类别"),
        m_categoryEditor,
        QStringLiteral("勾选要记录的回调类别；文件事件量很大，默认不勾选"));

    // 最大行数：范围、步长与默认值保持原样；数值变化时立即裁掉最早的事件。
    m_maxRowsSpin = new QSpinBox(settingsForm);
    m_maxRowsSpin->setRange(1000, 100000);
    m_maxRowsSpin->setSingleStep(1000);
    m_maxRowsSpin->setValue(20000);
    ks::ui::StyleStandaloneInput(m_maxRowsSpin);
    ks::ui::NormalizeToolbarControl(m_maxRowsSpin);
    settingsForm->addField(
        QStringLiteral("最大行数"),
        m_maxRowsSpin,
        QStringLiteral("表格最多保留的事件条数，超出后移除最早的事件"));
    controlLayout->addWidget(settingsForm);
    m_startButton = createCallbackIconButton(
        controlPanel,
        QStringLiteral(":/Icon/process_start.svg"),
        QStringLiteral("开始内核回调监控"));
    // 逐页引导目标：开始采集按钮
    m_startButton->setProperty("ks_tour_target", QStringLiteral("ks_kernel_callback_start"));
    m_stopButton = createCallbackIconButton(
        controlPanel,
        QStringLiteral(":/Icon/process_terminate.svg"),
        QStringLiteral("停止内核回调监控"));
    m_pauseButton = createCallbackIconButton(
        controlPanel,
        QStringLiteral(":/Icon/process_pause.svg"),
        QStringLiteral("暂停事件入表，后台继续读取"));
    m_clearButton = createCallbackIconButton(
        controlPanel,
        QStringLiteral(":/Icon/log_clear.svg"),
        QStringLiteral("清空当前页面并跳过已有事件"));
    m_exportButton = createCallbackIconButton(
        controlPanel,
        QStringLiteral(":/Icon/log_export.svg"),
        QStringLiteral("导出当前可见事件为 CSV"));
    // 五个固定动作保留原对象与连接，只明确其共同底面和启动主动作的层级。
    for (QPushButton* button : {m_stopButton, m_pauseButton, m_clearButton, m_exportButton})
    {
        ks::ui::ApplyFlatButtonTheme(button, ks::ui::FlatButtonTone::Neutral,
            ks::ui::FlatButtonAppearance::Solid);
    }
    ks::ui::ApplyFlatButtonTheme(m_startButton, ks::ui::FlatButtonTone::Accent,
        ks::ui::FlatButtonAppearance::Solid);
    QHBoxLayout* buttonLayout = new QHBoxLayout();
    buttonLayout->setContentsMargins(0, 0, 0, 0);
    buttonLayout->setSpacing(6);
    buttonLayout->addWidget(m_startButton);
    buttonLayout->addWidget(m_stopButton);
    buttonLayout->addWidget(m_pauseButton);
    buttonLayout->addWidget(m_clearButton);
    buttonLayout->addWidget(m_exportButton);
    buttonLayout->addStretch(1);
    ks::ui::NormalizeToolbarRow(buttonLayout);
    controlLayout->addLayout(buttonLayout);
    m_statusLabel = new QLabel(QStringLiteral("● 空闲"), controlPanel);
    controlLayout->addWidget(m_statusLabel);
    m_rootLayout->addWidget(controlPanel, 0);

    QWidget* filterPanel = new QWidget(this);
    ks::ui::StylePrimaryToolbar(filterPanel);
    QGridLayout* filterLayout = new QGridLayout(filterPanel);
    filterLayout->setContentsMargins(6, 6, 6, 6);
    filterLayout->setHorizontalSpacing(6);
    filterLayout->setVerticalSpacing(6);
    filterLayout->addWidget(new QLabel(QStringLiteral("类别"), filterPanel), 0, 0);
    m_categoryFilterCombo = new QComboBox(filterPanel);
    ks::ui::StylePrimaryCombo(m_categoryFilterCombo);
    m_categoryFilterCombo->addItem(QStringLiteral("全部类别"), QVariant::fromValue<qulonglong>(0U));
    m_categoryFilterCombo->addItem(QStringLiteral("进程"), QVariant::fromValue<qulonglong>(KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_PROCESS));
    m_categoryFilterCombo->addItem(QStringLiteral("线程"), QVariant::fromValue<qulonglong>(KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_THREAD));
    m_categoryFilterCombo->addItem(QStringLiteral("镜像"), QVariant::fromValue<qulonglong>(KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_IMAGE));
    m_categoryFilterCombo->addItem(QStringLiteral("注册表"), QVariant::fromValue<qulonglong>(KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_REGISTRY));
    m_categoryFilterCombo->addItem(QStringLiteral("对象"), QVariant::fromValue<qulonglong>(KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_OBJECT));
    m_categoryFilterCombo->addItem(QStringLiteral("文件"), QVariant::fromValue<qulonglong>(KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_MINIFILTER));
    filterLayout->addWidget(m_categoryFilterCombo, 0, 1);
    filterLayout->addWidget(new QLabel(QStringLiteral("操作"), filterPanel), 0, 2);
    m_operationFilterEdit = new QLineEdit(filterPanel);
    m_operationFilterEdit->setPlaceholderText(QStringLiteral("创建、退出、写入…"));
    filterLayout->addWidget(m_operationFilterEdit, 0, 3);
    filterLayout->addWidget(new QLabel(QStringLiteral("PID"), filterPanel), 0, 4);
    m_pidFilterEdit = new QLineEdit(filterPanel);
    m_pidFilterEdit->setPlaceholderText(QStringLiteral("来源、目标或父 PID"));
    filterLayout->addWidget(m_pidFilterEdit, 0, 5);

    filterLayout->addWidget(new QLabel(QStringLiteral("进程"), filterPanel), 1, 0);
    m_processFilterEdit = new QLineEdit(filterPanel);
    m_processFilterEdit->setPlaceholderText(QStringLiteral("进程名或映像路径"));
    filterLayout->addWidget(m_processFilterEdit, 1, 1);
    filterLayout->addWidget(new QLabel(QStringLiteral("路径"), filterPanel), 1, 2);
    m_pathFilterEdit = new QLineEdit(filterPanel);
    m_pathFilterEdit->setPlaceholderText(QStringLiteral("映像、注册表或文件路径"));
    filterLayout->addWidget(m_pathFilterEdit, 1, 3);
    filterLayout->addWidget(new QLabel(QStringLiteral("结果"), filterPanel), 1, 4);
    m_resultFilterEdit = new QLineEdit(filterPanel);
    m_resultFilterEdit->setPlaceholderText(QStringLiteral("NTSTATUS 十六进制"));
    // 这些 PID/路径/状态字段均为结果表的文本过滤，保留原匹配语义与提示。
    for (QLineEdit* field : {m_operationFilterEdit, m_pidFilterEdit, m_processFilterEdit,
        m_pathFilterEdit, m_resultFilterEdit})
    {
        ks::ui::StyleSearchField(field);
    }
    filterLayout->addWidget(m_resultFilterEdit, 1, 5);
    m_regexCheck = new QCheckBox(QStringLiteral("正则"), filterPanel);
    m_keepBottomCheck = new QCheckBox(QStringLiteral("保持贴底"), filterPanel);
    m_keepBottomCheck->setChecked(true);
    m_filterStatusLabel = new QLabel(QStringLiteral("筛选结果：0 / 0"), filterPanel);
    filterLayout->addWidget(m_regexCheck, 2, 0);
    filterLayout->addWidget(m_keepBottomCheck, 2, 1);
    filterLayout->addWidget(m_filterStatusLabel, 2, 2, 1, 4);
    m_rootLayout->addWidget(filterPanel, 0);

    m_eventModel = new KernelCallbackEventModel(this);
    m_filterModel = new KernelCallbackFilterModel(this);
    m_filterModel->setSourceModel(m_eventModel);
    m_eventTable = new ks::ui::TableActionTableView(this);
    // 逐页引导目标：事件列表
    m_eventTable->setProperty("ks_tour_target", QStringLiteral("ks_kernel_callback_event_table"));
    ks::ui::SetTableActionBarMode(m_eventTable, ks::ui::TableActionBarMode::Full);
    m_eventTable->setModel(m_filterModel);
    m_eventTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_eventTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_eventTable->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_eventTable->setAlternatingRowColors(true);
    m_eventTable->setSortingEnabled(true);
    m_eventTable->sortByColumn(CallbackColumnSequence, Qt::AscendingOrder);
    m_eventTable->verticalHeader()->setVisible(false);
    m_eventTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_eventTable->setColumnWidth(CallbackColumnSequence, 90);
    m_eventTable->setColumnWidth(CallbackColumnTime, 170);
    m_eventTable->setColumnWidth(CallbackColumnCategory, 78);
    m_eventTable->setColumnWidth(CallbackColumnOperation, 120);
    m_eventTable->setColumnWidth(CallbackColumnProcess, 160);
    m_eventTable->setColumnWidth(CallbackColumnPidTid, 110);
    m_eventTable->setColumnWidth(CallbackColumnTarget, 120);
    m_eventTable->setColumnWidth(CallbackColumnResult, 100);
    m_eventTable->setColumnWidth(CallbackColumnPath, 360);
    m_eventTable->setColumnWidth(CallbackColumnSummary, 260);

    m_detailEdit = new ks::ui::StructuredFieldView(this);

    m_detailEdit->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("选择事件后查看完整字段详情")));
    QSplitter* resultSplitter = new QSplitter(Qt::Vertical, this);
    resultSplitter->addWidget(m_eventTable);
    resultSplitter->addWidget(m_detailEdit);
    resultSplitter->setStretchFactor(0, 4);
    resultSplitter->setStretchFactor(1, 1);
    resultSplitter->setSizes(QList<int>{ 620, 150 });
    m_rootLayout->addWidget(resultSplitter, 1);

    m_uiTimer = new QTimer(this);
    m_uiTimer->setInterval(100);
    m_uiTimer->start();
}

void KernelCallbackMonitorWidget::initializeConnections()
{
    connect(m_startButton, &QPushButton::clicked, this, [this]() { startCapture(); });
    connect(m_stopButton, &QPushButton::clicked, this, [this]() { stopCapture(false); });
    connect(m_pauseButton, &QPushButton::clicked, this, [this]() { setPaused(!m_paused.load()); });
    connect(m_clearButton, &QPushButton::clicked, this, [this]() { clearLocalEvents(); });
    connect(m_exportButton, &QPushButton::clicked, this, [this]() { exportVisibleRows(); });
    connect(m_uiTimer, &QTimer::timeout, this, [this]() { flushPendingEvents(); });
    connect(m_maxRowsSpin, QOverload<int>::of(&QSpinBox::valueChanged), this, [this](const int value) {
        m_pendingLimit.store(value);
        m_eventModel->trimRows(value);
        updateStatusLabel();
    });

    const auto filterChanged = [this]() { applyFilters(); };
    connect(m_categoryFilterCombo, QOverload<int>::of(&QComboBox::currentIndexChanged), this, filterChanged);
    connect(m_operationFilterEdit, &QLineEdit::textChanged, this, filterChanged);
    connect(m_pidFilterEdit, &QLineEdit::textChanged, this, filterChanged);
    connect(m_processFilterEdit, &QLineEdit::textChanged, this, filterChanged);
    connect(m_pathFilterEdit, &QLineEdit::textChanged, this, filterChanged);
    connect(m_resultFilterEdit, &QLineEdit::textChanged, this, filterChanged);
    connect(m_regexCheck, &QCheckBox::toggled, this, filterChanged);
    connect(m_eventTable->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this]() {
        updateDetailPanel();
    });

    // 业务右键菜单：改为自定义菜单后，共享表格层会在菜单显示时继续追加复制与导出项。
    m_eventTable->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_eventTable, &QWidget::customContextMenuRequested, this, [this](const QPoint& position) {
        showEventContextMenu(position);
    });
}

void KernelCallbackMonitorWidget::showEventContextMenu(const QPoint& position)
{
    // 输入：事件表视口坐标。
    // 处理：按右键所在行的类别取出文件路径或注册表键，构建“转到文件 / 转到注册表”；
    //       另按来源、目标 PID 构建“打开来源/目标进程详情”（按 PID 打开，目标同来源时只留一项）；
    //       点在空白处时跳转项都置灰，菜单仍然弹出，共享层追加的导出项照常可用。
    // 返回：无返回值；跳转由主窗口异步完成，不修改任何回调规则。
    if (m_eventTable == nullptr || m_filterModel == nullptr || m_eventModel == nullptr)
    {
        return;
    }

    // 两个跳转目标都在弹出菜单前从事件快照取得。
    QString jumpFilePath;
    CallbackRegistryJumpTarget registryJumpTarget;
    // originatingProcessId / targetProcessId：弹菜单前冻结的来源与目标 PID，0 表示本行没有该进程；
    // 回调事件不带进程创建时间，点击时只能按 PID 打开当前占用它的进程。
    quint32 originatingProcessId = 0U;
    quint32 targetProcessId = 0U;
    // proxyIndex / sourceIndex：表格挂的是过滤代理，读原始事件前先换回源模型行号。
    const QModelIndex proxyIndex = m_eventTable->indexAt(position);
    const QModelIndex sourceIndex = proxyIndex.isValid()
        ? m_filterModel->mapToSource(proxyIndex)
        : QModelIndex();
    // row：右键所在行的原始回调事件；点在空白处时为空。
    const ksword::ark::CallbackMonitorEventRow* row = sourceIndex.isValid()
        ? m_eventModel->rowAt(sourceIndex.row())
        : nullptr;
    if (row != nullptr)
    {
        // pathText：驱动记录的目标路径；注册表类是键路径，进程、镜像、对象、文件类是文件路径，
        // 线程类和取不到路径时是“PID=…”一类占位文字，会被校验挡掉。
        const QString pathText = QString::fromStdWString(row->path);
        if (row->category == KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_REGISTRY)
        {
            registryJumpTarget = callbackRegistryJumpTarget(*row, pathText);
        }
        else
        {
            jumpFilePath = ks::monitor::ResultJumpFilePath(pathText);
        }

        // 冻结来源与目标 PID；点击时不再读取当前选中行。
        originatingProcessId = static_cast<quint32>(row->originatingProcessId);
        targetProcessId = static_cast<quint32>(row->targetProcessId);
    }

    // 菜单显式套用不透明主题样式，避免继承透明背景。
    QMenu menu(this);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    // gotoFileAction / gotoRegistryAction：两个跳转项，本行没有对应目标时置灰。
    QAction* gotoFileAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_details.svg")),
        ks::i18n::sourceText(QStringLiteral("转到文件")));
    gotoFileAction->setEnabled(!jumpFilePath.isEmpty());
    QAction* gotoRegistryAction = menu.addAction(ks::i18n::sourceText(QStringLiteral("转到注册表")));
    gotoRegistryAction->setEnabled(!registryJumpTarget.keyPath.isEmpty());
    if (registryJumpTarget.ambiguous)
    {
        gotoRegistryAction->setToolTip(ks::i18n::sourceText(QStringLiteral("注册表键路径"))
            + QStringLiteral(" · ") + ks::i18n::sourceText(QStringLiteral("无法确定")));
    }

    // ---- 打开来源 / 目标进程详情 ----
    // 回调事件不带进程创建时间，只能按 PID 打开当前进程；悬停说明里写明这一点，
    // 菜单需要打开 tooltip 显示。
    menu.setToolTipsVisible(true);
    menu.addSeparator();
    // pidOnlyToolTip：两个进程项共用的悬停说明。
    const QString pidOnlyToolTip = ks::i18n::sourceText(
        QStringLiteral("按 PID 打开当前进程，进程可能已退出或 PID 已被复用"));
    // openOriginatingProcessAction：来源进程项，本行没有来源 PID（或点在空白处）时置灰。
    QAction* openOriginatingProcessAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/process_details.svg")),
        ks::i18n::sourceText(QStringLiteral("打开来源进程详情")));
    openOriginatingProcessAction->setEnabled(originatingProcessId != 0U);
    if (originatingProcessId != 0U)
    {
        openOriginatingProcessAction->setToolTip(pidOnlyToolTip);
    }
    // openTargetProcessAction：目标进程项；只在目标 PID 非 0 且和来源 PID 不同时才加，
    // 同一个进程只显示“来源”一项。
    QAction* openTargetProcessAction = nullptr;
    if (targetProcessId != 0U && targetProcessId != originatingProcessId)
    {
        openTargetProcessAction = menu.addAction(
            QIcon(QStringLiteral(":/Icon/process_details.svg")),
            ks::i18n::sourceText(QStringLiteral("打开目标进程详情")));
        openTargetProcessAction->setToolTip(pidOnlyToolTip);
    }

    // selectedAction：用户点中的动作；共享层追加的复制与导出项由它们自己的信号处理。
    QAction* selectedAction = menu.exec(m_eventTable->viewport()->mapToGlobal(position));
    if (selectedAction == nullptr)
    {
        return;
    }
    if (selectedAction == gotoFileAction)
    {
        ks::ui::RequestOpenFileDetailByPath(jumpFilePath);
        return;
    }
    if (selectedAction == openOriginatingProcessAction)
    {
        // 使用弹菜单前冻结的来源 PID；创建时间传 0，表示按 PID 打开当前进程。
        ks::ui::RequestOpenProcessDetail(originatingProcessId, 0U);
        return;
    }
    if (openTargetProcessAction != nullptr && selectedAction == openTargetProcessAction)
    {
        // 使用弹菜单前冻结的目标 PID；创建时间传 0，表示按 PID 打开当前进程。
        ks::ui::RequestOpenProcessDetail(targetProcessId, 0U);
        return;
    }
    if (selectedAction == gotoRegistryAction && !registryJumpTarget.keyPath.isEmpty())
    {
        ks::ui::RequestFocusRegistryPath(registryJumpTarget.keyPath);
    }
}

unsigned long KernelCallbackMonitorWidget::selectedCategoryMask() const
{
    // selectedCategoryMask：
    // - 作用：返回勾选的采集类别掩码（KSWORD_ARK_CALLBACK_MONITOR_CATEGORY_* 组合）；
    // - 调用方式：startCapture 下发采集请求前调用；
    // - 返回：只保留六个已登记类别的位，未勾选任何类别时为 0。
    if (m_categoryEditor == nullptr)
    {
        return 0UL;
    }
    // knownBits：六个已登记类别的并集；原始值行已隐藏，这里再按已登记位收口一次。
    const quint64 knownBits = m_categoryEditor->knownMask();
    return static_cast<unsigned long>(m_categoryEditor->value() & knownBits);
}

void KernelCallbackMonitorWidget::startCapture()
{
    const unsigned long mask = selectedCategoryMask();
    if (mask == 0UL)
    {
        m_lastDisplayedError = QStringLiteral("请至少选择一个采集类别");
        updateStatusLabel();
        return;
    }
    if (m_captureRunning.load())
    {
        setPaused(false);
        return;
    }
    if (m_worker.joinable())
    {
        m_worker.join();
    }

    ksword::ark::DriverClient client;
    if (m_driverCaptureActive.load())
    {
        const ksword::ark::CallbackMonitorStatusResult cleanupStatus = client.controlCallbackMonitor(
            KSWORD_ARK_CALLBACK_MONITOR_ACTION_STOP,
            0UL);
        if (!cleanupStatus.io.ok)
        {
            m_lastDisplayedError = QString::fromStdString(cleanupStatus.io.message);
            updateActionState();
            updateStatusLabel();
            return;
        }
        m_driverCaptureActive.store(false);
        m_runtimeFlags.store(cleanupStatus.runtimeFlags);
        m_activeCategoryMask.store(cleanupStatus.categoryMask);
    }
    const ksword::ark::CallbackMonitorStatusResult status = client.controlCallbackMonitor(
        KSWORD_ARK_CALLBACK_MONITOR_ACTION_START,
        mask);
    if (!status.io.ok)
    {
        m_lastDisplayedError = status.unsupported
            ? QStringLiteral("当前驱动不支持内核回调监控，请更新驱动")
            : QString::fromStdString(status.io.message);
        updateStatusLabel();
        return;
    }

    m_workerStop.store(false);
    m_paused.store(false);
    m_cursorResetRequested.store(false);
    m_readerGeneration.fetch_add(1ULL);
    m_latestSequence.store(status.latestSequence);
    m_cursorResetValue.store(status.latestSequence);
    m_cursorResetRequested.store(true);
    m_r0DroppedCount.store(status.droppedCount);
    m_cursorLostCount.store(0ULL);
    m_r3DroppedCount.store(0ULL);
    m_runtimeFlags.store(status.runtimeFlags);
    m_activeCategoryMask.store(status.categoryMask);
    m_ringCapacity.store(status.ringCapacity);
    m_lastDisplayedError.clear();
    {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        m_pendingEvents.clear();
        m_workerError.clear();
        m_workerUnsupported = false;
    }
    m_eventModel->clearRows();
    m_driverCaptureActive.store(true);
    m_captureRunning.store(true);
    m_worker = std::thread(&KernelCallbackMonitorWidget::workerMain, this);
    updateActionState();
    updateStatusLabel();
}

void KernelCallbackMonitorWidget::stopCapture(const bool destroying)
{
    const bool wasRunning = m_captureRunning.exchange(false);
    m_workerStop.store(true);
    m_workerWake.notify_all();
    if (m_worker.joinable())
    {
        m_worker.join();
    }
    m_paused.store(false);
    if (wasRunning || m_driverCaptureActive.load())
    {
        ksword::ark::DriverClient client;
        const ksword::ark::CallbackMonitorStatusResult status = client.controlCallbackMonitor(
            KSWORD_ARK_CALLBACK_MONITOR_ACTION_STOP,
            0UL);
        if (!destroying && !status.io.ok)
        {
            m_lastDisplayedError = QString::fromStdString(status.io.message);
        }
        if (status.io.ok)
        {
            m_driverCaptureActive.store(false);
        }
        m_runtimeFlags.store(status.runtimeFlags);
        m_activeCategoryMask.store(status.categoryMask);
    }
    if (!destroying)
    {
        updateActionState();
        updateStatusLabel();
    }
}

void KernelCallbackMonitorWidget::setPaused(const bool paused)
{
    if (!m_captureRunning.load())
    {
        return;
    }
    m_paused.store(paused);
    updateActionState();
    updateStatusLabel();
}

void KernelCallbackMonitorWidget::clearLocalEvents()
{
    ksword::ark::DriverClient client;
    const auto status = client.queryCallbackMonitorStatus();
    const std::uint64_t latest = status.io.ok ? status.latestSequence : m_latestSequence.load();
    if (status.io.ok)
    {
        m_ringCapacity.store(status.ringCapacity);
    }
    m_readerGeneration.fetch_add(1ULL);
    m_cursorResetValue.store(latest);
    m_cursorResetRequested.store(true);
    {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        m_pendingEvents.clear();
    }
    m_eventModel->clearRows();
    m_cursorLostCount.store(0ULL);
    m_r3DroppedCount.store(0ULL);
    m_detailEdit->setDocument({});
    applyFilters();
    updateStatusLabel();
    m_workerWake.notify_all();
}

void KernelCallbackMonitorWidget::workerMain()
{
    ksword::ark::DriverClient client;
    const auto stopDriverAfterFailure = [this, &client](ksword::ark::DriverHandle* const existingHandle) {
        const ksword::ark::CallbackMonitorStatusResult stopStatus = existingHandle != nullptr
            ? client.controlCallbackMonitor(
                *existingHandle,
                KSWORD_ARK_CALLBACK_MONITOR_ACTION_STOP,
                0UL)
            : client.controlCallbackMonitor(
                KSWORD_ARK_CALLBACK_MONITOR_ACTION_STOP,
                0UL);
        if (stopStatus.io.ok)
        {
            m_driverCaptureActive.store(false);
            m_runtimeFlags.store(stopStatus.runtimeFlags);
            m_activeCategoryMask.store(stopStatus.categoryMask);
        }
        m_captureRunning.store(false);
        m_paused.store(false);
        m_workerStop.store(true);
    };

    ksword::ark::DriverHandle handle = client.open();
    if (!handle.isValid())
    {
        recordWorkerFailure("open KswordARK control device failed", false);
        stopDriverAfterFailure(nullptr);
        return;
    }

    std::uint64_t cursor = m_cursorResetValue.load();
    while (!m_workerStop.load())
    {
        if (m_cursorResetRequested.exchange(false))
        {
            cursor = m_cursorResetValue.load();
        }
        const std::uint64_t generation = m_readerGeneration.load();
        ksword::ark::CallbackMonitorReadResult readResult = client.readCallbackMonitor(
            handle,
            cursor,
            KSWORD_ARK_CALLBACK_MONITOR_MAX_READ_RECORDS);
        if (!readResult.io.ok)
        {
            recordWorkerFailure(readResult.io.message, readResult.unsupported);
            stopDriverAfterFailure(&handle);
            break;
        }
        if (generation != m_readerGeneration.load())
        {
            continue;
        }

        cursor = readResult.nextSequence;
        m_latestSequence.store(readResult.latestSequence);
        m_r0DroppedCount.store(readResult.droppedCount);
        m_cursorLostCount.fetch_add(readResult.lostBeforeFirst);
        m_runtimeFlags.store(readResult.runtimeFlags);
        m_activeCategoryMask.store(readResult.categoryMask);
        m_ringCapacity.store(readResult.ringCapacity);
        if (!readResult.records.empty())
        {
            std::lock_guard<std::mutex> lock(m_pendingMutex);
            for (auto& record : readResult.records)
            {
                m_pendingEvents.push_back(std::move(record));
            }
            const std::size_t limit = static_cast<std::size_t>(std::max(1000, m_pendingLimit.load()));
            while (m_pendingEvents.size() > limit)
            {
                m_pendingEvents.pop_front();
                m_r3DroppedCount.fetch_add(1ULL);
            }
        }

        if ((readResult.responseFlags & KSWORD_ARK_CALLBACK_MONITOR_READ_FLAG_MORE_AVAILABLE) == 0UL)
        {
            std::unique_lock<std::mutex> lock(m_pendingMutex);
            m_workerWake.wait_for(lock, std::chrono::milliseconds(80), [this]() {
                return m_workerStop.load();
            });
        }
    }
}

void KernelCallbackMonitorWidget::recordWorkerFailure(
    const std::string& message,
    const bool unsupported)
{
    std::lock_guard<std::mutex> lock(m_pendingMutex);
    m_workerError = message;
    m_workerUnsupported = unsupported;
}

void KernelCallbackMonitorWidget::flushPendingEvents()
{
    std::string workerError;
    bool workerUnsupported = false;
    {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        workerError = m_workerError;
        workerUnsupported = m_workerUnsupported;
        m_workerError.clear();
    }
    if (!workerError.empty())
    {
        m_lastDisplayedError = workerUnsupported
            ? QStringLiteral("当前驱动不支持内核回调监控，请更新驱动")
            : QString::fromStdString(workerError);
        updateActionState();
    }

    if (m_paused.load() ||
        ks::ui::IsTableUiCommitBlockedByContextMenu(QList<QTableView*>{ m_eventTable }))
    {
        updateStatusLabel();
        return;
    }

    std::vector<ksword::ark::CallbackMonitorEventRow> batch;
    {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        const std::size_t batchSize = std::min<std::size_t>(m_pendingEvents.size(), 1000U);
        batch.reserve(batchSize);
        for (std::size_t index = 0U; index < batchSize; ++index)
        {
            batch.push_back(std::move(m_pendingEvents.front()));
            m_pendingEvents.pop_front();
        }
    }
    if (!batch.empty())
    {
        const bool keepBottom = m_keepBottomCheck->isChecked() &&
            m_eventTable->verticalScrollBar()->value() >=
                m_eventTable->verticalScrollBar()->maximum() - 2;
        m_eventModel->appendRows(std::move(batch), m_maxRowsSpin->value());
        if (keepBottom)
        {
            m_eventTable->scrollToBottom();
        }
        applyFilters();
    }
    updateStatusLabel();
}

void KernelCallbackMonitorWidget::applyFilters()
{
    m_filterModel->setFilters(
        m_categoryFilterCombo->currentData().toUInt(),
        m_operationFilterEdit->text(),
        m_pidFilterEdit->text(),
        m_processFilterEdit->text(),
        m_pathFilterEdit->text(),
        m_resultFilterEdit->text(),
        m_regexCheck->isChecked());
    m_filterStatusLabel->setText(m_filterModel->invalidRegex()
        ? ks::i18n::sourceText(QStringLiteral("正则表达式无效"))
        : ks::i18n::sourceText(QStringLiteral("筛选结果：%1 / %2"))
            .arg(m_filterModel->rowCount())
            .arg(m_eventModel->rowCount()));
}

void KernelCallbackMonitorWidget::updateActionState()
{
    updateExportAction();
    const bool running = m_captureRunning.load();
    const bool paused = m_paused.load();
    m_startButton->setEnabled(!running || paused);
    m_stopButton->setEnabled(running || m_driverCaptureActive.load());
    m_pauseButton->setEnabled(running);
    m_pauseButton->setIcon(QIcon(paused
        ? QStringLiteral(":/Icon/process_start.svg")
        : QStringLiteral(":/Icon/process_pause.svg")));
    m_pauseButton->setToolTip(ks::i18n::sourceText(paused
        ? QStringLiteral("继续把后台事件提交到表格")
        : QStringLiteral("暂停事件入表，后台继续读取")));
    // 采集运行中不能改类别：整个类别编辑器置灰，停止后恢复。
    if (m_categoryEditor != nullptr)
    {
        m_categoryEditor->setEnabled(!running);
    }
}

void KernelCallbackMonitorWidget::updateStatusLabel()
{
    std::size_t pendingCount = 0U;
    {
        std::lock_guard<std::mutex> lock(m_pendingMutex);
        pendingCount = m_pendingEvents.size();
    }
    QString stateText = ks::i18n::sourceText(QStringLiteral("空闲"));
    if (m_captureRunning.load())
    {
        stateText = ks::i18n::sourceText(
            m_paused.load() ? QStringLiteral("暂停显示") : QStringLiteral("正在采集"));
    }
    if (!m_lastDisplayedError.isEmpty())
    {
        stateText = ks::i18n::sourceText(QStringLiteral("错误：%1"))
            .arg(ks::i18n::sourceText(m_lastDisplayedError));
    }
    m_statusLabel->setText(ks::i18n::sourceText(QStringLiteral(
        "● %1 | 类别 0x%2 | R0 容量 %3 | 最新 %4 | R0 丢弃 %5 | 游标丢失 %6 | R3 丢弃 %7 | 待提交 %8 | 行 %9 / %10"))
        .arg(stateText)
        .arg(m_activeCategoryMask.load(), 2, 16, QLatin1Char('0'))
        .arg(m_ringCapacity.load())
        .arg(m_latestSequence.load())
        .arg(m_r0DroppedCount.load())
        .arg(m_cursorLostCount.load())
        .arg(m_r3DroppedCount.load())
        .arg(pendingCount)
        .arg(m_filterModel->rowCount())
        .arg(m_eventModel->rowCount()));
}

void KernelCallbackMonitorWidget::updateDetailPanel()
{
    const QModelIndex currentIndex = m_eventTable->currentIndex();
    if (!currentIndex.isValid())
    {
        m_detailEdit->setDocument({});
        return;
    }
    const QModelIndex sourceIndex = m_filterModel->mapToSource(currentIndex);
    const auto* row = m_eventModel->rowAt(sourceIndex.row());
    if (row == nullptr)
    {
        m_detailEdit->setDocument({});
        return;
    }

    ks::ui::FieldDocument detailText;
    detailText.field(QStringLiteral("序号"), QStringLiteral("%1").arg(row->sequence));
    detailText.field(QStringLiteral("时间"), QStringLiteral("%1").arg(callbackTimeText(row->timeUtc100ns)));
    detailText.field(QStringLiteral("类别"), QStringLiteral("%1").arg(ks::i18n::sourceText(callbackCategoryText(row->category))));
    detailText.field(QStringLiteral("操作"), QStringLiteral("%1").arg(ks::i18n::sourceText(callbackOperationText(*row))));
    detailText.field(QStringLiteral("来源 PID/TID"), QStringLiteral("%1").arg(callbackPidTidText(*row)));
    detailText.field(QStringLiteral("目标 PID/TID"), QStringLiteral("%1").arg(callbackTargetText(*row)));
    detailText.field(QStringLiteral("父 PID"), QStringLiteral("%1").arg(row->parentProcessId));
    detailText.field(QStringLiteral("Session"), QStringLiteral("%1").arg(row->sessionId));
    detailText.field(QStringLiteral("结果"), QStringLiteral("%1").arg(callbackResultText(*row)));
    detailText.field(QStringLiteral("原始/最终访问"), QStringLiteral("0x%1 / 0x%2").arg(QStringLiteral("%1").arg(row->originalAccess, 8, 16, QLatin1Char('0'))).arg(QStringLiteral("%1").arg(row->desiredAccess, 8, 16, QLatin1Char('0'))));
    detailText.field(QStringLiteral("对象类型"), QStringLiteral("%1").arg(row->objectType));
    detailText.field(QStringLiteral("DetailCode"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(row->detailCode, 8, 16, QLatin1Char('0'))));
    detailText.field(QStringLiteral("地址/大小"), QStringLiteral("0x%1 / 0x%2").arg(QStringLiteral("%1").arg(row->address, 0, 16)).arg(QStringLiteral("%1").arg(row->regionSize, 0, 16)));
    detailText.field(QStringLiteral("进程"), QStringLiteral("%1").arg(QString::fromStdWString(row->processName)));
    detailText.field(QStringLiteral("路径"), QStringLiteral("%1").arg(QString::fromStdWString(row->path)));
    detailText.field(QStringLiteral("事件标志"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(row->flags, 8, 16, QLatin1Char('0'))));
    m_detailEdit->setDocument(detailText);
}

void KernelCallbackMonitorWidget::updateExportAction()
{
    if (!m_exportButton) return;
    const bool preparing = m_tableExport && m_tableExport->isPreparing();
    const bool busy = m_tableExport && m_tableExport->isBusy();
    m_exportButton->setEnabled(preparing || (!busy && true));
    auto& language = ks::i18n::LanguageManager::instance();
    m_exportButton->setText(preparing ? language.text(QStringLiteral("monitor.export.cancel_preparation"), QStringLiteral("取消导出准备"))
        : language.text(QStringLiteral("monitor.export.action"), QStringLiteral("导出")));
    m_exportButton->setToolTip(language.text(preparing ? QStringLiteral("monitor.export.preparing_hint") : busy ? QStringLiteral("monitor.export.in_progress") : QStringLiteral("monitor.export.ready_hint"),
        preparing ? QStringLiteral("正在准备完整导出；再次点击可取消准备。") : busy ? QStringLiteral("导出进行中") : QStringLiteral("导出当前结果范围")));
}

void KernelCallbackMonitorWidget::exportVisibleRows()
{
    const QPointer<KernelCallbackMonitorWidget> guard(this);
    if (m_tableExport) m_tableExport->reconcile();
    if (!guard) return;
    if (m_tableExport && m_tableExport->isPreparing()) { m_tableExport->cancelPreparation(); return; }
    if (m_tableExport && m_tableExport->isBusy()) return;
    if (!m_eventTable || !m_eventTable->model()) return;

    const QString path = QFileDialog::getSaveFileName(this, ks::i18n::sourceText(QStringLiteral("导出内核回调事件")), QStringLiteral("kernel-callback-events.csv"), ks::i18n::sourceText(QStringLiteral("CSV 文件 (*.csv);;所有文件 (*.*)")));
    if (!guard || path.trimmed().isEmpty() || (m_tableExport && m_tableExport->isBusy())) return;
    try {
    if (!m_tableExport)
    {
        m_tableExport = new ks::monitor::MonitorCanonicalExport(this);
        m_tableExport->setStateChangedCallback([guard]() { if (guard) guard->updateExportAction(); });
        // 导出进度行插在采集状态文字之后；准备阶段可停止，写入阶段只显示进度。
        if (m_statusLabel)
        {
            m_tableExport->setProgressStrip(ks::ui::InsertInlineProgressStripAfter(
                this, QStringLiteral("kernel_callback_export_progress"), m_statusLabel));
        }
    }
    applyFilters();
    if (!guard) return;
    const auto snapshot = ks::monitor::MakeCanonicalExportSnapshot(m_filterModel->freezeForExport(*m_eventModel));
    if (!guard) return;
    const bool started = m_tableExport->start(snapshot, QStringLiteral("monitor/kernel-callback/retained-proxy"), path, QString(),
        [guard](const ks::monitor::CanonicalExportOutcome& result) {
            if (!guard) return;
            if (result.kind == ks::monitor::CanonicalExportOutcomeKind::Canceled) return;
            auto& language = ks::i18n::LanguageManager::instance();
            const QString title = language.text(QStringLiteral("monitor.export.action"), QStringLiteral("导出"));
            if (result.kind == ks::monitor::CanonicalExportOutcomeKind::Empty) {
                QMessageBox::information(guard, title, QStringLiteral("当前没有可导出的事件。")); return;
            }
            if (result.kind != ks::monitor::CanonicalExportOutcomeKind::FileFinished) {
                QMessageBox::warning(guard, title, language.text(QStringLiteral("monitor.export.not_accepted"),
                    QStringLiteral("未开始写入文件，请重试导出。"))); return;
            }
            const auto& receipt = result.receipt;
            if (receipt.phase == ks::ui::CompleteExportPhase::OutcomeUnavailable) {
                QMessageBox::warning(guard, language.text(QStringLiteral("monitor.export.result_unconfirmed_title"), QStringLiteral("导出结果待确认")),
                    language.text(QStringLiteral("monitor.export.result_unconfirmed"), QStringLiteral("导出结果尚未确认，请核对目标文件：%1")).arg(receipt.outputPath)); return;
            }
            if (!receipt.succeeded()) QMessageBox::warning(guard, title,
                language.text(QStringLiteral("monitor.export.write_failed"), QStringLiteral("导出失败：%1")).arg(receipt.nativeError));

        }, ks::monitor::CanonicalExportFormat::QuotedCsv, false);
    if (!guard) return;
    if (!started) QMessageBox::information(this, ks::i18n::LanguageManager::instance().text(QStringLiteral("monitor.export.action"), QStringLiteral("导出")),
        ks::i18n::LanguageManager::instance().text(QStringLiteral("monitor.export.not_accepted"), QStringLiteral("未开始写入文件，请重试导出。")));
    } catch (...) {
        if (guard) QMessageBox::warning(guard, ks::i18n::sourceText(QStringLiteral("导出")),
            ks::i18n::LanguageManager::instance().text(QStringLiteral("monitor.export.not_accepted"), QStringLiteral("未开始写入文件，请重试导出。")));
    }
    if (guard) updateExportAction();
}
