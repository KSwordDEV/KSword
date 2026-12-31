#include "PrivilegeSnapshotPage.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "PrivilegeSnapshotModel.h"
#include "PrivilegeAccountPages.h"
#include "PrivilegeTokenPages.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/ValueTableSelection.h"
#include "../UI/TableRowFilterSupport.h"
#include "../theme.h"

#include <QAbstractTableModel>
#include <QApplication>
#include <QEvent>
#include <QShowEvent>
#include <QCheckBox>
#include <QClipboard>
#include <QDateTime>
#include <QFile>
#include <QFileDialog>
#include <QFutureWatcher>
#include <QGroupBox>
#include <QHeaderView>
#include <QElapsedTimer>
#include <QItemSelectionModel>
#include <QTimer>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPromise>
#include <QPushButton>
#include <QPointer>
#include <QRunnable>
#include <QSaveFile>
#include <QSpinBox>
#include <QThreadPool>
#include <QVBoxLayout>

#include <algorithm>
#include <atomic>
#include <climits>
#include <functional>
#include <tuple>
#include <memory>

#include <Windows.h>

namespace ks::privilege
{
    namespace
    {
        QString snapshotText(const QString& source) { return ks::i18n::sourceText(source); }

        // capture 作用：在后台线程采集账号策略与（可选）进程令牌，组装成一份快照文档。
        // 调用方式：只在 worker 中调用；translator 为提交前冻结的翻译快照。
        // 传入：stage 为本次操作的共享阶段序号，读取令牌前写入 tokenStage，UI 线程按 100ms 轮询显示；
        //       tokenStage 为“读取进程令牌”阶段的序号，includeToken 为 false 时不会使用。
        // 传出：快照 JSON 文档（尚未校验）。
        QJsonObject capture(DWORD pid, bool includeToken, const ks::i18n::SourceTextSnapshot& translator,
            std::atomic<int>& stage, int tokenStage)
        {
            wchar_t computer[MAX_COMPUTERNAME_LENGTH + 1]{};
            DWORD length = MAX_COMPUTERNAME_LENGTH + 1;
            const bool knownComputer = GetComputerNameW(computer, &length) != FALSE;
            const DWORD computerError = knownComputer ? ERROR_SUCCESS : GetLastError();
            QJsonObject policy = captureAccountPolicySnapshot(&translator);
            if (!knownComputer)
            {
                QJsonArray errors = policy.value(QStringLiteral("errors")).toArray();
                errors.append(QStringLiteral("GetComputerNameW: %1").arg(computerError));
                policy.insert(QStringLiteral("errors"), errors);
            }
            QJsonObject token{{QStringLiteral("entries"), QJsonArray{}}, {QStringLiteral("errors"), QJsonArray{}}};
            if (includeToken)
            {
                // 账号策略已读完：切到“读取进程令牌”阶段，再读取所选进程的令牌字段。
                stage.store(tokenStage);
                token = captureTokenSnapshot(pid);
            }
            return QJsonObject{
                {QStringLiteral("schema"), QStringLiteral("ksword.permission.snapshot")},
                {QStringLiteral("version"), 1},
                {QStringLiteral("computer"), knownComputer ? QString::fromWCharArray(computer) : QStringLiteral("unknown")},
                {QStringLiteral("capturedUtc"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs)},
                {QStringLiteral("tokenIncluded"), includeToken},
                {QStringLiteral("policy"), policy}, {QStringLiteral("token"), token}};
        }

        using Prepared = std::shared_ptr<const PreparedPermissionSnapshot>;
        using Differences = std::shared_ptr<const QVector<SnapshotDifference>>;

        template<typename... Values>
        void retireValues(Values... values)
        {
            // Destruction of a previous 200k-entry snapshot/index belongs off the GUI thread too.
            auto retired = std::make_tuple(std::move(values)...);
            QThreadPool::globalInstance()->start(QRunnable::create([retired = std::move(retired)] {}));
        }

        QString kindSource(SnapshotDifference::Kind kind)
        {
            switch (kind)
            {
            case SnapshotDifference::Kind::Added: return QStringLiteral("新增");
            case SnapshotDifference::Kind::Removed: return QStringLiteral("移除");
            case SnapshotDifference::Kind::Modified: return QStringLiteral("修改");
            case SnapshotDifference::Kind::Enabled: return QStringLiteral("启用");
            case SnapshotDifference::Kind::Disabled: return QStringLiteral("禁用");
            case SnapshotDifference::Kind::Uncertain: return QStringLiteral("无法确认");
            }
            return {};
        }

        struct DifferenceProjection
        {
            Differences source;
            QVector<int> rows;
            int currentRow = -1;
            ks::ui::ValueTableSelection::Keys keys, allKeys;
            ks::ui::ValueTableSelection::Selected selected;
            QVector<ks::ui::ValueTableSelection::Range> selectedRanges;
        };
        using Projection = std::shared_ptr<const DifferenceProjection>;

        Projection projectDifferences(const Differences& source, const QString& query,
            const QStringList& kinds, const QString& currentKey, const ks::ui::ValueTableSelection& selection,
            int sortColumn, Qt::SortOrder sortOrder, const std::function<bool()>& cancelled)
        {
            auto projection = std::make_shared<DifferenceProjection>();
            projection->source = source;
            projection->selected = selection.resolve(cancelled);
            if (!projection->selected) return {};
            auto keys = std::make_shared<QVector<QString>>();
            auto allKeys = std::make_shared<QVector<QString>>();
            if (source) for (int row = 0; row < source->size(); ++row)
            {
                if ((row & 127) == 0 && cancelled()) return {};
                const auto& change = (*source)[row];
                allKeys->push_back(change.key);
                if (query.isEmpty() || kinds.value(static_cast<int>(change.kind)).contains(query, Qt::CaseInsensitive)
                    || change.key.contains(query, Qt::CaseInsensitive) || change.before.contains(query, Qt::CaseInsensitive)
                    || change.after.contains(query, Qt::CaseInsensitive)) projection->rows.push_back(row);
            }
            if (source && sortColumn >= 0 && sortColumn < 4)
            {
                const auto text = [&source, &kinds, sortColumn](int row) -> QString {
                    const auto& value = (*source)[row];
                    switch (sortColumn)
                    {
                    case 0: return kinds.value(static_cast<int>(value.kind));
                    case 1: return value.key;
                    case 2: return value.before;
                    default: return value.after;
                    }
                };
                std::stable_sort(projection->rows.begin(), projection->rows.end(), [&text, sortOrder](int left, int right) {
                    const int result = QString::localeAwareCompare(text(left), text(right));
                    return sortOrder == Qt::AscendingOrder ? result < 0 : result > 0;
                });
            }
            if (cancelled()) return {};
            for (int row = 0; row < projection->rows.size(); ++row)
            {
                if ((row & 127) == 0 && cancelled()) return {};
                const auto& change = (*source)[projection->rows[row]];
                if (change.key == currentKey) projection->currentRow = row;
                if (projection->selected->contains(change.key))
                {
                    auto& ranges = projection->selectedRanges;
                    if (!ranges.isEmpty() && ranges.last().last + 1 == row) ranges.last().last = row;
                    else ranges.push_back({row, row});
                }
                keys->push_back(change.key);
            }
            projection->keys = std::move(keys);
            projection->allKeys = std::move(allKeys);
            return projection;
        }

        class DifferenceModel final : public QAbstractTableModel
        {
        public:
            explicit DifferenceModel(QObject* parent) : QAbstractTableModel(parent) {}
            std::function<void(int, Qt::SortOrder)> sortRequested;
            void sort(int column, Qt::SortOrder order = Qt::AscendingOrder) override
            { if (sortRequested) { const auto callback = sortRequested; callback(column, order); } }
            ~DifferenceModel() override { retireValues(std::move(m_projection)); }
            void setProjection(Projection projection)
            {
                const QPointer<DifferenceModel> alive(this);
                beginResetModel();
                if (!alive) { retireValues(std::move(projection)); return; }
                auto retired = std::move(m_projection);
                m_projection = std::move(projection);
                endResetModel();
                // endResetModel may synchronously close the owning page/model.
                retireValues(std::move(retired));
            }
            int rowCount(const QModelIndex& parent = {}) const override
            { return parent.isValid() || !m_projection ? 0 : static_cast<int>(m_projection->rows.size()); }
            int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : 4; }
            const SnapshotDifference* rowAt(int row) const
            {
                if (!m_projection || row < 0 || row >= m_projection->rows.size()) return nullptr;
                return &(*m_projection->source)[m_projection->rows[row]];
            }
            QVariant data(const QModelIndex& index, int role) const override
            {
                const auto* row = rowAt(index.row());
                if (!index.isValid() || !row || index.column() < 0 || index.column() >= 4
                    || (role != Qt::DisplayRole && role != Qt::ToolTipRole)) return {};
                switch (index.column())
                {
                case 0: return snapshotText(kindSource(row->kind));
                case 1: return row->key;
                case 2: return row->before;
                case 3: return row->after;
                }
                return {};
            }
            QVariant headerData(int section, Qt::Orientation orientation, int role) const override
            {
                if (orientation != Qt::Horizontal || role != Qt::DisplayRole) return {};
                const QStringList headers{QStringLiteral("变化"), QStringLiteral("条目"), QStringLiteral("原值"), QStringLiteral("现值")};
                return section >= 0 && section < headers.size() ? snapshotText(headers[section]) : QVariant{};
            }
            void languageChanged() { emit headerDataChanged(Qt::Horizontal, 0, 3); }
        private:
            Projection m_projection;
        };

        // loadPreparedSnapshot 作用：在后台线程读取并解析快照文件，再校验整理成可比较的快照。
        // 传入：path 为快照文件路径；error 接收失败原因源文；
        //       stage 为本次操作的共享阶段序号，文件解析完成后写入 prepareStage。
        // 传出：整理后的快照；读取、解析或校验失败时返回空指针。
        Prepared loadPreparedSnapshot(const QString& path, QString* error, std::atomic<int>& stage, int prepareStage)
        {
            QFile file(path);
            constexpr qint64 maximumBytes = 64 * 1024 * 1024;
            if (!file.open(QIODevice::ReadOnly) || file.size() > maximumBytes)
            { *error = QStringLiteral("快照无法读取或超过 64 MiB。"); return {}; }
            const auto bytes = file.read(maximumBytes + 1);
            if (bytes.size() > maximumBytes || file.error() != QFileDevice::NoError)
            { *error = QStringLiteral("快照无法读取或超过 64 MiB。"); return {}; }
            QJsonParseError parseError;
            const auto document = QJsonDocument::fromJson(bytes, &parseError);
            if (parseError.error != QJsonParseError::NoError || !document.isObject())
            { *error = QStringLiteral("快照 JSON 格式无效。"); return {}; }
            // 文件已读取并解析：切到“整理并对比”阶段，校验与对比都在这一阶段完成。
            stage.store(prepareStage);
            return preparePermissionSnapshot(document.object(), error);
        }

        struct SnapshotResult
        {
            Prepared baseline, current;
            Differences differences;
            QString error, diagnostics;
            bool accepted = false;
        };
        using OperationResult = std::shared_ptr<const SnapshotResult>;

        OperationResult prepareSnapshotResult(const std::function<Prepared(QString*)>& producer, bool baseline,
            const Prepared& oldBaseline, const Prepared& oldCurrent)
        {
            auto result = std::make_shared<SnapshotResult>();
            try
            {
                auto prepared = producer(&result->error);
                if (prepared)
                {
                    result->accepted = true;
                    result->baseline = baseline ? std::move(prepared) : oldBaseline;
                    result->current = baseline ? oldCurrent : std::move(prepared);
                    auto changes = std::make_shared<QVector<SnapshotDifference>>();
                    if (result->baseline && result->current)
                        *changes = comparePreparedPermissionSnapshots(*result->baseline, *result->current, &result->error);
                    result->differences = std::move(changes);
                    QStringList diagnostics;
                    if (result->baseline) diagnostics += result->baseline->diagnostics();
                    if (result->current) diagnostics += result->current->diagnostics();
                    diagnostics.removeDuplicates();
                    result->diagnostics = diagnostics.join(QLatin1Char('\n'));
                }
            }
            catch (const std::exception& exception)
            { result->error = QStringLiteral("权限快照采集失败：%1").arg(QString::fromUtf8(exception.what())); }
            catch (...) { result->error = QStringLiteral("快照 JSON 格式无效。"); }
            return result;
        }

        QString savePreparedSnapshot(const Prepared& frozen, const QString& path)
        {
            QString error;
            try
            {
                const auto bytes = QJsonDocument(frozen->document()).toJson(QJsonDocument::Indented);
                QSaveFile file(path);
                if (!file.open(QIODevice::WriteOnly) || file.write(bytes) != bytes.size() || !file.commit())
                    error = file.errorString();
            }
            catch (const std::exception& exception) { error = QString::fromUtf8(exception.what()); }
            catch (...) { error = QStringLiteral("快照 JSON 格式无效。"); }
            return error;
        }

        class DifferenceTable final : public ks::ui::TableActionTableView
        {
        public:
            using TableActionTableView::TableActionTableView;
            std::function<void()> clearRequested, beforeSelectAll, afterSelectAll;
            void selectAll() override
            {
                if (beforeSelectAll) beforeSelectAll();
                TableActionTableView::selectAll();
                if (afterSelectAll) afterSelectAll();
            }
        protected:
            QItemSelectionModel::SelectionFlags selectionCommand(const QModelIndex& index, const QEvent* event = nullptr) const override
            {
                const auto command = TableActionTableView::selectionCommand(index, event);
                if (command.testFlag(QItemSelectionModel::Clear) && clearRequested) clearRequested();
                return command;
            }
        };

        class SnapshotPage final : public QWidget
        {
        public:
            explicit SnapshotPage(QWidget* parent) : QWidget(parent)
            {
                setObjectName(QStringLiteral("privilege_snapshot_page"));
                auto* layout = new QVBoxLayout(this);
                // scopeSection / scopeForm：“采集范围”分区；令牌开关一行，PID 只在包含令牌时显示。
                auto* scopeSection = new QGroupBox(snapshotText(QStringLiteral("采集范围")), this);
                auto* scopeLayout = new QVBoxLayout(scopeSection);
                ks::ui::StyleParameterSection(scopeSection);
                ks::ui::SetParameterSectionDescription(scopeSection,
                    QStringLiteral("账号、组与权限分配每次都会采集，进程令牌可选"));
                auto* scopeForm = new ks::ui::ParameterForm(scopeSection);
                scopeLayout->addWidget(scopeForm);
                m_includeToken = new QCheckBox(snapshotText(QStringLiteral("包含所选进程令牌")), scopeForm);
                m_includeToken->setChecked(true);
                // 快照 PID：十进制整数，范围与默认值沿用原输入框（1 ~ INT_MAX，默认当前进程）。
                m_pid = new ks::ui::NumericValueEdit(scopeForm, 10);
                ks::ui::StyleStandaloneInput(m_pid);
                m_pid->setRange(1, static_cast<quint64>(INT_MAX));
                m_pid->setValue(static_cast<quint64>(GetCurrentProcessId()));
                scopeForm->addWideField(m_includeToken,
                    QStringLiteral("同时读取该进程的令牌字段，用于对比令牌变化"));
                m_pidRow = scopeForm->addField(QStringLiteral("PID"), m_pid,
                    QStringLiteral("要读取令牌的进程 ID，十进制"));
                connect(m_includeToken, &QCheckBox::toggled, this, [this](const bool checked) {
                    // 不包含令牌时 PID 不参与采集，整行隐藏。
                    m_pidRow->setVisible(checked);
                });
                layout->addWidget(scopeSection);
                auto* toolbar = new QHBoxLayout;
                // baselineButton：“采集设为基线”按钮，供逐页引导定位。
                QPushButton* const baselineButton =
                    addButton(toolbar, snapshotText(QStringLiteral("采集设为基线")), [this] { startCapture(true); });
                // 逐页引导目标：采集设为基线按钮
                baselineButton->setProperty("ks_tour_target", QStringLiteral("ks_privilege_snapshot_baseline"));
                addButton(toolbar, snapshotText(QStringLiteral("采集当前并对比")), [this] { startCapture(false); });
                addButton(toolbar, snapshotText(QStringLiteral("加载基线")), [this] { load(true); });
                addButton(toolbar, snapshotText(QStringLiteral("加载当前")), [this] { load(false); });
                toolbar->addStretch();
                ks::ui::NormalizeToolbarRow(toolbar);
                layout->addLayout(toolbar);
                auto* saveBar = new QHBoxLayout;
                addButton(saveBar, snapshotText(QStringLiteral("保存基线")), [this] { save(m_baseline); });
                addButton(saveBar, snapshotText(QStringLiteral("保存当前")), [this] { save(m_current); });
                addButton(saveBar, snapshotText(QStringLiteral("复制当前差异")), [this] { copyCurrentRow(); });
                m_search = new QLineEdit(this);
                m_search->setPlaceholderText(snapshotText(QStringLiteral("筛选条目、原值或现值")));
                ks::ui::StyleSearchField(m_search);
                saveBar->addWidget(m_search, 1);
                ks::ui::NormalizeToolbarRow(saveBar);
                layout->addLayout(saveBar);
                auto* explanation = new QLabel(snapshotText(QStringLiteral("手动采集账号状态、组成员、直接权限分配与令牌字段。采集不完整时，缺失条目标为无法确认；快照仅用于比较。")), this);
                explanation->setWordWrap(true);
                layout->addWidget(explanation);
                m_status = new QLabel(snapshotText(QStringLiteral("尚未设置基线。")), this);
                m_status->setWordWrap(true);
                layout->addWidget(m_status);
                // 进度行：紧跟状态文字，采集、加载或保存超过约 400ms 才显示阶段与用时；
                // 系统查询开始后无法中途停止，因此不提供取消按钮；默认隐藏不占位。
                m_progressStrip = new ks::ui::InlineProgressStrip(this);
                layout->addWidget(m_progressStrip);
                // 阶段轮询：只在采集或加载运行期间启动，读取 worker 写入的阶段序号刷新进度行。
                m_progressTimer = new QTimer(this);
                m_progressTimer->setInterval(100);
                connect(m_progressTimer, &QTimer::timeout, this, [this] {
                    refreshOperationStage();
                });
                m_table = new DifferenceTable(this);
                // 逐页引导目标：基线差异列表
                m_table->setProperty("ks_tour_target", QStringLiteral("ks_privilege_snapshot_table"));
                m_model = new DifferenceModel(m_table);
                m_table->setModel(m_model);
                ks::i18n::LanguageManager::instance().setRuntimeTranslationManaged(m_table);
                ks::ui::SetTableRowFilterBusinessOwnership(m_table, ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
                m_table->beforeSelectAll = [this] {
                    if (m_applyingProjection || !m_allKeys || m_allKeys->isEmpty()) return;
                    flushSelectionClear();
                    retireValues(std::move(m_selection));
                    m_selection = {};
                    m_selection.append(m_allKeys, {{0, static_cast<int>(m_allKeys->size()) - 1}}, {});
                    m_bulkSelecting = true;
                    m_applyingProjection = true;
                };
                m_table->afterSelectAll = [this] {
                    if (m_bulkSelecting) { m_bulkSelecting = false; m_applyingProjection = false; }
                };
                m_table->clearRequested = [this] {
                    if (m_applyingProjection) return;
                    m_clearSelectionPending = true;
                    QTimer::singleShot(0, this, [this] { flushSelectionClear(); });
                };
                // 页面已有完整基线/当前比较和保存功能，不再叠加通用快照操作栏。
                ks::ui::SetTableActionBarMode(m_table, ks::ui::TableActionBarMode::None);
                m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
                m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
                m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
                m_table->horizontalHeader()->setStretchLastSection(true);
                m_model->sortRequested = [this](int column, Qt::SortOrder order) {
                    if (column < -1 || column >= 4 || (m_sortColumn == column && m_sortOrder == order)) return;
                    m_sortColumn = column;
                    m_sortOrder = order;
                    requestFilter();
                };
                // Keep initial canonical order, then let native header clicks request worker projections.
                m_table->horizontalHeader()->setSortIndicator(-1, Qt::AscendingOrder);
                m_table->setSortingEnabled(true);
                layout->addWidget(m_table, 1);
                connect(m_search, &QLineEdit::textChanged, this, [this] { requestFilter(); });
                connect(m_table->selectionModel(), &QItemSelectionModel::currentChanged, this,
                    [this](const QModelIndex& current) {
                        if (!m_applyingProjection)
                            if (const auto* row = m_model->rowAt(current.row())) { m_currentKey = row->key; m_currentColumn = current.column(); }
                    });
                connect(m_table->selectionModel(), &QItemSelectionModel::selectionChanged, this,
                    [this](const QItemSelection& selected, const QItemSelection& deselected) {
                        if (m_applyingProjection) return;
                        if (m_clearSelectionPending) { flushSelectionClear(); return; }
                        m_selection.append(m_projectedKeys, selectionRanges(selected), selectionRanges(deselected));
                    });
            }

            ~SnapshotPage() override
            {
                // 页面销毁：先停掉阶段轮询并收起进度行，之后不再读取 worker 写入的阶段值。
                finishOperationProgress();
                ++*m_filterRevision;
                if (m_operationWatcher)
                {
                    disconnect(m_operationWatcher, nullptr, this, nullptr);
                    if (m_operationWatcher->isFinished() && m_operationWatcher->future().resultCount())
                        retireValues(m_operationWatcher->result());
                    m_operationWatcher->setFuture({});
                }
                if (m_filterWatcher)
                {
                    disconnect(m_filterWatcher, nullptr, this, nullptr);
                    if (m_filterWatcher->isFinished() && m_filterWatcher->future().resultCount())
                        retireValues(m_filterWatcher->result());
                    m_filterWatcher->setFuture({});
                }
                retireValues(std::move(m_baseline), std::move(m_current), std::move(m_differences), std::move(m_selection), std::move(m_projectedKeys), std::move(m_allKeys));
            }

        protected:
            void showEvent(QShowEvent* event) override
            {
                const QPointer<SnapshotPage> alive(this);
                QWidget::showEvent(event);
                if (alive && m_filterDirty) launchFilter();
            }
            void changeEvent(QEvent* event) override
            {
                const QPointer<SnapshotPage> changeOwner(this);
                QWidget::changeEvent(event);
                if (!changeOwner) return;
                if (event->type() == QEvent::LanguageChange)
                {
                    const QPointer<SnapshotPage> alive(this);
                    m_model->languageChanged();
                    if (!alive) return;
                    if (!m_busy) updateSummary();
                    if (alive) requestFilter();
                }
            }

        private:
            // addButton：
            // - 作用：创建工具行按钮，登记到 m_buttons（忙碌时统一禁用）并连接点击回调；
            // - 传入 bar：按钮所在工具行；text：按钮文字；callback：点击时执行的回调；
            // - 传出：新建的按钮（归本页所有），调用方可按需设置引导目标名，不需要时忽略返回值。
            template<typename Callback>
            QPushButton* addButton(QHBoxLayout* bar, const QString& text, Callback callback)
            {
                auto* button = new QPushButton(text, this);
                button->setStyleSheet(KswordTheme::ThemedButtonStyle());
                bar->addWidget(button);
                m_buttons.push_back(button);
                connect(button, &QPushButton::clicked, this, callback);
                return button;
            }

            bool setBusy(bool busy)
            {
                const QPointer<SnapshotPage> alive(this);
                m_busy = busy;
                for (auto* button : m_buttons)
                {
                    button->setEnabled(!busy);
                    if (!alive) return false;
                    if (m_busy != busy) return true; // a newer operation owns enabled state
                }
                m_pid->setEnabled(!busy);
                if (!alive) return false;
                if (m_busy != busy) return true;
                m_includeToken->setEnabled(!busy);
                return !alive.isNull();
            }

            void startCapture(bool baseline)
            {
                if (m_busy) return;
                const bool includeToken = m_includeToken->isChecked();
                // pidValid / pidValue：PID 输入框是否为范围内的十进制整数及其数值；只有包含令牌时才要求合法。
                bool pidValid = false;
                const quint64 pidValue = m_pid->value(&pidValid);
                if (includeToken && !pidValid)
                {
                    m_status->setText(snapshotText(QStringLiteral("请输入有效的非零 PID。")));
                    return;
                }
                // 不包含令牌时 PID 不参与采集；输入不合法时沿用当前进程 PID，保持原有“始终有一个 PID”的约定。
                const DWORD pid = pidValid ? static_cast<DWORD>(pidValue) : GetCurrentProcessId();
                const auto translator = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
                const QPointer<SnapshotPage> alive(this);
                m_status->setText(snapshotText(QStringLiteral("正在采集权限快照…")));
                if (!alive) return;
                // stageSources：本次采集的阶段源文；令牌只在勾选时读取，最后一段负责整理与对比。
                QStringList stageSources{QStringLiteral("正在读取账号与权限分配")};
                if (includeToken)
                {
                    stageSources.push_back(QStringLiteral("正在读取进程令牌"));
                }
                stageSources.push_back(QStringLiteral("正在整理并对比快照"));
                // tokenStage/prepareStage：令牌阶段与整理阶段的序号，由 worker 按顺序写入共享阶段值。
                const int tokenStage = includeToken ? 1 : 0;
                const int prepareStage = static_cast<int>(stageSources.size()) - 1;
                // stage：worker 写、UI 线程读的阶段序号，只含一个整数，不引用页面对象。
                const auto stage = std::make_shared<std::atomic<int>>(0);
                startSnapshotOperation([pid, includeToken, translator, stage, tokenStage, prepareStage](QString* error) {
                    const QJsonObject document = capture(pid, includeToken, translator, *stage, tokenStage);
                    // 采集完成：切到“整理并对比”阶段，校验与对比都在这一阶段完成。
                    stage->store(prepareStage);
                    return preparePermissionSnapshot(document, error);
                }, baseline, stageSources, stage);
            }

            // startSnapshotOperation 作用：在线程池执行采集或加载，结果回到 UI 线程后替换基线或当前快照。
            // 传入：producer 为后台生产快照的函数；baseline 表示结果写入基线还是当前；
            //       stageSources 为各阶段中文源文（下标即阶段序号）；stage 为 worker 写入的共享阶段序号。
            void startSnapshotOperation(std::function<Prepared(QString*)> producer, bool baseline,
                const QStringList& stageSources, const std::shared_ptr<std::atomic<int>>& stage)
            {
                if (!setBusy(true)) return;
                // 进度行：记下本次阶段列表与共享阶段值，立即准备第一阶段，并开始按 100ms 轮询。
                m_operationStageSources = stageSources;
                m_operationStage = stage;
                m_shownOperationStage = -1;
                m_progressStrip->start(stageSources.value(0), 0);
                refreshOperationStage();
                m_progressTimer->start();
                const auto oldBaseline = m_baseline, oldCurrent = m_current;
                auto promise = std::make_shared<QPromise<OperationResult>>();
                promise->start();
                auto* watcher = new QFutureWatcher<OperationResult>(this);
                m_operationWatcher = watcher;
                connect(watcher, &QFutureWatcher<OperationResult>::finished, this, [this, watcher] {
                    disconnect(watcher, nullptr, this, nullptr);
                    auto result = watcher->result();
                    watcher->setFuture({});
                    watcher->deleteLater();
                    m_operationWatcher = nullptr;
                    // 后台已结束（成功或失败）：停止阶段轮询并收起进度行，状态文字随后照常更新。
                    finishOperationProgress();
                    const QPointer<SnapshotPage> completionOwner(this);
                    if (result->accepted)
                    {
                        retireValues(std::move(m_baseline), std::move(m_current), std::move(m_differences), std::move(m_selection), std::move(m_projectedKeys), std::move(m_allKeys));
                        m_baseline = result->baseline;
                        m_current = result->current;
                        m_differences = result->differences;
                        m_comparisonError = result->error;
                        m_diagnostics = result->diagnostics;
                        m_selection = {};
                        m_projectedKeys.reset();
                        m_allKeys.reset();
                        m_currentKey.clear();
                        const QPointer<SnapshotPage> alive(this);
                        const quint64 resetRevision = ++*m_filterRevision;
                        m_restoreRevision = resetRevision;
                        m_applyingProjection = true;
                        // A nested event loop can complete another operation inside reset signals.
                        // Keep canonical acceptance, but serialize all model publications.
                        if (!m_modelPublishing)
                        {
                            m_modelPublishing = true;
                            m_model->setProjection({});
                            if (!alive) { retireValues(std::move(result)); return; }
                            m_modelPublishing = false;
                        }
                        if (m_restoreRevision == resetRevision) m_applyingProjection = false;
                        updateSummary();
                        if (alive) requestFilter();
                    }
                    else m_status->setText(snapshotText(result->error));
                    retireValues(std::move(result));
                    if (completionOwner) setBusy(false);
                });
                watcher->setFuture(promise->future());
                QThreadPool::globalInstance()->start(QRunnable::create([promise, producer = std::move(producer), oldBaseline, oldCurrent, baseline] {
                    promise->addResult(prepareSnapshotResult(producer, baseline, oldBaseline, oldCurrent));
                    promise->finish();
                }));
            }

            void updateSummary()
            {
                QString status;
                if (!m_comparisonError.isEmpty()) status = snapshotText(m_comparisonError);
                else if (!m_baseline) status = snapshotText(QStringLiteral("尚未设置基线。"));
                else if (!m_current) status = snapshotText(QStringLiteral("基线已设置，请采集或加载当前快照。"));
                else status = snapshotText(QStringLiteral("共 %1 项差异。基线：%2；当前：%3"))
                    .arg(m_differences ? m_differences->size() : 0)
                    .arg(m_baseline->document().value(QStringLiteral("capturedUtc")).toString())
                    .arg(m_current->document().value(QStringLiteral("capturedUtc")).toString());
                if (!m_diagnostics.isEmpty() && m_comparisonError.isEmpty()) status += QLatin1Char('\n') + m_diagnostics;
                m_status->setText(status);
            }

            void requestFilter()
            {
                flushSelectionClear();
                ++*m_filterRevision;
                m_filterDirty = true;
                const QPointer<SnapshotPage> alive(this);
                m_table->setEnabled(false);
                if (alive && isVisible()) launchFilter();
            }

            void launchFilter()
            {
                if (m_filterRunning || m_modelPublishing || !m_filterDirty || !isVisible()) return;
                m_filterRunning = true;
                m_filterDirty = false;
                const auto revision = m_filterRevision->load();
                const auto ticket = m_filterRevision;
                const auto source = m_differences;
                const auto query = m_search->text();
                const auto currentKey = m_currentKey;
                const auto selection = m_selection;
                const int sortColumn = m_sortColumn;
                const auto sortOrder = m_sortOrder;
                QStringList kinds;
                for (int kind = 0; kind < 6; ++kind)
                    kinds.push_back(snapshotText(kindSource(static_cast<SnapshotDifference::Kind>(kind))));
                auto promise = std::make_shared<QPromise<Projection>>();
                promise->start();
                auto* watcher = new QFutureWatcher<Projection>(this);
                m_filterWatcher = watcher;
                connect(watcher, &QFutureWatcher<Projection>::finished, this, [this, watcher, revision] {
                    disconnect(watcher, nullptr, this, nullptr);
                    auto projection = watcher->result();
                    watcher->setFuture({});
                    watcher->deleteLater();
                    m_filterWatcher = nullptr;
                    m_filterRunning = false;
                    if (revision == m_filterRevision->load() && projection)
                    {
                        if (isVisible() && !m_modelPublishing)
                        {
                            m_restoreRevision = revision;
                            m_applyingProjection = true;
                            retireValues(std::move(m_selection), std::move(m_projectedKeys), std::move(m_allKeys));
                            m_selection = {};
                            m_selection.setResolved(projection->selected);
                            m_projectedKeys = projection->keys;
                            m_allKeys = projection->allKeys;
                            const QPointer<SnapshotPage> alive(this);
                            m_modelPublishing = true;
                            m_model->setProjection(projection);
                            if (!alive) { retireValues(std::move(projection)); return; }
                            m_modelPublishing = false;
                            if (revision != m_filterRevision->load() || m_restoreRevision != revision)
                            {
                                if (m_restoreRevision == revision) m_applyingProjection = false;
                                retireValues(std::move(projection));
                                if (m_filterDirty && isVisible()) launchFilter();
                                return;
                            }
                            if (projection->currentRow >= 0)
                                m_table->selectionModel()->setCurrentIndex(m_model->index(projection->currentRow, m_currentColumn), QItemSelectionModel::NoUpdate);
                            if (!alive) { retireValues(std::move(projection)); return; }
                            if (revision == m_filterRevision->load() && m_restoreRevision == revision)
                                restoreSelection(projection, revision, 0);
                            else if (m_restoreRevision == revision) m_applyingProjection = false;
                            if (!alive) { retireValues(std::move(projection)); return; }
                        }
                        else m_filterDirty = true;
                    }
                    retireValues(std::move(projection));
                    if (m_filterDirty && isVisible()) launchFilter();
                });
                watcher->setFuture(promise->future());
                QThreadPool::globalInstance()->start(QRunnable::create([promise, source, query, kinds, revision, ticket, currentKey, selection, sortColumn, sortOrder] {
                    promise->addResult(projectDifferences(source, query, kinds, currentKey, selection, sortColumn, sortOrder,
                        [ticket, revision] { return ticket->load() != revision; }));
                    promise->finish();
                }));
            }

            static QVector<ks::ui::ValueTableSelection::Range> selectionRanges(const QItemSelection& selection)
            {
                QVector<ks::ui::ValueTableSelection::Range> ranges;
                for (const auto& range : selection) ranges.push_back({range.top(), range.bottom()});
                return ranges;
            }

            void flushSelectionClear()
            {
                if (!m_clearSelectionPending || m_applyingProjection) return;
                m_clearSelectionPending = false;
                retireValues(std::move(m_selection));
                m_selection = {};
                m_selection.append(m_projectedKeys, selectionRanges(m_table->selectionModel()->selection()), {});
            }

            void restoreSelection(Projection projection, quint64 revision, qsizetype position)
            {
                if (revision != m_filterRevision->load())
                { if (m_restoreRevision == revision) m_applyingProjection = false; return; }
                if (!isVisible())
                {
                    m_applyingProjection = false;
                    ++*m_filterRevision;
                    m_filterDirty = true;
                    return;
                }
                QElapsedTimer budget;
                budget.start();
                QItemSelection selection;
                int work = 0;
                while (position < projection->selectedRanges.size() && work++ < 128 && budget.elapsed() < 4)
                {
                    const auto range = projection->selectedRanges[position++];
                    selection.select(m_model->index(range.first, 0), m_model->index(range.last, 3));
                }
                const QPointer<SnapshotPage> alive(this);
                if (!selection.isEmpty()) m_table->selectionModel()->select(selection, QItemSelectionModel::Select);
                if (!alive) { retireValues(std::move(projection)); return; }
                if (revision != m_filterRevision->load() || m_restoreRevision != revision)
                { if (m_restoreRevision == revision) m_applyingProjection = false; return; }
                if (position < projection->selectedRanges.size())
                    QTimer::singleShot(0, this, [this, projection, revision, position] { restoreSelection(projection, revision, position); });
                else { m_applyingProjection = false; m_table->setEnabled(true); }
            }

            void save(const Prepared& snapshot)
            {
                if (m_busy) return;
                if (!snapshot) { m_status->setText(snapshotText(QStringLiteral("请先采集或加载快照。"))); return; }
                // Freeze document identity before entering a native modal dialog.
                const auto frozen = snapshot;
                const QPointer<QWidget> pageGuard(this);
                const QString path = QFileDialog::getSaveFileName(this, snapshotText(QStringLiteral("保存权限快照")), QString(), QStringLiteral("JSON (*.json)"));
                if (!pageGuard || path.isEmpty() || m_busy) return;
                m_busy = true;
                auto promise = std::make_shared<QPromise<QString>>();
                promise->start();
                auto* watcher = new QFutureWatcher<QString>(this);
                connect(watcher, &QFutureWatcher<QString>::finished, this, [this, watcher, path] {
                    const auto error = watcher->result();
                    watcher->deleteLater();
                    // 保存已结束（成功或失败）：收起进度行，状态文字随后写出保存结果。
                    m_progressStrip->finish();
                    const QPointer<SnapshotPage> alive(this);
                    m_status->setText(error.isEmpty() ? snapshotText(QStringLiteral("快照已保存：%1")).arg(path)
                        : snapshotText(QStringLiteral("保存失败：%1")).arg(error));
                    if (alive) setBusy(false);
                });
                watcher->setFuture(promise->future());
                // 进度行：写文件没有可报告的总量且开始后不可中断，只显示阶段与用时。
                m_progressStrip->start(QStringLiteral("正在保存权限快照"), 0);
                QThreadPool::globalInstance()->start(QRunnable::create([promise, frozen, path] {
                    promise->addResult(savePreparedSnapshot(frozen, path));
                    promise->finish();
                }));
                (void)setBusy(true);
            }

            void load(bool baseline)
            {
                if (m_busy) return;
                const QPointer<QWidget> pageGuard(this);
                const QString path = QFileDialog::getOpenFileName(this, snapshotText(QStringLiteral("加载权限快照")), QString(), QStringLiteral("JSON (*.json)"));
                if (!pageGuard || path.isEmpty() || m_busy) return;
                // stageSources：加载分两段，先读取并解析文件，再整理并与另一份快照对比。
                const QStringList stageSources{
                    QStringLiteral("正在读取快照文件"),
                    QStringLiteral("正在整理并对比快照")};
                // prepareStage：整理阶段的序号；stage 为 worker 写、UI 线程读的阶段序号。
                const int prepareStage = static_cast<int>(stageSources.size()) - 1;
                const auto stage = std::make_shared<std::atomic<int>>(0);
                startSnapshotOperation([path, stage, prepareStage](QString* error) {
                    return loadPreparedSnapshot(path, error, *stage, prepareStage);
                }, baseline, stageSources, stage);
            }

            // refreshOperationStage 作用：读取 worker 写入的阶段序号，阶段变化时刷新进度行的文字与比例。
            // 调用方式：只在 UI 线程由阶段轮询计时器或开始操作时调用；没有运行中的操作时直接返回。
            void refreshOperationStage()
            {
                if (!m_operationStage || m_operationStageSources.isEmpty() || m_progressStrip == nullptr)
                {
                    return;
                }
                // stageCount/stageIndex：阶段总数与当前阶段，越界值收拢到有效范围。
                const int stageCount = static_cast<int>(m_operationStageSources.size());
                const int stageIndex = std::clamp(m_operationStage->load(), 0, stageCount - 1);
                if (stageIndex == m_shownOperationStage)
                {
                    return;
                }
                m_shownOperationStage = stageIndex;
                // 只带阶段信息、不带总量：进度行按已完成阶段比例显示，并在文字后追加阶段序号。
                ks::ui::AsyncProgress progress;
                progress.stageSource = m_operationStageSources.at(stageIndex);
                progress.stageIndex = stageIndex;
                progress.stageCount = stageCount;
                m_progressStrip->setProgress(progress);
            }

            // finishOperationProgress 作用：停止阶段轮询、收起进度行并丢弃本次阶段值；可以重复调用。
            // 调用方式：采集或加载结束、页面销毁时调用。
            void finishOperationProgress()
            {
                if (m_progressTimer != nullptr)
                {
                    m_progressTimer->stop();
                }
                if (m_progressStrip != nullptr)
                {
                    m_progressStrip->finish();
                }
                m_operationStage.reset();
                m_operationStageSources.clear();
                m_shownOperationStage = -1;
            }

            void copyCurrentRow()
            {
                if (!m_differences || m_currentKey.isEmpty()) return;
                const auto row = std::lower_bound(m_differences->cbegin(), m_differences->cend(), m_currentKey,
                    [](const SnapshotDifference& value, const QString& key) { return value.key < key; });
                if (row == m_differences->cend() || row->key != m_currentKey) return;
                QApplication::clipboard()->setText(QStringList{snapshotText(kindSource(row->kind)), row->key, row->before, row->after}.join(QLatin1Char('\t')));
            }

            Prepared m_baseline, m_current;
            Differences m_differences;
            QString m_comparisonError, m_diagnostics, m_currentKey;
            std::shared_ptr<std::atomic<quint64>> m_filterRevision = std::make_shared<std::atomic<quint64>>(0);
            QPointer<QFutureWatcher<OperationResult>> m_operationWatcher;
            QPointer<QFutureWatcher<Projection>> m_filterWatcher;
            bool m_busy = false, m_filterRunning = false, m_filterDirty = false, m_applyingProjection = false, m_modelPublishing = false;
            QVector<QPushButton*> m_buttons;
            QCheckBox* m_includeToken = nullptr;
            ks::ui::NumericValueEdit* m_pid = nullptr; // m_pid：令牌来源进程 PID（十进制，1 ~ INT_MAX）。
            ks::ui::ParameterFieldRow* m_pidRow = nullptr; // m_pidRow：PID 整行，不包含令牌时隐藏。
            QLineEdit* m_search = nullptr;
            QLabel* m_status = nullptr;
            ks::ui::InlineProgressStrip* m_progressStrip = nullptr; // m_progressStrip：采集、加载与保存期间显示阶段与用时。
            QTimer* m_progressTimer = nullptr; // m_progressTimer：采集或加载期间每 100ms 读取一次阶段序号。
            std::shared_ptr<std::atomic<int>> m_operationStage; // m_operationStage：当前操作的阶段序号，worker 写入、UI 线程读取。
            QStringList m_operationStageSources; // m_operationStageSources：当前操作各阶段的中文源文，下标即阶段序号。
            int m_shownOperationStage = -1; // m_shownOperationStage：进度行上已显示的阶段序号，-1 表示尚未显示。
            ks::ui::ValueTableSelection m_selection;
            ks::ui::ValueTableSelection::Keys m_projectedKeys, m_allKeys;
            quint64 m_restoreRevision = 0;
            int m_currentColumn = 0;
            int m_sortColumn = -1;
            Qt::SortOrder m_sortOrder = Qt::AscendingOrder;
            bool m_clearSelectionPending = false, m_bulkSelecting = false;
            DifferenceTable* m_table = nullptr;
            DifferenceModel* m_model = nullptr;
        };
    }

    QWidget* createPermissionSnapshotPage(QWidget* parent) { return new SnapshotPage(parent); }
}
