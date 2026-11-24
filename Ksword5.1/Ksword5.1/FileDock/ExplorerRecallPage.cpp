#include "ExplorerRecallPage.h"
#include "../HardwareDock/DiskMonitorStoragePanel.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ResultTableHost.h"
#include "../UI/TablePresentation.h"
#include "../UI/ToolbarMetrics.h"

#include <QAbstractTableModel>
#include <QCoreApplication>
#include <QDateTime>
#include <QDesktopServices>
#include <QElapsedTimer>
#include <QEvent>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QProcess>
#include <QPushButton>
#include <QTabWidget>
#include <QUrl>
#include <QVBoxLayout>
#include <array>

namespace ks::recall
{
namespace
{
QString L(const char* text) { return ks::i18n::sourceText(QString::fromUtf8(text)); }
enum View { Open, History, Sessions, Apps, Recent, ViewCount };
struct Column { const char* id; const char* name; int width; };
struct Definition { const char* mode; const char* title; QList<Column> columns; };

const std::array<Definition, ViewCount> views{{
    {"open", "当前打开的文件夹", {{"path", "文件夹路径", 440}}},
    {"history", "文件夹历史", {{"path", "文件夹路径", 440}, {"time", "注册表键更新时间", 200}}},
    {"sessions", "已保存的会话", {{"id", "会话 ID", 80}, {"title", "会话名称", 140}, {"time", "保存时间", 165},
        {"manual", "手动保存", 85}, {"partial", "部分快照", 85}, {"path", "文件夹路径", 320}}},
    {"apps", "任务栏程序", {{"source", "来源", 115}, {"identity", "名称或记录标识", 240}, {"path", "程序路径", 280},
        {"evidence", "计数或来源信息", 225}, {"time", "来源时间", 165}, {"windows", "匹配窗口（PID / 标题）", 240},
        {"aumid", "AppUserModelID", 190}}},
    {"recent", "最近项目", {{"target", "跳转列表项目", 440}}}
}};

struct Request { int view; QString appId; QString executable; };
struct Snapshot
{
    QJsonArray rows;
    QString source, error, warnings;
    QDateTime sampled;
    bool timedOut = false;
};

Snapshot query(const Request& request, const ks::ui::AsyncOperationToken& token)
{
    Snapshot result;
    result.sampled = QDateTime::currentDateTime();
    QStringList args{QStringLiteral("--explorer-recall-query"), QString::fromLatin1(views[request.view].mode)};
    if (request.view == Recent) args << request.appId;
    QProcess probe;
    probe.setStandardErrorFile(QProcess::nullDevice());
    probe.start(request.executable, args, QIODevice::ReadOnly);
    if (!probe.waitForStarted(3000)) { result.error = probe.errorString(); return result; }
    QElapsedTimer timer;
    timer.start();
    while (probe.state() != QProcess::NotRunning && !probe.waitForFinished(100)) {
        if (token.isCanceled() || timer.elapsed() >= 20000) {
            probe.kill();
            probe.waitForFinished(2000);
            result.timedOut = true;
            return result;
        }
    }
    if (probe.exitStatus() != QProcess::NormalExit || probe.exitCode() != 0) {
        result.error = QStringLiteral("ExplorerRecall · %1").arg(probe.exitCode()); return result;
    }
    const auto object = QJsonDocument::fromJson(probe.readAllStandardOutput()).object();
    if (!object.value("rows").isArray()) { result.error = QStringLiteral("ExplorerRecall / JSON"); return result; }
    result.rows = object.value("rows").toArray();
    result.source = object.value("source").toString();
    result.error = object.value("error").toString();
    result.warnings = object.value("warnings").toVariant().toStringList().join(QStringLiteral(" · "));
    return result;
}

class Model final : public QAbstractTableModel
{
public:
    Model(int view, QObject* owner) : QAbstractTableModel(owner), m_view(view) {}
    int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : int(m_rows.size()); }
    int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : int(views[m_view].columns.size()); }
    QVariant headerData(int section, Qt::Orientation direction, int role) const override
    {
        if (direction == Qt::Horizontal && role == Qt::DisplayRole && section >= 0 && section < columnCount())
            return L(views[m_view].columns[section].name);
        return QAbstractTableModel::headerData(section, direction, role);
    }
    QVariant data(const QModelIndex& index, int role) const override
    {
        if (!index.isValid() || (role != Qt::DisplayRole && role != Qt::ToolTipRole && role != Qt::UserRole)) return {};
        const auto cell = m_rows.at(index.row()).toArray().at(index.column());
        if (m_view == Apps && index.column() == 5 && !cell.isString())
            return cell.isBool() ? L("未观察到匹配窗口") : L("无法判断");
        if (cell.isBool()) return cell.toBool() ? L("是") : L("否");
        return cell.toString();
    }
    void replace(const QJsonArray& rows) { beginResetModel(); m_rows = rows; endResetModel(); }
    void retranslate()
    {
        emit headerDataChanged(Qt::Horizontal, 0, columnCount() - 1);
        if (m_view == Sessions && rowCount()) emit dataChanged(index(0, 3), index(rowCount() - 1, 4));
    }
private:
    int m_view;
    QJsonArray m_rows;
};

struct ResultView
{
    QTableView* table = nullptr;
    Model* model = nullptr;
    Snapshot displayed;
    QString failure, requestedApp;
    bool canceled = false, timedOut = false;
};

class Page final : public QWidget
{
public:
    explicit Page(QWidget* parent) : QWidget(parent) {}
    ~Page() override { if (m_operation) m_operation->close(); }
protected:
    void showEvent(QShowEvent* event) override
    {
        if (!m_tabs) build();
        QWidget::showEvent(event);
    }
    void changeEvent(QEvent* event) override
    {
        QWidget::changeEvent(event);
        if (event->type() == QEvent::LanguageChange && m_ready) {
            for (auto& result : m_results) result.model->retranslate();
            updateControls();
        }
    }
private:
    void build()
    {
        m_operation = new ks::ui::AsyncOperation(this);
        auto* layout = new QVBoxLayout(this);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(6);
        ks::ui::StyleWorkspacePage(this, 0);
        ks::ui::StyleWorkspaceContentFrame(this, 6);
        auto* toolbar = new QWidget(this);
        ks::ui::StylePrimaryToolbar(toolbar);
        auto* actions = new ks::ui::FlowLayout(toolbar, 6, 8, 4);
        m_refresh = new QPushButton(toolbar);
        m_refresh->setObjectName(QStringLiteral("recallRefresh"));
        m_cancel = new QPushButton(toolbar);
        m_recent = new QPushButton(toolbar);
        m_download = new QPushButton(toolbar);
        for (auto* button : {m_refresh, m_cancel, m_recent, m_download}) actions->addWidget(button);
        ks::ui::ApplyFlatButtonTheme(m_refresh, ks::ui::FlatButtonTone::Accent);
        ks::ui::NormalizeToolbarLayout(actions);
        layout->addWidget(toolbar);
        m_tabs = new QTabWidget(this);
        m_tabs->setObjectName(QStringLiteral("explorerRecallViews"));
        layout->addWidget(m_tabs, 1);
        for (int n = 0; n < ViewCount; ++n) {
            auto& pane = m_results[n];
            auto* tab = new QWidget(m_tabs);
            auto* body = new QVBoxLayout(tab);
            body->setContentsMargins(0, 0, 0, 0);
            pane.table = new ks::ui::TableActionTableView(tab);
            pane.table->setObjectName(QStringLiteral("recallTable_") + views[n].mode);
            pane.model = new Model(n, pane.table);
            pane.table->setModel(pane.model);
            pane.table->setSelectionBehavior(QAbstractItemView::SelectRows);
            pane.table->setSelectionMode(n == Apps ? QAbstractItemView::SingleSelection : QAbstractItemView::ExtendedSelection);
            pane.table->setWordWrap(false);
            pane.table->verticalHeader()->hide();
            pane.table->horizontalHeader()->setStretchLastSection(true);
            QList<ks::ui::ResultTableColumn> columns;
            for (int i = 0; i < views[n].columns.size(); ++i) {
                columns.append({i, QString::fromLatin1(views[n].columns[i].id)});
                pane.table->setColumnWidth(i, views[n].columns[i].width);
            }
            ks::ui::ResultTableCapabilities capabilities;
            capabilities.headerClickSorting = false;
            capabilities.actionBar = n == Open || n == Apps ? ks::ui::TableActionBarMode::Full : ks::ui::TableActionBarMode::Compact;
            ks::ui::ResultTableHost::ensure(pane.table)->bindModel(pane.model, columns, capabilities);
            ks::ui::ApplyTablePresentation(pane.table);
            if (n == Apps || n == Sessions) {
                auto* presets = new QHBoxLayout;
                if (n == Apps)
                    disk_monitor_ui::InstallColumnPresets(presets, pane.table, {0, 1, 3, 4}, {1, 2, 5, 6},
                        QStringLiteral("来源、记录与活动计数"), QStringLiteral("程序路径、窗口与应用标识"));
                else
                    disk_monitor_ui::InstallColumnPresets(presets, pane.table, {1, 2, 5}, {0, 1, 3, 4},
                        QStringLiteral("会话时间与文件夹"), QStringLiteral("会话标识与记录方式"));
                presets->addStretch();
                ks::ui::NormalizeToolbarRow(presets);
                body->addLayout(presets);
            }
            body->addWidget(pane.table);
            m_tabs->addTab(tab, L(views[n].title));
        }
        ks::ui::StyleJoinedResultTabs(m_tabs, toolbar);
        m_status = new QLabel(this);
        m_status->setTextFormat(Qt::PlainText);
        m_status->setWordWrap(true);
        m_status->setTextInteractionFlags(Qt::TextSelectableByMouse);
        layout->addWidget(m_status);
        connect(m_tabs, &QTabWidget::currentChanged, this, [this] { updateControls(); });
        connect(m_results[Apps].table->selectionModel(), &QItemSelectionModel::selectionChanged, this, [this] { updateControls(); });
        connect(m_refresh, &QPushButton::clicked, this, [this] { start(m_tabs->currentIndex()); });
        connect(m_recent, &QPushButton::clicked, this, [this] {
            const QString id = selectedApp();
            if (id.isEmpty()) return;
            m_results[Recent].requestedApp = id;
            m_tabs->setCurrentIndex(Recent);
            start(Recent);
        });
        connect(m_cancel, &QPushButton::clicked, this, [this] {
            if (m_running < 0) return;
            m_results[m_running].canceled = true;
            m_running = -1;
            m_operation->cancel();
            updateControls();
        });
        connect(m_download, &QPushButton::clicked, this, [] {
            QDesktopServices::openUrl(QUrl(QStringLiteral("https://github.com/Felix3322/ExplorerRecall/releases/latest")));
        });
        m_ready = true;
        updateControls();
    }

    QString selectedApp() const
    {
        const auto& apps = m_results[Apps];
        const auto selection = apps.table->selectionModel()->selectedIndexes();
        return selection.isEmpty() ? QString() : selection.first().siblingAtColumn(6).data().toString();
    }

    void updateControls()
    {
        if (!m_ready) return;
        const int view = m_tabs->currentIndex();
        const auto& pane = m_results[view];
        for (int n = 0; n < ViewCount; ++n) m_tabs->setTabText(n, L(views[n].title));
        m_refresh->setText(L("刷新当前列表"));
        m_cancel->setText(L("取消"));
        m_download->setText(L("获取 ExplorerRecall 独立版"));
        m_recent->setText(L("查看所选程序的最近项目"));
        m_recent->setToolTip(L("请选择带 AppUserModelID 的程序以读取其跳转列表。"));
        m_recent->setVisible(view == Apps);
        m_recent->setEnabled(m_running < 0 && view == Apps && !selectedApp().isEmpty());
        m_refresh->setEnabled(m_running < 0 && (view != Recent || !pane.requestedApp.isEmpty()));
        m_cancel->setVisible(m_running >= 0);
        m_cancel->setEnabled(m_running == view);
        QStringList lines;
        const auto& snapshot = pane.displayed;
        if (snapshot.sampled.isValid()) {
            lines << L("%1 条记录 · %2 · %3").arg(snapshot.rows.size()).arg(snapshot.sampled.toString(Qt::ISODate), snapshot.source);
            if (!snapshot.warnings.isEmpty()) lines << L("部分来源未能完整读取：%1").arg(snapshot.warnings);
        }
        if (m_running == view) lines << L("正在读取 %1…").arg(view == Recent ? pane.requestedApp : L(views[view].title));
        else if (m_running >= 0) lines << L("正在读取 %1…").arg(L(views[m_running].title));
        else if (pane.canceled) lines << L("已取消本次枚举。");
        else if (pane.timedOut) lines << L("查询超时，可刷新重试。");
        else if (!pane.failure.isEmpty()) lines << L("读取失败，可刷新重试。%1").arg(pane.failure);
        else if (!snapshot.sampled.isValid())
            lines << (view == Recent ? L("请从任务栏程序中选择应用并查看最近项目。") : L("点击刷新当前列表以读取记录。"));
        m_status->setText(lines.join('\n'));
    }

    void start(int view)
    {
        if (m_running >= 0) return;
        auto& pane = m_results[view];
        const Request request{view, pane.requestedApp, QCoreApplication::applicationFilePath()};
        pane.canceled = pane.timedOut = false;
        pane.failure.clear();
        m_running = view;
        updateControls();
        m_operation->submit<Request, Snapshot>(request, query,
            [this, view](const Snapshot& snapshot, std::uint64_t generation) {
                auto* host = ks::ui::ResultTableHost::ensure(m_results[view].table);
                auto submission = ks::ui::ResultTableHost::submitGroup(this, QStringLiteral("explorerRecall"),
                    {host}, [this, view, snapshot, generation] {
                        if (!m_operation->isCurrent(generation)) return;
                        auto& pane = m_results[view];
                        if (snapshot.timedOut) pane.timedOut = true;
                        else if (!snapshot.error.isEmpty())
                            pane.failure = (snapshot.source.isEmpty() ? pane.requestedApp : snapshot.source) + "  " + snapshot.error;
                        else {
                            pane.displayed = snapshot;
                            pane.model->replace(snapshot.rows);
                        }
                        m_running = -1;
                        updateControls();
                        m_operation->completeDeferred(generation);
                    });
                return submission != ks::ui::UiCommitSubmission::Deferred;
            }, [this, view](std::exception_ptr) {
                m_results[view].failure = QStringLiteral("ExplorerRecall");
                m_running = -1;
                updateControls();
            });
    }

    std::array<ResultView, ViewCount> m_results;
    ks::ui::AsyncOperation* m_operation = nullptr;
    QTabWidget* m_tabs = nullptr;
    QLabel* m_status = nullptr;
    QPushButton *m_refresh = nullptr, *m_cancel = nullptr, *m_recent = nullptr, *m_download = nullptr;
    int m_running = -1;
    bool m_ready = false;
};
}
QWidget* createPage(QWidget* parent) { return new Page(parent); }
}
