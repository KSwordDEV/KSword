#include "ExplorerRecallPage.h"
#include "../HardwareDock/DiskMonitorStoragePanel.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/InlineProgressStrip.h" // ks::ui::InlineProgressStrip：读取记录期间的共享页内进度行
#include "../UI/KeyboardItemActivation.h"
#include "../UI/MainWindowNavigation.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ResultTableHost.h"
#include "../UI/TablePresentation.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QAbstractTableModel>
#include <QAction>
#include <QCoreApplication>
#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QElapsedTimer>
#include <QEvent>
#include <QFileInfo>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QMenu>
#include <QMessageBox>
#include <QMetaObject>
#include <QPointer>
#include <QProcess>
#include <QPushButton>
#include <QTabWidget>
#include <QThreadPool>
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

// RowPathTarget：
// - 作用：弹右键菜单前冻结的一行路径目标；
// - 点击菜单项时只读这里的值，不再回头读取当前选中行；
// - 由 Page::capturePathTarget 生成。
struct RowPathTarget
{
    QString path;          // path：可以交给文件页的本机或网络路径；为空表示这一行没有可定位的路径。
    bool hasRow = false;   // hasRow：右键是否点在一条记录上；点在表格空白处为 false。
    bool folder = false;   // folder：这张表的路径固定是文件夹，决定“查看属性”菜单项的文字。
};

// pathColumnOf：
// - 作用：返回某张结果表里存放文件或文件夹路径的列号；
// - 调用：右键菜单和双击时，用它从同一行取路径；
// - 入参 view：结果表序号（Open/History/Sessions/Apps/Recent）；
// - 返回：路径列号，与 views 里的列定义一一对应。
int pathColumnOf(const int view)
{
    switch (view)
    {
    case Sessions:
        // 已保存的会话：第 6 列“文件夹路径”。
        return 5;
    case Apps:
        // 任务栏程序：第 3 列“程序路径”。
        return 2;
    default:
        // 当前打开的文件夹、文件夹历史、最近项目：路径都在第 1 列。
        return 0;
    }
}

// isFolderView：
// - 作用：判断该结果表的路径列是否固定为文件夹；
// - 入参 view：结果表序号；
// - 返回：当前打开的文件夹、文件夹历史、已保存的会话为 true；任务栏程序和最近项目为 false。
bool isFolderView(const int view)
{
    return view == Open || view == History || view == Sessions;
}

// fileSystemPathOf：
// - 作用：从路径列文字中取出可以交给文件页的本机或网络路径；
// - 只接受“盘符:\”开头的本机路径和“\\”开头的网络路径；
//   壳命名空间（::{GUID}）、网址或显示名都返回空串；
// - 调用：右键菜单冻结目标、双击定位时调用；只处理文字，不访问磁盘；
// - 入参 cellText：路径列显示的文字；
// - 返回：统一为反斜杠的路径；不是文件系统路径时为空串。
QString fileSystemPathOf(const QString& cellText)
{
    // nativeText：去掉首尾空白并统一成反斜杠的路径文字。
    const QString nativeText = QDir::toNativeSeparators(cellText.trimmed());
    if (nativeText.size() < 3)
    {
        return QString();
    }

    // driveCode：第一个字符的编码，本机路径要求是英文字母盘符。
    const char16_t driveCode = nativeText.at(0).unicode();
    // drivePath：形如 C:\... 的本机路径。
    const bool drivePath =
        ((driveCode >= u'A' && driveCode <= u'Z') || (driveCode >= u'a' && driveCode <= u'z'))
        && nativeText.at(1) == QLatin1Char(':')
        && nativeText.at(2) == QLatin1Char('\\');
    // networkPath：形如 \\server\share\... 的网络路径。
    const bool networkPath = nativeText.startsWith(QStringLiteral("\\\\"));
    if (!drivePath && !networkPath)
    {
        return QString();
    }
    return nativeText;
}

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
            // 每张结果表都接上“在文件页定位 / 查看属性”右键菜单和双击定位。
            installPathActions(n);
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
        // m_progress：状态文字上方的共享页内进度行；读取子进程期间显示忙碌滑块与用时，
        // 取消图标与工具栏“取消”按钮执行同一动作（结束查询子进程，保留上次结果）。
        m_progress = new ks::ui::InlineProgressStrip(this);
        m_progress->setCancelToolTip(L("停止读取，保留上次结果"));
        m_progress->setCancelHandler([this]()
            {
                cancelRunning();
            });
        layout->addWidget(m_progress);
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
            cancelRunning();
        });
        connect(m_download, &QPushButton::clicked, this, [] {
            QDesktopServices::openUrl(QUrl(QStringLiteral("https://github.com/Felix3322/ExplorerRecall/releases/latest")));
        });
        m_ready = true;
        updateControls();
    }

    // installPathActions：
    // - 作用：给一张结果表接上路径右键菜单和双击定位；
    // - 调用：build() 创建每张结果表后调用一次；
    // - 入参 view：结果表序号；
    // - 返回：无。共享表格层在菜单显示时自动补上复制单元格、复制行和导出，这里不重复添加。
    void installPathActions(const int view)
    {
        // table：要接入动作的结果表。
        QTableView* table = m_results[view].table;

        // 改为页面自己的右键菜单：先放路径动作，共享层随后补齐复制和导出。
        table->setContextMenuPolicy(Qt::CustomContextMenu);
        connect(table, &QWidget::customContextMenuRequested, this, [this, view](const QPoint& localPos)
            {
                showPathMenu(view, localPos);
            });

        // 双击和无鼠标模式下的回车都执行“在文件页定位”。
        ks::ui::InstallKeyboardItemActivation(table);
        connect(table, &QAbstractItemView::doubleClicked, this, [this, view](const QModelIndex& index)
            {
                locateRow(view, index);
            });
    }

    // capturePathTarget：
    // - 作用：读取某张表某一行的路径，冻结成 RowPathTarget；
    // - 调用：右键菜单弹出前调用一次；只读表格文字，不访问磁盘（断开的映射网络盘会让存在性检查卡住界面）；
    // - 入参 view：结果表序号；
    // - 入参 index：右键命中的单元格，无效表示点在表格空白处；
    // - 返回：冻结好的目标。
    RowPathTarget capturePathTarget(const int view, const QModelIndex& index) const
    {
        // target：返回值，默认表示“没有命中记录”。
        RowPathTarget target;
        // 只接受本页模型的单元格；快照比对等覆盖视图由共享层自己弹菜单。
        if (!index.isValid() || index.model() != m_results[view].model)
        {
            return target;
        }

        // 从同一行的路径列取文字，转成可以交给文件页的路径。
        target.hasRow = true;
        target.folder = isFolderView(view);
        target.path = fileSystemPathOf(
            index.siblingAtColumn(pathColumnOf(view)).data(Qt::DisplayRole).toString());
        return target;
    }

    // openPathDetailAfterCheck：
    // - 作用：用户点“查看属性”后，在线程池里确认路径仍然存在，存在才打开 KSword 属性窗口；
    // - 调用：showPathMenu 的点击处理；不在弹菜单时检查，避免断开的网络盘让右键卡住；
    // - 入参 path：弹菜单前冻结的路径；
    // - 返回：无。路径不存在时弹出提示；页面在检查期间被销毁时什么都不做。
    void openPathDetailAfterCheck(const QString& path)
    {
        // pageGuard：后台检查期间页面可能被关闭，回到界面线程前先确认页面仍在。
        const QPointer<Page> pageGuard(this);
        QThreadPool::globalInstance()->start([pageGuard, path]()
        {
            // pathExists：只在工作线程访问磁盘；网络路径超时也只阻塞这个线程。
            const bool pathExists = QFileInfo::exists(path);
            QMetaObject::invokeMethod(qApp, [pageGuard, path, pathExists]()
            {
                if (pageGuard.isNull())
                {
                    return;
                }
                if (!pathExists)
                {
                    // 取证场景常见：文件已删除；“在文件页定位”仍可打开它原来所在的目录。
                    QMessageBox::information(
                        pageGuard.data(),
                        L("查看文件属性"),
                        L("路径已不存在，无法查看属性"));
                    return;
                }
                ks::ui::RequestOpenFileDetailByPath(path);
            }, Qt::QueuedConnection);
        });
    }

    // showPathMenu：
    // - 作用：在结果表上弹出右键菜单，提供“在文件页定位”和“查看文件属性”；
    // - 调用：结果表 customContextMenuRequested 信号；
    // - 入参 view：结果表序号；localPos：表格视口内的右键位置；
    // - 返回：无。点击处理只使用弹菜单前冻结的路径。
    void showPathMenu(const int view, const QPoint& localPos)
    {
        // table：右键所在的结果表；target：弹菜单前冻结的这一行路径。
        QTableView* table = m_results[view].table;
        const RowPathTarget target = capturePathTarget(view, table->indexAt(localPos));

        // 菜单不挂在页面上，页面销毁时关闭菜单，避免栈上菜单被重复释放。
        QMenu menu;
        connect(this, &QObject::destroyed, &menu, &QMenu::close);
        // 显式填充菜单背景，避免浅色模式下继承透明样式出现黑底。
        menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        menu.setToolTipsVisible(true);
        QAction* locateAction = menu.addAction(
            QIcon(QStringLiteral(":/Icon/window_picker_target.svg")),
            L("在文件页定位"));
        QAction* detailAction = menu.addAction(
            QIcon(QStringLiteral(":/Icon/process_details.svg")),
            target.folder ? L("查看文件夹属性") : L("查看文件属性"));

        // 按冻结目标决定两项的可用性和悬停说明，禁用时写明原因。
        if (!target.hasRow)
        {
            locateAction->setEnabled(false);
            detailAction->setEnabled(false);
            locateAction->setToolTip(L("请在一条记录上右键"));
            detailAction->setToolTip(L("请在一条记录上右键"));
        }
        else if (target.path.isEmpty())
        {
            locateAction->setEnabled(false);
            detailAction->setEnabled(false);
            locateAction->setToolTip(L("此行没有可定位的文件路径"));
            detailAction->setToolTip(L("此行没有可定位的文件路径"));
        }
        else
        {
            // 弹菜单时不检查路径是否存在；文件已删除时定位只打开所在目录，查看属性会在点击后提示。
            locateAction->setToolTip(L("在 KSword 文件页打开所在目录并选中文件；文件已删除时只打开目录"));
            detailAction->setToolTip(L("在 KSword 属性窗口中查看详细信息"));
        }

        // pageGuard：菜单打开期间页面可能被销毁，返回后先确认页面仍在。
        const QPointer<Page> pageGuard(this);
        QAction* selectedAction = menu.exec(table->viewport()->mapToGlobal(localPos));
        if (!pageGuard || selectedAction == nullptr)
        {
            return;
        }
        if (selectedAction == locateAction)
        {
            ks::ui::RequestLocateFileInFileDock(target.path);
        }
        else if (selectedAction == detailAction)
        {
            openPathDetailAfterCheck(target.path);
        }
    }

    // locateRow：
    // - 作用：双击（或无鼠标模式回车）时，在 KSword 文件页定位这一行的路径；
    // - 不检查路径是否存在：文件已删除时文件页只打开所在目录；
    // - 入参 view：结果表序号；index：被双击的单元格；
    // - 返回：无；这一行没有可定位的路径时不做任何事。
    void locateRow(const int view, const QModelIndex& index)
    {
        // 只接受本页模型的单元格。
        if (!index.isValid() || index.model() != m_results[view].model)
        {
            return;
        }

        // pathText：双击这一刻从同一行取出的路径。
        const QString pathText = fileSystemPathOf(
            index.siblingAtColumn(pathColumnOf(view)).data(Qt::DisplayRole).toString());
        if (pathText.isEmpty())
        {
            return;
        }
        ks::ui::RequestLocateFileInFileDock(pathText);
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

    // cancelRunning 作用：停止当前读取（结束查询子进程），保留该列表上次的结果。
    // 调用方式：工具栏“取消”按钮与页内进度行的取消图标共用。
    // 传入：无；传出：无。没有正在读取的列表时直接返回。
    void cancelRunning()
    {
        if (m_running < 0) return;
        m_results[m_running].canceled = true;
        m_running = -1;
        m_operation->cancel();
        // 已取消的读取不会再有结果回调：直接收起进度行。
        if (m_progress != nullptr) m_progress->finish();
        updateControls();
    }

    void start(int view)
    {
        if (m_running >= 0) return;
        auto& pane = m_results[view];
        const Request request{view, pane.requestedApp, QCoreApplication::applicationFilePath()};
        pane.canceled = pane.timedOut = false;
        pane.failure.clear();
        m_running = view;
        // 进度行：子进程查询没有可报告的总量，显示忙碌滑块；最长约 20 秒后超时返回。
        if (m_progress != nullptr) m_progress->start(QStringLiteral("正在读取分类记录"), 0);
        updateControls();
        const std::uint64_t ticket = m_operation->submit<Request, Snapshot>(request, query,
            [this, view](const Snapshot& snapshot, std::uint64_t generation) {
                // 查询已结束：先收起进度行，结果随后按表格提交节奏落地。
                if (m_progress != nullptr) m_progress->finish();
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
                // 查询失败：收起进度行。
                if (m_progress != nullptr) m_progress->finish();
                m_results[view].failure = QStringLiteral("ExplorerRecall");
                m_running = -1;
                updateControls();
            });
        if (ticket == 0)
        {
            // 提交被拒绝（页面正在关闭）：不会有结果回调，恢复空闲状态。
            if (m_progress != nullptr) m_progress->finish();
            m_running = -1;
            updateControls();
        }
    }

    std::array<ResultView, ViewCount> m_results;
    ks::ui::AsyncOperation* m_operation = nullptr;
    QTabWidget* m_tabs = nullptr;
    // m_progress：状态文字上方的共享页内进度行，只在读取分类记录期间显示。
    ks::ui::InlineProgressStrip* m_progress = nullptr;
    QLabel* m_status = nullptr;
    QPushButton *m_refresh = nullptr, *m_cancel = nullptr, *m_recent = nullptr, *m_download = nullptr;
    int m_running = -1;
    bool m_ready = false;
};
}
QWidget* createPage(QWidget* parent) { return new Page(parent); }
}
