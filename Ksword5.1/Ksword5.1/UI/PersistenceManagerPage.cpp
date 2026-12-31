// ============================================================
// UI/PersistenceManagerPage.cpp
// 作用：持久化内容管理页的布局、检查、清单、筛选、摘要与语言切换（选中说明与动作在 .Actions.cpp）。
// 结构（自上而下）：页头说明 → 检查范围 → 工具行 → 摘要 → 进度条 → 清单（伸缩空间全部给它）→ 底栏。
// 异步：
// - 检查走 m->scan->submit（最新优先、单个在途、可取消）；
// - 删除走 m->remove->submitTransaction（PersistenceManagerPage.Actions.cpp），两条控制器分开。
// 不新增痕迹：不使用 QSettings，不保存列宽、几何、筛选、排序或复选框状态。
// ============================================================

#include "PersistenceManagerPage.h"
#include "PersistenceManagerPageState.h"

#include "AsyncOperation.h"
#include "FlatButtonTheme.h"
#include "FlowLayout.h"
#include "InlineProgressStrip.h"
#include "PageControlStyle.h"
#include "PersistenceManagerText.h"
#include "ResultTableHost.h"
#include "TableInteractionSupport.h"
#include "TablePresentation.h"
#include "ThemeAccentIcon.h"
#include "ToolbarMetrics.h"
#include "VisibleTableWidget.h"
#include "SecondaryPageLayout.h"
#include "../Framework.h"
#include "../Framework/PrivilegeElevationPrompt.h"
#include "../Internationalization/LanguageManager.h"
#include "../ksword/network/network_format_tools.h"
#include "../ksword/persist/persist_exit_queue.h"
#include "../ksword/persist/persist_locate.h"
#include "../ksword/persist/persist_scan.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QCheckBox>
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QEvent>
#include <QHeaderView>
#include <QHideEvent>
#include <QIcon>
#include <QItemSelection>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QScrollBar>
#include <QShowEvent>
#include <QSignalBlocker>
#include <QStringList>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <algorithm>
#include <exception>
#include <iterator>
#include <utility>
#include <vector>

namespace ks::ui
{
    // 列号、数据角色与共用小工具定义在 PersistenceManagerPageState.h。
    using namespace persistence_page;

    namespace
    {
        // kNoticeFilterSilent / kNoticeFilterOnRequest：告知范围下拉“未告知”“已告知”的下标（中间一项为“全部”）。
        constexpr int kNoticeFilterSilent = 0;
        constexpr int kNoticeFilterOnRequest = 2;

        // kLocationToolTipItemLimit：位置悬停最多列出的子项数，避免提示框过长。
        constexpr int kLocationToolTipItemLimit = 12;

        // PersistenceListItem：带数值排序键的表格单元格；没有排序键时按文字比较。
        class PersistenceListItem final : public QTableWidgetItem
        {
        public:
            // operator< 作用：表头点击排序时比较两格；两格都有数值排序键时按数值比较。
            bool operator<(const QTableWidgetItem& other) const override
            {
                // leftKey / rightKey：两格的排序键。
                const QVariant leftKey = data(kRoleSortKey);
                const QVariant rightKey = other.data(kRoleSortKey);
                if (leftKey.isValid() && rightKey.isValid())
                {
                    return leftKey.toDouble() < rightKey.toDouble();
                }
                return QTableWidgetItem::operator<(other);
            }
        };

        // baseStateOf 作用：去掉“退出时删除”标记后的原始状态。
        // 调用方式：应用检查结果时为每行记录一次；登记或取消退出时删除后据此还原状态列。
        // 传入：row 为检查结果行。传出：QueuedForExit 时按占用情况还原为被占用或存在，其余原样返回。
        ks::persist::RowState baseStateOf(const ks::persist::ScanRow& row)
        {
            if (row.state != ks::persist::RowState::QueuedForExit)
            {
                return row.state;
            }
            // 占用检查与原因都表明外部程序在用时，原状态是“被占用”。
            const bool inUse = row.handling == ks::persist::Handling::CloseAppFirst
                || row.reason == ks::persist::HandlingReason::ProcessRunning;
            return inUse ? ks::persist::RowState::InUse : ks::persist::RowState::Exists;
        }

        // effectiveStateOf 作用：按退出队列当前内容算出状态列应显示的状态。
        // 传入：row 为行；baseState 为原始状态。传出：已登记且原状态为存在或被占用时返回 QueuedForExit。
        ks::persist::RowState effectiveStateOf(const ks::persist::ScanRow& row, const ks::persist::RowState baseState)
        {
            // queuable：只有存在或被占用的内容才会显示为“退出时删除”。
            const bool queuable = baseState == ks::persist::RowState::Exists || baseState == ks::persist::RowState::InUse;
            if (queuable && ks::persist::ExitQueue::instance().contains(ks::persist::MakeRowKey(row.entryId, row.instanceKey)))
            {
                return ks::persist::RowState::QueuedForExit;
            }
            return baseState;
        }

        // ensureItem 作用：取出或创建某格的单元格对象。
        // 传入：table 为表格；tableRow/column 为位置。传出：该格单元格（表格拥有）。
        QTableWidgetItem* ensureItem(QTableWidget* table, const int tableRow, const int column)
        {
            QTableWidgetItem* item = table->item(tableRow, column);
            if (item == nullptr)
            {
                item = new PersistenceListItem();
                table->setItem(tableRow, column, item);
            }
            return item;
        }

        // writeStateCell 作用：写状态列文字、排序键与悬停说明。
        // 传入：table 为表格；tableRow 为表格行；row 为数据行（state 已是要显示的状态）。
        void writeStateCell(QTableWidget* table, const int tableRow, const ks::persist::ScanRow& row)
        {
            QTableWidgetItem* stateItem = ensureItem(table, tableRow, kColumnState);
            stateItem->setText(persistence_text::RowStateText(row.state));
            stateItem->setData(kRoleSortKey, static_cast<int>(row.state));
            // 被占用、无法读取、位置是链接时，悬停说明给出原因。
            const bool explain = row.state == ks::persist::RowState::InUse
                || row.state == ks::persist::RowState::Unreadable
                || row.state == ks::persist::RowState::IsLink;
            QString toolTip = explain ? persistence_text::HandlingToolTip(row) : QString();
            // 已登记退出时删除、但状态列没有显示为“退出时删除”（登记后已不存在或无法读取）：悬停写明登记仍在、可以取消。
            const bool queuedNotShown = row.state != ks::persist::RowState::QueuedForExit
                && ks::persist::ExitQueue::instance().contains(ks::persist::MakeRowKey(row.entryId, row.instanceKey));
            if (queuedNotShown)
            {
                const QString queuedNote = ks::i18n::sourceText(QStringLiteral("已登记退出时删除：退出时重新检查，此项存在才删除；选中后可取消。"));
                if (!toolTip.isEmpty())
                {
                    toolTip += QLatin1Char('\n');
                }
                toolTip += queuedNote;
            }
            stateItem->setToolTip(toolTip);
        }

        // writeRowCells 作用：按一条数据行写满表格一行的六格（文字、排序键、悬停、行身份）。
        // 传入：table 为表格；tableRow 为表格行；row 为数据行；dataIndex 为它在 State::rows 里的下标。
        void writeRowCells(QTableWidget* table, const int tableRow, const ks::persist::ScanRow& row, const int dataIndex)
        {
            // 名称列：行身份与数据下标都挂在这一格。
            QTableWidgetItem* nameItem = ensureItem(table, tableRow, kColumnName);
            const QString title = persistence_text::RowTitle(row);
            nameItem->setText(title);
            nameItem->setToolTip(title);
            nameItem->setData(kRoleRowKey, rowKeyText(row));
            nameItem->setData(kRoleDataIndex, dataIndex);

            // 位置列：悬停显示完整位置；一行由多处组成时逐行列出。
            QTableWidgetItem* locationItem = ensureItem(table, tableRow, kColumnLocation);
            const QString location = QString::fromStdWString(row.location);
            locationItem->setText(location);
            QStringList locationLines;
            if (row.items.size() > 1)
            {
                for (const std::wstring& itemLocation : row.items)
                {
                    if (locationLines.size() >= kLocationToolTipItemLimit)
                    {
                        break;
                    }
                    locationLines << QString::fromStdWString(itemLocation);
                }
            }
            locationItem->setToolTip(locationLines.isEmpty() ? location : locationLines.join(QLatin1Char('\n')));

            // 大小列：右对齐，“—”排序键记 -1。
            QTableWidgetItem* sizeItem = ensureItem(table, tableRow, kColumnSize);
            sizeItem->setText(persistence_text::SizeText(row));
            sizeItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
            sizeItem->setData(kRoleSortKey, static_cast<double>(row.sizeBytes < 0 ? -1 : row.sizeBytes));
            sizeItem->setToolTip(persistence_text::SizeToolTip(row));

            // 告知列：排序键为 0/1/2。
            QTableWidgetItem* noticeItem = ensureItem(table, tableRow, kColumnNotice);
            const ks::persist::Notice notice = row.entry != nullptr ? row.entry->notice : ks::persist::Notice::Silent;
            noticeItem->setText(persistence_text::NoticeText(notice));
            noticeItem->setData(kRoleSortKey, static_cast<int>(notice));

            // 状态列。
            writeStateCell(table, tableRow, row);

            // 处理方式列：未发现与无法检查的行显示“—”并排在最后。
            QTableWidgetItem* handlingItem = ensureItem(table, tableRow, kColumnHandling);
            const bool missing = isMissingState(row.state);
            handlingItem->setText(missing ? QStringLiteral("—") : persistence_text::HandlingText(row.handling));
            handlingItem->setData(kRoleSortKey, missing ? 99 : static_cast<int>(row.handling));
            handlingItem->setToolTip(persistence_text::HandlingToolTip(row));
        }

        // queryAccountName 作用：读当前进程令牌的用户 SID 并解析成“域或计算机名\账户名”。
        // 调用方式：页面构造时在 UI 线程调用一次（本机账户的解析很快）。传出：失败返回空串。
        QString queryAccountName()
        {
            // token：当前进程令牌句柄，只读查询。
            HANDLE token = nullptr;
            if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token) == FALSE || token == nullptr)
            {
                return QString();
            }
            // needed：TOKEN_USER 所需字节数；第一次调用只取大小。
            DWORD needed = 0;
            ::GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
            // buffer：存放 TOKEN_USER 的缓冲区。
            std::vector<unsigned char> buffer(needed);
            // accountText：解析结果。
            QString accountText;
            if (needed > 0 && ::GetTokenInformation(token, TokenUser, buffer.data(), needed, &needed) != FALSE)
            {
                const auto* tokenUser = reinterpret_cast<const TOKEN_USER*>(buffer.data());
                // name / domain：账户名与域名缓冲区及其长度（字符数）。
                wchar_t name[256] = {};
                wchar_t domain[256] = {};
                DWORD nameLength = static_cast<DWORD>(std::size(name));
                DWORD domainLength = static_cast<DWORD>(std::size(domain));
                SID_NAME_USE sidType = SidTypeUnknown;
                if (::LookupAccountSidW(nullptr, tokenUser->User.Sid, name, &nameLength, domain, &domainLength, &sidType) != FALSE)
                {
                    accountText = QString::fromWCharArray(name);
                    if (domainLength > 0)
                    {
                        accountText = QString::fromWCharArray(domain) + QLatin1Char('\\') + accountText;
                    }
                }
            }
            ::CloseHandle(token);
            return accountText;
        }
    }

    // 构造函数：见头文件。先算好提权、主程序目录与账户名，再建控件与控制器；不在构造时检查。
    PersistenceManagerPage::PersistenceManagerPage(PersistenceOwnerNavigator ownerNavigator, QWidget* parent)
        : QWidget(parent), m(std::make_unique<State>())
    {
        m->navigator = std::move(ownerNavigator);
        m->elevated = ks::ui::isCurrentProcessElevated();
        // 主程序目录：与退出守卫同一来源（主模块路径），取不到时退回 Qt 的程序目录。
        m->exeDir = ks::persist::ModuleDirectory();
        if (m->exeDir.empty())
        {
            m->exeDir = QDir::toNativeSeparators(QCoreApplication::applicationDirPath()).toStdWString();
        }
        m->accountName = queryAccountName();
        // 两个控制器以页面为所有者；析构第一步显式关闭。
        m->scan = new AsyncOperation(this);
        m->remove = new AsyncOperation(this);
        buildLayout();
        retranslate();
    }

    // 析构函数：见头文件。先关控制器，再断开子控件到本页的连接，避免子控件析构时回调已释放的状态。
    PersistenceManagerPage::~PersistenceManagerPage()
    {
        if (m == nullptr)
        {
            return;
        }
        if (m->scan != nullptr)
        {
            m->scan->close();
        }
        if (m->remove != nullptr)
        {
            m->remove->close();
        }
        // children：本页的全部子对象；断开它们连到本页的 lambda，状态释放后不会再被调用。
        const QList<QObject*> children = findChildren<QObject*>();
        for (QObject* child : children)
        {
            QObject::disconnect(child, nullptr, this, nullptr);
        }
    }

    // buildLayout：见头文件。
    void PersistenceManagerPage::buildLayout()
    {
        setObjectName(QStringLiteral("ks_persistence_page"));
        // rootLayout：页面根布局；外留白由宿主窗口负责，这里四边为 0。
        auto* rootLayout = new QVBoxLayout(this);
        rootLayout->setContentsMargins(0, 0, 0, 0);
        rootLayout->setSpacing(8);

        // 页头说明：Markdown 渲染、自动换行、可选中复制。
        m->intro = new QLabel(this);
        m->intro->setObjectName(QStringLiteral("ks_persistence_note"));
        m->intro->setTextFormat(Qt::MarkdownText);
        m->intro->setWordWrap(true);
        m->intro->setTextInteractionFlags(Qt::TextSelectableByMouse);
        rootLayout->addWidget(m->intro);

        // 检查范围行。
        m->scope = new QLabel(this);
        m->scope->setWordWrap(true);
        m->scope->setTextInteractionFlags(Qt::TextSelectableByMouse);
        rootLayout->addWidget(m->scope);

        // 工具行：窄窗由 FlowLayout 换行；搜索框放最后，占满该行剩余宽度。
        auto* toolbar = new QWidget(this);
        auto* toolRow = new FlowLayout(toolbar, 0, 8, 6);
        m->notice = new QComboBox(toolbar);
        m->category = new QComboBox(toolbar);
        m->showMissing = new QCheckBox(toolbar);
        m->refreshButton = new QPushButton(toolbar);
        ApplyFlatButtonTheme(m->refreshButton, FlatButtonTone::Neutral, FlatButtonAppearance::Solid);
        SetThemeButtonIcon(m->refreshButton, QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
        KswordTheme::ApplyCompactIconButtonMetrics(m->refreshButton);
        m->search = new QLineEdit(toolbar);
        m->search->setClearButtonEnabled(true);
        StyleSearchField(m->search);
        toolRow->addWidget(m->notice);
        toolRow->addWidget(m->category);
        toolRow->addWidget(m->showMissing);
        toolRow->addWidget(m->refreshButton);
        toolRow->addExpandingWidget(m->search, 220);
        NormalizeToolbarLayout(toolRow);
        rootLayout->addWidget(toolbar);

        // 摘要行与进度条（进度条默认隐藏、不占位，400ms 后才出现）。
        m->summary = new QLabel(this);
        m->summary->setWordWrap(true);
        rootLayout->addWidget(m->summary);
        m->progress = new InlineProgressStrip(this);
        rootLayout->addWidget(m->progress);

        // 清单：整行选择、可多选、不可编辑、行高 30、位置中间省略。
        m->table = new VisibleTableWidget(this);
        m->table->setObjectName(QStringLiteral("ks_persistence_list"));
        m->table->setColumnCount(kColumnCount);
        m->table->setSelectionBehavior(QAbstractItemView::SelectRows);
        m->table->setSelectionMode(QAbstractItemView::ExtendedSelection);
        m->table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m->table->setTextElideMode(Qt::ElideMiddle);
        m->table->setContextMenuPolicy(Qt::CustomContextMenu);
        m->table->verticalHeader()->hide();
        m->table->verticalHeader()->setDefaultSectionSize(30);
        m->table->horizontalHeader()->setSectionResizeMode(kColumnName, QHeaderView::Interactive);
        m->table->setColumnWidth(kColumnName, 220);
        m->table->horizontalHeader()->setSectionResizeMode(kColumnLocation, QHeaderView::Stretch);
        for (int column = kColumnSize; column < kColumnCount; ++column)
        {
            m->table->horizontalHeader()->setSectionResizeMode(column, QHeaderView::ResizeToContents);
        }
        // 关闭共享右键里的“导出”：导出会弹文件对话框，Qt 会把对话框目录写进注册表。
        m->table->setProperty("ksword_table_export_disabled", true);
        // 表格操作条：管理清单逐表声明 None，不放复制/导出/快照条。
        SetTableActionBarMode(m->table, TableActionBarMode::None);
        // 统一表格外观：行高、表头、网格与焦点框沿用共享表格配方。
        ApplyTablePresentation(m->table);
        // 稳定列身份：表头文字随语言变化，排序与列身份按下面的稳定键识别；表头点击排序一次排一整表。
        ResultTableCapabilities capabilities;
        capabilities.actionBar = TableActionBarMode::None;
        capabilities.headerClickSorting = true;
        ResultTableHost::ensure(m->table)->bindModel(m->table->model(),
            {{kColumnName, QStringLiteral("name")}, {kColumnLocation, QStringLiteral("location")},
             {kColumnSize, QStringLiteral("size")}, {kColumnNotice, QStringLiteral("notice")},
             {kColumnState, QStringLiteral("state")}, {kColumnHandling, QStringLiteral("handling")}},
            capabilities);
        rootLayout->addWidget(m->table, 1);

        // 清单中央的占位文字：放在 viewport 上，不拦截鼠标，有可见行时隐藏。
        auto* placeholderLayout = new QVBoxLayout(m->table->viewport());
        placeholderLayout->setContentsMargins(16, 16, 16, 16);
        m->placeholder = new QLabel(m->table->viewport());
        m->placeholder->setAlignment(Qt::AlignCenter);
        m->placeholder->setWordWrap(true);
        m->placeholder->setAttribute(Qt::WA_TransparentForMouseEvents, true);
        placeholderLayout->addWidget(m->placeholder, 0, Qt::AlignCenter);
        m->placeholder->hide();

        // 底栏：选中说明 + 动作行 + 状态行，固定在清单下方。
        auto* footer = new QWidget(this);
        auto* footerLayout = new QVBoxLayout(footer);
        footerLayout->setContentsMargins(0, 8, 0, 0);
        footerLayout->setSpacing(6);
        m->selectionTitle = new QLabel(footer);
        m->selectionWhen = new QLabel(footer);
        m->selectionAfter = new QLabel(footer);
        m->selectionNote = new QLabel(footer);
        for (QLabel* label : {m->selectionTitle, m->selectionWhen, m->selectionAfter, m->selectionNote})
        {
            label->setWordWrap(true);
            label->setTextInteractionFlags(Qt::TextSelectableByMouse);
            footerLayout->addWidget(label);
        }

        // 动作行：删除为危险实底，其余中性；复制位置为纯图标。
        auto* controls = new QWidget(footer);
        auto* actionRow = new FlowLayout(controls, 0, 8, 6);
        m->deleteButton = new QPushButton(controls);
        ApplyFlatButtonTheme(m->deleteButton, FlatButtonTone::Danger, FlatButtonAppearance::Solid);
        SetThemeButtonIcon(m->deleteButton, QIcon(QStringLiteral(":/Icon/log_clear.svg")));
        m->exitButton = new QPushButton(controls);
        ApplyFlatButtonTheme(m->exitButton, FlatButtonTone::Neutral, FlatButtonAppearance::Solid);
        SetThemeButtonIcon(m->exitButton, QIcon(QStringLiteral(":/Icon/persist_on_exit.svg")));
        m->openLocationButton = new QPushButton(controls);
        ApplyFlatButtonTheme(m->openLocationButton, FlatButtonTone::Neutral, FlatButtonAppearance::Solid);
        SetThemeButtonIcon(m->openLocationButton, QIcon(QStringLiteral(":/Icon/process_open_folder.svg")));
        m->copyButton = new QPushButton(controls);
        ApplyFlatButtonTheme(m->copyButton, FlatButtonTone::Neutral, FlatButtonAppearance::Solid);
        SetThemeButtonIcon(m->copyButton, QIcon(QStringLiteral(":/Icon/handle_copy.svg")));
        KswordTheme::ApplyCompactIconButtonMetrics(m->copyButton);
        m->ownerButton = new QPushButton(controls);
        ApplyFlatButtonTheme(m->ownerButton, FlatButtonTone::Neutral, FlatButtonAppearance::Solid);
        for (QPushButton* button : {m->deleteButton, m->exitButton, m->openLocationButton, m->copyButton, m->ownerButton})
        {
            actionRow->addWidget(button);
        }
        NormalizeToolbarLayout(actionRow);
        footerLayout->addWidget(controls);
        m->status = new QLabel(footer);
        m->status->setWordWrap(true);
        m->status->setTextInteractionFlags(Qt::TextSelectableByMouse);
        footerLayout->addWidget(m->status);
        StyleSecondaryFooter(footer);
        rootLayout->addWidget(footer);

        // 筛选：只隐藏行，不重新检查。
        const auto onFilterChanged = [this]() {
            applyRowFilter();
            refreshSummary();
            refreshSelection();
        };
        connect(m->search, &QLineEdit::textChanged, this, onFilterChanged);
        connect(m->notice, &QComboBox::currentIndexChanged, this, onFilterChanged);
        connect(m->category, &QComboBox::currentIndexChanged, this, onFilterChanged);
        connect(m->showMissing, &QCheckBox::toggled, this, onFilterChanged);
        connect(m->refreshButton, &QPushButton::clicked, this, [this]() { refresh(); });

        // 选择变化：记住选中行身份并刷新底栏。
        connect(m->table, &QTableWidget::itemSelectionChanged, this, [this]() {
            m->selectedKeys.clear();
            for (const ks::persist::ScanRow& row : selectedRows())
            {
                m->selectedKeys << rowKeyText(row);
            }
            refreshSelection();
        });
        connect(m->table, &QWidget::customContextMenuRequested, this, [this](const QPoint& position) {
            showContextMenu(position);
        });

        // 底栏动作：实现见 PersistenceManagerPage.Actions.cpp。
        connect(m->deleteButton, &QPushButton::clicked, this, [this]() { deleteSelected(); });
        connect(m->exitButton, &QPushButton::clicked, this, [this]() { toggleExitDeletion(); });
        connect(m->openLocationButton, &QPushButton::clicked, this, [this]() { openSelectedLocation(); });
        connect(m->copyButton, &QPushButton::clicked, this, [this]() { copySelectedLocations(); });
        connect(m->ownerButton, &QPushButton::clicked, this, [this]() { openSelectedOwner(); });

        // 检查进度：控制器在 UI 线程投递最新进度；取消只取消检查，保留上次结果。
        InlineProgressStrip* const progressStrip = m->progress;
        m->scan->setProgressCallback([progressStrip](const AsyncProgress& progress) {
            progressStrip->setProgress(progress);
        });
        m->progress->setCancelHandler([this]() {
            m->scan->cancel();
            m->scanning = false;
            m->progress->finish();
            setStatusProducer([]() { return ks::i18n::sourceText(QStringLiteral("检查已取消，列表为上次结果")); });
            applyRowFilter();
            refreshSummary();
        });
    }

    // retranslate：见头文件。所有界面文字在这里按当前语言重设。
    void PersistenceManagerPage::retranslate()
    {
        m->intro->setText(persistence_text::PageIntroMarkdown());
        // 范围行：账户名与权限。
        const QString account = m->accountName.isEmpty() ? QStringLiteral("—") : m->accountName;
        const QString rights = m->elevated
            ? ks::i18n::sourceText(QStringLiteral("管理员"))
            : ks::i18n::sourceText(QStringLiteral("普通权限，部分位置需要管理员"));
        m->scope->setText(ks::i18n::sourceText(QStringLiteral("检查范围：当前账户 %1 · %2")).arg(account, rights));
        m->search->setPlaceholderText(ks::i18n::sourceText(QStringLiteral("搜索名称或位置")));

        // 告知范围下拉：首次填充，之后只改文字，保留当前选择。
        const QSignalBlocker noticeBlocker(m->notice);
        const QStringList noticeItems{ks::i18n::sourceText(QStringLiteral("未告知")),
            ks::i18n::sourceText(QStringLiteral("全部")), ks::i18n::sourceText(QStringLiteral("已告知"))};
        if (m->notice->count() == 0)
        {
            m->notice->addItems(noticeItems);
            m->notice->setCurrentIndex(kNoticeFilterSilent);
        }
        for (int index = 0; index < noticeItems.size() && index < m->notice->count(); ++index)
        {
            m->notice->setItemText(index, noticeItems.at(index));
        }
        m->notice->setToolTip(ks::i18n::sourceText(QStringLiteral("未告知：KSword 没提示就写下的内容")));

        // 类别下拉：第一项“全部类别”数据为 -1，其余数据为类别值。
        const QSignalBlocker categoryBlocker(m->category);
        const int categoryCount = static_cast<int>(ks::persist::Category::Count);
        if (m->category->count() == 0)
        {
            m->category->addItem(persistence_text::CategoryText(ks::persist::Category::Count), -1);
            for (int value = 0; value < categoryCount; ++value)
            {
                m->category->addItem(persistence_text::CategoryText(static_cast<ks::persist::Category>(value)), value);
            }
        }
        for (int index = 0; index < m->category->count(); ++index)
        {
            const int value = m->category->itemData(index).toInt();
            const auto category = value < 0 ? ks::persist::Category::Count : static_cast<ks::persist::Category>(value);
            m->category->setItemText(index, persistence_text::CategoryText(category));
        }

        // 复选框、表头、按钮固定文字与进度条取消说明。
        m->showMissing->setText(ks::i18n::sourceText(QStringLiteral("显示未发现的位置")));
        m->showMissing->setToolTip(ks::i18n::sourceText(QStringLiteral("列出 KSword 可能写入、但本机目前没有的位置")));
        m->table->setHorizontalHeaderLabels({ks::i18n::sourceText(QStringLiteral("名称")),
            ks::i18n::sourceText(QStringLiteral("位置")), ks::i18n::sourceText(QStringLiteral("大小")),
            ks::i18n::sourceText(QStringLiteral("告知")), ks::i18n::sourceText(QStringLiteral("状态")),
            ks::i18n::sourceText(QStringLiteral("处理方式"))});
        m->deleteButton->setText(ks::i18n::sourceText(QStringLiteral("删除")));
        m->openLocationButton->setText(ks::i18n::sourceText(QStringLiteral("打开所在位置")));
        m->ownerButton->setText(ks::i18n::sourceText(QStringLiteral("到原页面处理")));
        m->progress->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止检查，保留已显示的结果")));

        // 单元格、摘要、选中说明与状态行都按现有数据重新生成。
        rebuildRows();
        refreshSummary();
        refreshSelection();
        m->status->setText(m->statusProducer ? m->statusProducer() : QString());
    }

    // refresh：见头文件。删除事务在跑时不提交（删除完成后会自动重新检查）；
    // 窗口隐藏时不检查，记下请求，下次显示时再检查。
    void PersistenceManagerPage::refresh()
    {
        if (m->removeRunning)
        {
            return;
        }
        if (!isVisible())
        {
            m->rescanOnShow = true;
            return;
        }
        m->rescanOnShow = false;
        submitScan();
    }

    // showEvent：见头文件。首次显示（或从未完成过检查、隐藏期间有检查请求时）自动检查一次。
    void PersistenceManagerPage::showEvent(QShowEvent* event)
    {
        QWidget::showEvent(event);
        // 最小化后恢复属于窗口系统的自发显示，不触发检查。
        const bool spontaneous = event != nullptr && event->spontaneous();
        const bool needScan = !m->result || m->rescanOnShow;
        if (!spontaneous && needScan && !m->scanning && !m->removeRunning)
        {
            refresh();
        }
    }

    // hideEvent：见头文件。关闭窗口只取消检查；最小化（自发隐藏）不取消；删除事务继续。
    void PersistenceManagerPage::hideEvent(QHideEvent* event)
    {
        const bool spontaneous = event != nullptr && event->spontaneous();
        if (!spontaneous && m->scanning)
        {
            m->scan->cancel();
            m->scanning = false;
            m->progress->finish();
            setStatusProducer([]() { return ks::i18n::sourceText(QStringLiteral("检查已取消，列表为上次结果")); });
            applyRowFilter();
            refreshSummary();
        }
        QWidget::hideEvent(event);
    }

    // changeEvent：见头文件。
    void PersistenceManagerPage::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event != nullptr && event->type() == QEvent::LanguageChange && m != nullptr)
        {
            retranslate();
        }
    }

    // submitScan：见头文件。请求只含值，worker 不接触任何界面对象。
    void PersistenceManagerPage::submitScan()
    {
        // request：本次检查请求；退出队列键在 UI 线程取好按值放入。
        ks::persist::ScanRequest request;
        request.exeDir = m->exeDir;
        request.elevated = m->elevated;
        request.rescue = isRescueInstance();
        request.selfPid = static_cast<std::uint32_t>(::GetCurrentProcessId());
        request.exitQueueKeys = ks::persist::ExitQueue::instance().keys();
        request.measureSizes = true;

        // worker：后台检查；取消与进度都经令牌传递。
        const auto worker = [](const ks::persist::ScanRequest& value, const AsyncOperationToken& token) {
            return ks::persist::Scan(value,
                [&token]() { return token.isCanceled(); },
                [&token](int done, int total) { token.reportProgress(done, total); });
        };
        // apply：右键菜单打开时延后提交，菜单关闭后再整表更新。
        const auto apply = [this](const ks::persist::ScanResult& result, std::uint64_t ticket) -> bool {
            m->scanning = false;
            m->progress->finish();
            if (result.canceled)
            {
                applyRowFilter();
                refreshSummary();
                return true;
            }
            const QPointer<PersistenceManagerPage> guard(this);
            const bool deferred = DeferTableUiCommitIfContextMenuOpen(this, QStringLiteral("persistence-scan"), {m->table},
                [guard, result, ticket]() {
                    if (guard == nullptr || !guard->m->scan->isCurrent(ticket))
                    {
                        return;
                    }
                    guard->applyScanResult(std::make_shared<const ks::persist::ScanResult>(result));
                    guard->m->scan->completeDeferred(ticket);
                });
            if (deferred)
            {
                return false;
            }
            applyScanResult(std::make_shared<const ks::persist::ScanResult>(result));
            return true;
        };
        // failure：保留旧结果，状态行写原因；刷新按钮即重试。
        const auto failure = [this](std::exception_ptr error) {
            m->scanning = false;
            m->progress->finish();
            const QString detail = exceptionText(error);
            setStatusProducer([detail]() {
                const QString reason = detail.isEmpty() ? ks::i18n::sourceText(QStringLiteral("未知错误")) : detail;
                return ks::i18n::sourceText(QStringLiteral("检查未完成：%1")).arg(reason);
            });
            kLogEvent scanFailedEvent;
            warn << scanFailedEvent << QStringLiteral("[PersistenceManager] 检查未完成: %1").arg(detail) << eol;
            applyRowFilter();
            refreshSummary();
        };

        const std::uint64_t ticket = m->scan->submit<ks::persist::ScanRequest, ks::persist::ScanResult>(
            std::move(request), worker, apply, failure);
        if (ticket != 0)
        {
            m->scanning = true;
            // 阶段文字传中文源文，进度条在显示与语言切换时自行翻译。
            m->progress->start(QStringLiteral("正在检查 KSword 写入的位置"), 0);
        }
        applyRowFilter();
        refreshSummary();
    }

    // applyScanResult：见头文件。
    void PersistenceManagerPage::applyScanResult(const std::shared_ptr<const ks::persist::ScanResult>& result)
    {
        if (!result)
        {
            return;
        }
        m->result = result;
        m->rows = result->rows;
        // 记下每行的原始状态，再按退出队列当前内容（检查期间可能有变化）算出显示状态。
        m->baseStates.clear();
        m->baseStates.reserve(m->rows.size());
        for (ks::persist::ScanRow& row : m->rows)
        {
            const ks::persist::RowState baseState = baseStateOf(row);
            m->baseStates.push_back(baseState);
            row.state = effectiveStateOf(row, baseState);
        }
        rebuildRows();
        refreshSummary();
        refreshSelection();

        kLogEvent scanAppliedEvent;
        info << scanAppliedEvent
            << QStringLiteral("[PersistenceManager] 检查完成, rows=%1, unreadable=%2")
                .arg(static_cast<qulonglong>(m->rows.size())).arg(result->unreadableCount)
            << eol;
    }

    // rebuildRows：见头文件。按行身份恢复选中，按滚动条数值恢复滚动位置。
    void PersistenceManagerPage::rebuildRows()
    {
        const QSignalBlocker blocker(m->table);
        // scrollValue：重建前的纵向滚动位置。
        const int scrollValue = m->table->verticalScrollBar()->value();
        // sortingWasEnabled：重建期间关闭排序，避免逐格填写时行被提前搬动。
        const bool sortingWasEnabled = m->table->isSortingEnabled();
        m->table->setSortingEnabled(false);
        m->table->clearSelection();
        m->table->setRowCount(0);
        m->table->setRowCount(static_cast<int>(m->rows.size()));
        for (std::size_t index = 0; index < m->rows.size(); ++index)
        {
            writeRowCells(m->table, static_cast<int>(index), m->rows[index], static_cast<int>(index));
        }
        m->table->setSortingEnabled(sortingWasEnabled);
        applyRowFilter();

        // 恢复选中：只选回仍然可见的行。
        QItemSelection selection;
        for (int tableRow = 0; tableRow < m->table->rowCount(); ++tableRow)
        {
            const QTableWidgetItem* nameItem = m->table->item(tableRow, kColumnName);
            if (nameItem == nullptr || m->table->isRowHidden(tableRow))
            {
                continue;
            }
            if (m->selectedKeys.contains(nameItem->data(kRoleRowKey).toString()))
            {
                selection.select(m->table->model()->index(tableRow, 0), m->table->model()->index(tableRow, kColumnCount - 1));
            }
        }
        if (!selection.isEmpty() && m->table->selectionModel() != nullptr)
        {
            m->table->selectionModel()->select(selection, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
        }
        m->table->verticalScrollBar()->setValue(scrollValue);
    }

    // applyRowFilter：见头文件。
    void PersistenceManagerPage::applyRowFilter()
    {
        // 当前筛选条件。
        const QString needle = m->search->text().trimmed();
        const int noticeFilter = m->notice->currentIndex();
        const int categoryFilter = m->category->currentData().isValid() ? m->category->currentData().toInt() : -1;
        const bool showMissing = m->showMissing->isChecked();
        // visibleCount：筛选后可见行数，决定是否显示空态。
        int visibleCount = 0;
        for (int tableRow = 0; tableRow < m->table->rowCount(); ++tableRow)
        {
            const QTableWidgetItem* nameItem = m->table->item(tableRow, kColumnName);
            const int dataIndex = nameItem != nullptr ? nameItem->data(kRoleDataIndex).toInt() : -1;
            if (dataIndex < 0 || dataIndex >= static_cast<int>(m->rows.size()))
            {
                m->table->setRowHidden(tableRow, true);
                continue;
            }
            const ks::persist::ScanRow& row = m->rows[static_cast<std::size_t>(dataIndex)];
            const ks::persist::Notice notice = row.entry != nullptr ? row.entry->notice : ks::persist::Notice::Silent;
            const ks::persist::Category category = row.entry != nullptr ? row.entry->category : ks::persist::Category::Other;
            // 四个条件全部满足才显示：未发现的位置、告知范围、类别、搜索文字。
            // 已登记退出时删除的行即使已不存在也照常列出，摘要里计入的登记都能在清单里找到并取消。
            const bool queued = ks::persist::ExitQueue::instance().contains(ks::persist::MakeRowKey(row.entryId, row.instanceKey));
            bool shown = showMissing || !isMissingState(row.state) || queued;
            if (shown && noticeFilter == kNoticeFilterSilent)
            {
                shown = notice == ks::persist::Notice::Silent || notice == ks::persist::Notice::Partial;
            }
            else if (shown && noticeFilter == kNoticeFilterOnRequest)
            {
                shown = notice == ks::persist::Notice::OnRequest;
            }
            if (shown && categoryFilter >= 0)
            {
                shown = static_cast<int>(category) == categoryFilter;
            }
            if (shown && !needle.isEmpty())
            {
                const QString haystack = persistence_text::RowTitle(row) + QLatin1Char(' ')
                    + QString::fromStdWString(row.location) + QLatin1Char(' ') + persistence_text::CategoryText(category);
                shown = haystack.contains(needle, Qt::CaseInsensitive);
            }
            m->table->setRowHidden(tableRow, !shown);
            if (shown)
            {
                ++visibleCount;
            }
        }

        // 空态与加载占位：首轮检查中写“正在检查”；有结果但无可见行时按筛选给出说明。
        QString placeholderText;
        if (visibleCount == 0)
        {
            if (!m->result)
            {
                placeholderText = m->scanning ? ks::i18n::sourceText(QStringLiteral("正在检查")) : QString();
            }
            else if (noticeFilter == kNoticeFilterSilent && categoryFilter < 0 && needle.isEmpty())
            {
                // 写明检查范围，避免被读成整机没有自启动项。
                placeholderText = ks::i18n::sourceText(QStringLiteral("未发现 KSword 没提示就写下的内容。\n此处只检查 KSword 自己写入的位置，其他软件的自启动项请看“启动项”页。"));
            }
            else
            {
                placeholderText = ks::i18n::sourceText(QStringLiteral("没有符合条件的内容"));
            }
        }
        m->placeholder->setText(placeholderText);
        m->placeholder->setVisible(!placeholderText.isEmpty());
    }

    // refreshExitQueueMarks：见头文件。只改状态列，不重新检查。
    void PersistenceManagerPage::refreshExitQueueMarks()
    {
        for (int tableRow = 0; tableRow < m->table->rowCount(); ++tableRow)
        {
            const QTableWidgetItem* nameItem = m->table->item(tableRow, kColumnName);
            const int dataIndex = nameItem != nullptr ? nameItem->data(kRoleDataIndex).toInt() : -1;
            if (dataIndex < 0 || dataIndex >= static_cast<int>(m->rows.size())
                || dataIndex >= static_cast<int>(m->baseStates.size()))
            {
                continue;
            }
            const std::size_t index = static_cast<std::size_t>(dataIndex);
            ks::persist::ScanRow& row = m->rows[index];
            // 状态不变的行也重写：已不存在的登记行状态文字不变，悬停里的登记说明要随登记或取消更新；内容相同的单元格不发出变化。
            row.state = effectiveStateOf(row, m->baseStates[index]);
            writeStateCell(m->table, tableRow, row);
        }
    }

    // refreshSummary：见头文件。同时按检查与删除状态更新刷新按钮。
    void PersistenceManagerPage::refreshSummary()
    {
        // 刷新按钮：检查中或删除中禁用，悬停写出何时可用。
        m->refreshButton->setEnabled(!m->scanning && !m->removeRunning);
        if (m->removeRunning)
        {
            m->refreshButton->setToolTip(ks::i18n::sourceText(QStringLiteral("删除进行中，完成后自动重新检查")));
        }
        else if (m->scanning)
        {
            m->refreshButton->setToolTip(ks::i18n::sourceText(QStringLiteral("检查进行中，完成后可用")));
        }
        else
        {
            m->refreshButton->setToolTip(ks::i18n::sourceText(QStringLiteral("重新检查全部位置")));
        }

        if (!m->result)
        {
            m->summary->setText(ks::i18n::sourceText(QStringLiteral("尚未检查")));
            return;
        }
        // visibleCount / visibleBytes：可见行数与可见行大小之和。
        int visibleCount = 0;
        std::uint64_t visibleBytes = 0;
        for (int tableRow = 0; tableRow < m->table->rowCount(); ++tableRow)
        {
            const QTableWidgetItem* nameItem = m->table->item(tableRow, kColumnName);
            const int dataIndex = nameItem != nullptr ? nameItem->data(kRoleDataIndex).toInt() : -1;
            if (m->table->isRowHidden(tableRow) || dataIndex < 0 || dataIndex >= static_cast<int>(m->rows.size()))
            {
                continue;
            }
            ++visibleCount;
            const std::int64_t sizeBytes = m->rows[static_cast<std::size_t>(dataIndex)].sizeBytes;
            if (sizeBytes > 0)
            {
                visibleBytes += static_cast<std::uint64_t>(sizeBytes);
            }
        }
        // parts：摘要片段，用“ · ”连接。
        QStringList parts;
        parts << ks::i18n::sourceText(QStringLiteral("显示 %1 / %2 项")).arg(visibleCount).arg(static_cast<int>(m->rows.size()));
        parts << ks::i18n::sourceText(QStringLiteral("共 %1")).arg(QString::fromStdString(ks::network::FormatByteCount(visibleBytes)));
        parts << ks::i18n::sourceText(QStringLiteral("退出时删除 %1 项"))
            .arg(static_cast<qulonglong>(ks::persist::ExitQueue::instance().size()));
        const QString sampledText = QDateTime::fromMSecsSinceEpoch(m->result->sampledAtUnixMs).toString(QStringLiteral("HH:mm:ss"));
        parts << ks::i18n::sourceText(QStringLiteral("检查于 %1")).arg(sampledText);
        if (m->result->unreadableCount > 0)
        {
            parts << ks::i18n::sourceText(QStringLiteral("%1 处位置无法读取，可能需要管理员")).arg(m->result->unreadableCount);
        }
        m->summary->setText(parts.join(QStringLiteral(" · ")));
    }

    // removeOperation：见头文件。
    AsyncOperation* PersistenceManagerPage::removeOperation() const
    {
        return m->remove;
    }

    // ownerNavigator：见头文件。
    const PersistenceOwnerNavigator& PersistenceManagerPage::ownerNavigator() const
    {
        return m->navigator;
    }

    // setStatusText：见头文件。
    void PersistenceManagerPage::setStatusText(const QString& text)
    {
        setStatusProducer([text]() { return text; });
    }

    // setStatusProducer：见头文件。
    void PersistenceManagerPage::setStatusProducer(std::function<QString()> producer)
    {
        m->statusProducer = std::move(producer);
        m->status->setText(m->statusProducer ? m->statusProducer() : QString());
    }

    // exeDirectory：见头文件。
    const std::wstring& PersistenceManagerPage::exeDirectory() const
    {
        return m->exeDir;
    }

    // listViewport：见头文件。
    QWidget* PersistenceManagerPage::listViewport() const
    {
        return m->table != nullptr ? m->table->viewport() : nullptr;
    }

    // isRescueInstance：见头文件。
    bool PersistenceManagerPage::isRescueInstance() const
    {
        const QCoreApplication* application = QCoreApplication::instance();
        return application != nullptr && application->property("ksword_rescue_desktop").toBool();
    }

    // isElevated：见头文件。
    bool PersistenceManagerPage::isElevated() const
    {
        return m->elevated;
    }

    // isRemoveRunning：见头文件。
    bool PersistenceManagerPage::isRemoveRunning() const
    {
        return m->removeRunning;
    }

    // setRemoveRunning：见头文件。删除开始时取消正在进行的检查（结果会过期，删除完成后重新检查）。
    void PersistenceManagerPage::setRemoveRunning(const bool running)
    {
        m->removeRunning = running;
        if (running && m->scanning)
        {
            m->scan->cancel();
            m->scanning = false;
            m->progress->finish();
            applyRowFilter();
        }
        refreshSummary();
        refreshSelection();
    }
}
