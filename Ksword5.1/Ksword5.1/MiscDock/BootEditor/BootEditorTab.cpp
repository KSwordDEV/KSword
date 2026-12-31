#include "BootEditorTab.h"
#include "BootEditorSearchText.h"
#include "../../UI/AsyncOperation.h"
#include "../../UI/InlineProgressStrip.h"
#include "../../UI/InlineProgressRun.h"
#include "../../Internationalization/LanguageManager.h"
#include "../../UI/TableContextMenu.h"
#include "../../UI/FlowLayout.h"
#include "../../UI/PageControlStyle.h"
#include "../../UI/PrimaryPageStyle.h"
#include "../../UI/ParameterWorkspace.h"
#include "../../UI/ToolbarMetrics.h"
#include "../../UI/CodeTextEdit.h"

#include "../../Framework/PrivilegeElevationPrompt.h"
#include "../../UI/VisibleTableWidget.h"

#include "../../theme.h"

#include <QApplication>
#include <QAbstractItemView>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDateTime>
#include <QFileDialog>
#include <QFormLayout>
#include <QGroupBox>
#include <QHeaderView>
#include <QIcon>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QShowEvent>
#include <QSpinBox>
#include <QSplitter>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QTextCursor>
#include <QTimer>
#include <QToolButton>
#include <QVBoxLayout>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>
#include <initializer_list>

// 可搜索文字表与页面构造共用 BootEditorSearchText.h，这里只引入需要的名字。
using ks::misc::boot_editor::BootSearchText;
using ks::misc::boot_editor::bootSearchEntry;
using ks::misc::boot_editor::bootSearchHeaders;
using ks::misc::boot_editor::bootSearchSource;
using ks::misc::boot_editor::bootSearchTarget;

namespace
{
    // 列索引常量：
    // - 统一定义条目表格列顺序；
    // - 避免代码中散落魔法数字。
    constexpr int kColumnIdentifier = 0;
    constexpr int kColumnDescription = 1;
    constexpr int kColumnType = 2;
    constexpr int kColumnDevice = 3;
    constexpr int kColumnPath = 4;
    constexpr int kColumnFlags = 5;

    // kDefaultCommandTimeoutMs：
    // - bcdedit 执行超时时间（毫秒）；
    // - 避免命令异常挂起导致 UI 长时间阻塞。
    constexpr int kDefaultCommandTimeoutMs = 30000;

    // buildBlueToolButtonStyle：
    // - 统一工具栏图标按钮风格；
    // - 与项目蓝色主题保持一致。
    QString buildBlueToolButtonStyle()
    {
        return KswordTheme::ThemedButtonStyle();
    }

    // isCurrentProcessElevated：
    // - 检查当前进程是否为管理员权限；
    // - 用于顶部提示“是否可能执行成功”。
    bool isCurrentProcessElevated()
    {
        HANDLE tokenHandle = nullptr;
        if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &tokenHandle) == FALSE)
        {
            return false;
        }

        TOKEN_ELEVATION tokenElevation{};
        DWORD returnLength = 0;
        const BOOL queryOk = ::GetTokenInformation(
            tokenHandle,
            TokenElevation,
            &tokenElevation,
            sizeof(tokenElevation),
            &returnLength);
        ::CloseHandle(tokenHandle);
        return queryOk != FALSE && tokenElevation.TokenIsElevated != 0;
    }

    // buildSafeBootModeText：
    // - 把 safeboot 文本转为可展示中文；
    // - 提升列表阅读效率。
    QString buildSafeBootModeText(const QString& safeBootValueText)
    {
        const QString normalizedText = safeBootValueText.trimmed().toLower();
        if (normalizedText == QStringLiteral("minimal"))
        {
            return QStringLiteral("安全模式-最小");
        }
        if (normalizedText == QStringLiteral("network"))
        {
            return QStringLiteral("安全模式-网络");
        }
        if (normalizedText.isEmpty())
        {
            return QStringLiteral("正常启动");
        }
        return QStringLiteral("安全模式-%1").arg(safeBootValueText);
    }
}

// coldSearchBody：
// - 作用：页面尚未构造时，向全局搜索提供本页真实可搜索文字及其目标 objectName；
// - 调用方式：MiscDock::navigationCatalog 在引导页未创建时调用；
// - 入参：无；
// - 返回：按页面阅读顺序排列的搜索正文记录。
QVector<ks::ui::PageSearchBodyText> BootEditorTab::coldSearchBody()
{
    QVector<ks::ui::PageSearchBodyText> body;
    body.reserve(static_cast<int>(BootSearchText::Count));
    const auto text = [](BootSearchText id) { return ks::i18n::sourceText(bootSearchSource(id)); };
    const auto append = [&body, &text](BootSearchText id, const QStringList& groups = {}) {
        body.append({text(id), bootSearchTarget(id), groups, bootSearchEntry(id).mnemonic});
    };
    // appendSection：先登记分区标题，再按分区归属登记其中的说明、标签、占位与选项。
    const auto appendSection = [&append, &text](BootSearchText section, std::initializer_list<BootSearchText> members) {
        append(section);
        const QStringList groups{text(section)};
        for (const BootSearchText id : members)
        {
            append(id, groups);
        }
    };

    // 顶部工具栏。
    append(BootSearchText::Filter);
    append(isCurrentProcessElevated() ? BootSearchText::Admin : BootSearchText::NonAdmin);

    // 左列分区：目标条目、菜单显示、启动文件位置、启动管理器。
    appendSection(BootSearchText::TargetSection, {BootSearchText::TargetNote,
        BootSearchText::IdentifierCaption, BootSearchText::Identifier, BootSearchText::IdentifierHelp,
        BootSearchText::TypeCaption, BootSearchText::Type});
    appendSection(BootSearchText::Basic, {BootSearchText::BasicNote,
        BootSearchText::DescriptionCaption, BootSearchText::DescriptionPlaceholder, BootSearchText::DescriptionHelp,
        BootSearchText::LocaleCaption, BootSearchText::LocalePlaceholder, BootSearchText::LocaleHelp,
        BootSearchText::PolicyCaption, BootSearchText::PolicyUnchanged, BootSearchText::PolicyStandard,
        BootSearchText::PolicyLegacy});
    appendSection(BootSearchText::LocationSection, {BootSearchText::LocationNote,
        BootSearchText::DeviceCaption, BootSearchText::DevicePlaceholder, BootSearchText::DeviceHelp,
        BootSearchText::PathCaption, BootSearchText::PathPlaceholder, BootSearchText::PathHelp,
        BootSearchText::OsDeviceCaption, BootSearchText::OsDevicePlaceholder, BootSearchText::OsDeviceHelp,
        BootSearchText::SystemRootCaption, BootSearchText::SystemRootPlaceholder, BootSearchText::SystemRootHelp});
    appendSection(BootSearchText::BootMgrSection, {BootSearchText::BootMgrNote,
        BootSearchText::TimeoutCaption, BootSearchText::TimeoutHelp});

    // 右列分区：安全与调试默认展开，正文可搜索；诊断与恢复为常驻分区。
    appendSection(BootSearchText::FlagsSection, {BootSearchText::FlagsNote,
        BootSearchText::TestSigning, BootSearchText::TestSigningHelp,
        BootSearchText::NoIntegrity, BootSearchText::NoIntegrityHelp,
        BootSearchText::Debug, BootSearchText::DebugHelp,
        BootSearchText::NxCaption, BootSearchText::NxUnchanged, BootSearchText::NxOptIn,
        BootSearchText::NxOptOut, BootSearchText::NxAlwaysOn, BootSearchText::NxAlwaysOff});
    appendSection(BootSearchText::RecoverySection, {BootSearchText::RecoveryNote,
        BootSearchText::BootLog, BootSearchText::BootLogHelp,
        BootSearchText::BaseVideo, BootSearchText::BaseVideoHelp,
        BootSearchText::Recovery, BootSearchText::RecoveryHelp,
        BootSearchText::SafeCaption, BootSearchText::SafeOff, BootSearchText::SafeMinimal,
        BootSearchText::SafeNetwork, BootSearchText::SafeShell});

    // 默认折叠的传统引导与自定义命令只登记标题，收起时正文按原规则不可跳转。
    append(BootSearchText::LegacySection);
    append(BootSearchText::CustomSection);

    // 固定动作栏与结果区。
    for (const auto id : {BootSearchText::ApplyEntry, BootSearchText::ApplyTimeout, BootSearchText::Reload,
        BootSearchText::HeaderIdentifier, BootSearchText::HeaderDescription, BootSearchText::HeaderType,
        BootSearchText::HeaderDevice, BootSearchText::HeaderPath, BootSearchText::HeaderState,
        BootSearchText::Output, BootSearchText::Status})
    {
        append(id);
    }
    return body;
}

BootEditorTab::BootEditorTab(QWidget* parent)
    : QWidget(parent)
{
    // 构造期只搭 UI：
    // - 首轮 BCD 枚举挪到 showEvent，避免“杂项”页一被创建就去拉起 bcdedit；
    // - 状态栏保持 initializeUi 写入的“尚未加载”，语义与真实状态一致。
    initializeUi();
    initializeConnections();

    // 进度行：插在顶部工具栏下方，默认隐藏不占位；左右留白与底部状态行一致。
    // 只读枚举与 bcdedit 命令批次共用这一条，各自用轮次号收尾，旧轮次不会隐藏新轮次。
    m_progressStrip = new ks::ui::InlineProgressStrip(this);
    m_progressStrip->setContentsMargins(16, 0, 16, 0);
    const int toolbarIndex = m_rootLayout->indexOf(m_toolbarWidget);
    m_rootLayout->insertWidget(toolbarIndex >= 0 ? toolbarIndex + 1 : 0, m_progressStrip, 0);

    m_commandOperation = new ks::ui::AsyncOperation(this);
    m_commandOperation->setStateChangedCallback([this]() {
        if (m_commandPending && !m_commandOperation->isInFlight())
        {
            // 命令批次未返回回执就结束：按所有者收起本批次的进度行。
            ks::ui::FinishInlineProgressOwner(m_progressStrip, QStringLiteral("boot_command"));
            setBcdCommandBusy(false);
            m_statusLabel->setText(ks::i18n::text(QStringLiteral("misc.async.receipt_missing"), QStringLiteral("后台任务未返回有效回执，请刷新状态。")));
        }
    });
}

// showEvent：
// - 作用：页面首次真正可见时排队一次 BCD 枚举，之后的显示/隐藏不再重复触发。
// - 入参 event：Qt 显示事件，透传给基类。
// - 返回：无。
void BootEditorTab::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);

    if (m_firstShowHandled)
    {
        return;
    }

    m_firstShowHandled = true;

    // 延后到下一轮事件循环：保证页面先完成首帧绘制，再排队后台枚举。
    QTimer::singleShot(0, this, [this]()
        {
            refreshBcdEntries();
        });
}

void BootEditorTab::initializeUi()
{
    // 根布局：
    // - 顶部工具栏；
    // - 中部上方条目表与下方三栏编辑区；
    // - 底部状态摘要。
    m_rootLayout = new QVBoxLayout(this);
    // ParameterWorkspace 已自带 16px 留白，外层只提供阅读基线。
    ks::ui::StyleWorkspacePage(this, 0);
    m_rootLayout->setSpacing(6);

    initializeToolbar();
    initializeCenterPane();

    m_statusLabel = new QLabel(bootSearchSource(BootSearchText::Status), this);
    m_statusLabel->setObjectName(bootSearchTarget(BootSearchText::Status));
    m_statusLabel->setWordWrap(true);
    m_statusLabel->setContentsMargins(16, 0, 16, 0);
    m_rootLayout->addWidget(m_statusLabel);
}

void BootEditorTab::initializeToolbar()
{
    // 顶部工具栏主要承载“高频全局操作”。
    m_toolbarWidget = new QWidget(this);
    // 逐页引导目标：顶部引导项操作工具栏（导出、导入、删除、设为默认等）。
    m_toolbarWidget->setProperty("ks_tour_target", QStringLiteral("ks_boot_toolbar"));
    // 控件间距 8px、行距 6px；宽度不够时整项换到下一行，按钮文字不被裁切。
    m_toolbarLayout = new ks::ui::FlowLayout(m_toolbarWidget, 0, 8, 6);
    m_toolbarLayout->setContentsMargins(16, 12, 16, 12);
    ks::ui::StylePrimaryToolbar(m_toolbarWidget);
    m_rootLayout->addWidget(m_toolbarWidget);

    // btnFactory：
    // - 统一构建带图标、tooltip 与蓝色主题的图标按钮；
    // - 避免按钮初始化逻辑重复。
    const auto btnFactory = [this](const QString& iconPath, const QString& tooltipText) -> QToolButton*
        {
            QToolButton* button = new QToolButton(m_toolbarWidget);
            button->setIcon(QIcon(iconPath));
            button->setToolTip(tooltipText);
            button->setStyleSheet(buildBlueToolButtonStyle());
            button->setAutoRaise(false);
            button->setIconSize(QSize(16, 16));
            return button;
        };

    m_refreshButton = btnFactory(QStringLiteral(":/Icon/process_refresh.svg"), QStringLiteral("刷新 BCD 枚举"));
    m_exportButton = btnFactory(QStringLiteral(":/Icon/log_export.svg"), QStringLiteral("导出当前 BCD 存储"));
    m_importButton = btnFactory(QStringLiteral(":/Icon/codeeditor_open.svg"), QStringLiteral("导入 BCD 存储"));
    m_copyEntryButton = btnFactory(QStringLiteral(":/Icon/process_copy_row.svg"), QStringLiteral("复制当前引导项"));
    m_deleteEntryButton = btnFactory(QStringLiteral(":/Icon/process_terminate.svg"), QStringLiteral("删除当前引导项"));
    m_setDefaultButton = btnFactory(QStringLiteral(":/Icon/process_priority.svg"), QStringLiteral("设为默认启动项"));
    m_bootOnceButton = btnFactory(QStringLiteral(":/Icon/process_start.svg"), QStringLiteral("下一次启动使用该项"));
    m_copyRowButton = btnFactory(QStringLiteral(":/Icon/log_copy.svg"), QStringLiteral("复制当前行概要"));

    // showButtonText：
    // - 作用：给改动启动配置的按钮加上可见文字，图标与 tooltip 保留；
    // - 入参 button 为目标按钮，text 为按钮文字；无返回值，宽度由工具行规则按文字计算。
    const auto showButtonText = [](QToolButton* button, const QString& text)
        {
            button->setText(text);
            button->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        };
    showButtonText(m_deleteEntryButton, QStringLiteral("删除引导项"));
    showButtonText(m_setDefaultButton, QStringLiteral("设为默认"));
    showButtonText(m_bootOnceButton, QStringLiteral("仅下次启动"));

    m_toolbarLayout->addWidget(m_refreshButton);
    m_toolbarLayout->addWidget(m_exportButton);
    m_toolbarLayout->addWidget(m_importButton);
    m_toolbarLayout->addWidget(m_copyEntryButton);
    m_toolbarLayout->addWidget(m_deleteEntryButton);
    m_toolbarLayout->addWidget(m_setDefaultButton);
    m_toolbarLayout->addWidget(m_bootOnceButton);
    m_toolbarLayout->addWidget(m_copyRowButton);

    m_filterEdit = new QLineEdit(m_toolbarWidget);
    m_filterEdit->setObjectName(bootSearchTarget(BootSearchText::Filter));
    m_filterEdit->setPlaceholderText(bootSearchSource(BootSearchText::Filter));
    m_filterEdit->setClearButtonEnabled(true);
    m_filterEdit->setToolTip(QStringLiteral("输入关键字实时过滤引导条目"));
    ks::ui::StyleSearchField(m_filterEdit);
    m_filterEdit->setMinimumWidth(240); // 换行布局按最小宽度给位置，保证占位说明完整可读。
    m_toolbarLayout->addWidget(m_filterEdit);

    // m_adminHintLabel：
    // - 明确提示 bcdedit 是否具备执行前提；
    // - 降低“点击后命令失败”的困惑。
    m_adminHintLabel = new QLabel(m_toolbarWidget);
    m_adminHintLabel->setObjectName(bootSearchTarget(BootSearchText::Admin));
    const bool elevated = isCurrentProcessElevated();
    m_adminHintLabel->setText(
        elevated
        ? bootSearchSource(BootSearchText::Admin)
        : bootSearchSource(BootSearchText::NonAdmin));
    // 管理员态改用 palette(highlight) 动态取色，主题切换时自动跟随；
    // 非管理员态保留语义警告橙，它本来就该在深浅色下都是同一个橙。
    m_adminHintLabel->setStyleSheet(
        elevated
        ? QStringLiteral("color:%1;font-weight:600;")
            .arg(KswordTheme::PrimaryBlueHex)
        : QStringLiteral("color:%1;font-weight:600;")
            .arg(KswordTheme::WarningColor().name(QColor::HexRgb)));
    m_toolbarLayout->addWidget(m_adminHintLabel);
    ks::ui::NormalizeToolbarLayout(m_toolbarLayout);
}

void BootEditorTab::initializeCenterPane()
{
    // 参数表单占左侧，条目选择器与命令回执在右侧共享高度。
    auto* workspace = new ks::ui::ParameterWorkspace(this, 500);
    workspace->useWideParameterLayout(60);
    m_rootLayout->addWidget(workspace, 1);
    m_mainSplitter = new QSplitter(Qt::Vertical, workspace);
    m_mainSplitter->setChildrenCollapsible(false);
    workspace->results()->addWidget(m_mainSplitter, 1);

    // 上方表格：展示当前 BCD 条目列表。
    m_entryTable = new ks::ui::VisibleTableWidget(m_mainSplitter);
    m_entryTable->setObjectName(bootSearchTarget(BootSearchText::HeaderIdentifier));
    // BCD 条目是编辑选择器，页面已有存储导入导出与行复制，不增快照栏。
    ks::ui::SetTableActionBarMode(m_entryTable, ks::ui::TableActionBarMode::None);
    m_entryTable->setColumnCount(6);
    m_entryTable->setHorizontalHeaderLabels(bootSearchHeaders());
    m_entryTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_entryTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_entryTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_entryTable->setAlternatingRowColors(true);
    m_entryTable->setContextMenuPolicy(Qt::CustomContextMenu);
    m_entryTable->verticalHeader()->setVisible(false);
    m_entryTable->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);

    // 表头宽度策略：
    // - 描述与路径列可伸展；
    // - 其余列按内容自适应。
    QHeaderView* entryHeader = m_entryTable->horizontalHeader();
    entryHeader->setStretchLastSection(false);
    entryHeader->setSectionResizeMode(kColumnIdentifier, QHeaderView::ResizeToContents);
    entryHeader->setSectionResizeMode(kColumnDescription, QHeaderView::Stretch);
    entryHeader->setSectionResizeMode(kColumnType, QHeaderView::ResizeToContents);
    entryHeader->setSectionResizeMode(kColumnDevice, QHeaderView::ResizeToContents);
    entryHeader->setSectionResizeMode(kColumnPath, QHeaderView::Stretch);
    entryHeader->setSectionResizeMode(kColumnFlags, QHeaderView::ResizeToContents);

    // 参数区由 BootEditorTab.Parameters.cpp 按用途分区搭建；这里只保存工作区指针。
    m_editorPane = workspace;
    m_workspace = workspace;
    m_editorPaneLayout = workspace->parameters();
    QWidget* outputEditorColumn = new QWidget(m_mainSplitter);
    QVBoxLayout* outputEditorLayout = new QVBoxLayout(outputEditorColumn);
    outputEditorLayout->setContentsMargins(0, 0, 0, 0);
    outputEditorLayout->setSpacing(6);

    // 原始输出位于右侧条目表下方，不再占用参数栏或产生第三个窄列。
    QGroupBox* outputGroup = new QGroupBox(bootSearchSource(BootSearchText::Output), outputEditorColumn);
    outputGroup->setObjectName(bootSearchTarget(BootSearchText::Output));
    ks::ui::StylePrimaryGroup(outputGroup);
    QVBoxLayout* outputLayout = new QVBoxLayout(outputGroup);
    outputLayout->setContentsMargins(8, 8, 8, 8);
    outputLayout->setSpacing(4);

    m_rawOutputEdit = new CodeTextEdit(outputGroup);
    static_cast<CodeTextEdit*>(m_rawOutputEdit)->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
    m_rawOutputEdit->setReadOnly(true);
    m_rawOutputEdit->setPlaceholderText(QStringLiteral("这里显示 bcdedit 原始输出与命令执行日志。"));
    m_rawOutputEdit->setMinimumHeight(180);
    outputLayout->addWidget(m_rawOutputEdit);
    ks::ui::StyleParameterSection(outputGroup);
    outputEditorLayout->addWidget(outputGroup, 1);

    // 右侧表格优先保证条目可读，下方保留命令输出的连续观察区域。
    m_mainSplitter->setStretchFactor(0, 6);
    m_mainSplitter->setStretchFactor(1, 5);
    m_mainSplitter->setSizes(QList<int>{ 380, 320 });

    // 按用途分区的参数正文与固定动作栏；控件指针与原写回流程保持不变。
    initializeParameterSections(workspace);

    // 首份 bcdedit 回执到达前显示读取中的空态，区分“正在读取”与“没有条目”。
    workspace->setResultsPlaceholder(QStringLiteral("正在读取 BCD 条目…"));
    workspace->finish();
}

void BootEditorTab::initializeConnections()
{
    connect(m_refreshButton, &QToolButton::clicked, this, [this]()
        {
            refreshBcdEntries();
        });
    connect(m_exportButton, &QToolButton::clicked, this, [this]()
        {
            exportBcdStore();
        });
    connect(m_importButton, &QToolButton::clicked, this, [this]()
        {
            if (!ks::ui::isCurrentProcessElevated())
            {
                (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("导入 BCD 存储"));
                return;
            }
            importBcdStore();
        });
    connect(m_copyEntryButton, &QToolButton::clicked, this, [this]()
        {
            if (!ks::ui::isCurrentProcessElevated())
            {
                (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("复制 BCD 启动项"));
                return;
            }
            createCopyFromSelectedEntry();
        });
    connect(m_deleteEntryButton, &QToolButton::clicked, this, [this]()
        {
            if (!ks::ui::isCurrentProcessElevated())
            {
                (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("删除 BCD 启动项"));
                return;
            }
            deleteSelectedEntry();
        });
    connect(m_setDefaultButton, &QToolButton::clicked, this, [this]()
        {
            if (!ks::ui::isCurrentProcessElevated())
            {
                (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("设置默认 BCD 启动项"));
                return;
            }
            setSelectedAsDefaultEntry();
        });
    connect(m_bootOnceButton, &QToolButton::clicked, this, [this]()
        {
            if (!ks::ui::isCurrentProcessElevated())
            {
                (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("设置一次性 BCD 启动项"));
                return;
            }
            addSelectedToBootSequence();
        });
    connect(m_copyRowButton, &QToolButton::clicked, this, [this]()
        {
            copySelectedRowToClipboard();
        });
    connect(m_filterEdit, &QLineEdit::textChanged, this, [this](const QString&)
        {
            rebuildEntryTable();
        });
    connect(m_applyEntryButton, &QPushButton::clicked, this, [this]()
        {
            if (!ks::ui::isCurrentProcessElevated())
            {
                (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("应用 BCD 启动项修改"));
                return;
            }
            applySelectedEntryChanges();
        });
    connect(m_applyBootMgrButton, &QPushButton::clicked, this, [this]()
        {
            if (!ks::ui::isCurrentProcessElevated())
            {
                (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("应用 BCD 启动管理器修改"));
                return;
            }
            applyBootManagerChanges();
        });
    connect(m_setLegacyForSelectedButton, &QPushButton::clicked, this, [this]()
        {
            if (!ks::ui::isCurrentProcessElevated())
            {
                (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("设置 Legacy 启动菜单策略"));
                return;
            }
            setLegacyBootForSelectedEntry();
        });
    connect(m_setLegacyForDefaultButton, &QPushButton::clicked, this, [this]()
        {
            if (!ks::ui::isCurrentProcessElevated())
            {
                (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("设置默认项 Legacy 启动菜单策略"));
                return;
            }
            setLegacyBootForDefaultEntry();
        });
    connect(m_setStandardForSelectedButton, &QPushButton::clicked, this, [this]()
        {
            if (!ks::ui::isCurrentProcessElevated())
            {
                (void)ks::ui::requestAdministratorRestartForFeature(this, QStringLiteral("设置 Standard 启动菜单策略"));
                return;
            }
            setStandardBootForSelectedEntry();
        });
    connect(m_reloadOneButton, &QPushButton::clicked, this, [this]()
        {
            syncEditorFromSelection();
        });
    connect(m_runCustomCommandButton, &QPushButton::clicked, this, [this]()
        {
            executeCustomCommand();
        });
    connect(m_entryTable, &QTableWidget::itemSelectionChanged, this, [this]()
        {
            syncEditorFromSelection();
        });
    connect(m_entryTable, &QTableWidget::customContextMenuRequested, this, [this](const QPoint& localPos)
        {
            QMenu menu(m_entryTable);
            // 显式填充菜单背景，避免浅色模式下继承透明样式出现黑底。
            menu.setStyleSheet(KswordTheme::ContextMenuStyle());
            QAction* copyRowAction = menu.addAction(QIcon(QStringLiteral(":/Icon/log_copy.svg")), QStringLiteral("复制当前行"));
            // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
            ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
            QAction* selectedAction = menu.exec(m_entryTable->viewport()->mapToGlobal(localPos));
            if (selectedAction == copyRowAction)
            {
                copySelectedRowToClipboard();
            }
        });
}

BootEditorTab::~BootEditorTab()
{
    m_commandOperation->close();
}

void BootEditorTab::refreshBcdEntries()
{
    if (m_commandPending) return;
    const BcdCommandResult enumResult = runBcdEdit(
        QStringList{ QStringLiteral("/enum"), QStringLiteral("all"), QStringLiteral("/v") },
        kDefaultCommandTimeoutMs,
        QStringLiteral("枚举全部 BCD 条目"));
    if (enumResult.pending)
    {
        return;
    }
    appendCommandLog(QStringLiteral("bcdedit /enum all /v"), enumResult);

    applyBcdEnumResult(enumResult);
}

void BootEditorTab::applyBcdEnumResult(const BcdCommandResult& enumResult)
{
    // 无论成功或失败都已有可展示的回执（条目表或原始输出），关闭“正在读取”空态。
    markResultsReady();

    if (!enumResult.startSucceeded || enumResult.timeout || enumResult.exitCode != 0)
    {
        // 刷新失败时必须清空缓存：
        // - 防止默认项缓存残留导致后续“默认项操作”误写到过期目标；
        // - 同时清空原始枚举文本，避免界面继续展示旧数据。
        m_entryList.clear();
        m_defaultIdentifierText.clear();
        m_lastEnumRawText.clear();
        rebuildEntryTable();
        clearEditorForNoSelection();

        const QString trimmedErrorText = enumResult.mergedOutputText.trimmed();
        if (trimmedErrorText.contains(QStringLiteral("Access is denied"), Qt::CaseInsensitive)
            || trimmedErrorText.contains(QStringLiteral("拒绝访问"), Qt::CaseInsensitive))
        {
            m_statusLabel->setText(QStringLiteral("状态：读取 BCD 失败（访问被拒绝，请以管理员运行）。"));
        }
        else
        {
            m_statusLabel->setText(QStringLiteral("状态：读取 BCD 失败，请查看原始输出。"));
        }
        return;
    }

    m_lastEnumRawText = enumResult.mergedOutputText;
    m_entryList = parseBcdEnumOutput(enumResult.mergedOutputText);

    // 读取默认启动项：优先从 {bootmgr} 的 default 字段获取。
    m_defaultIdentifierText.clear();
    for (const BcdEntry& entry : m_entryList)
    {
        if (!entry.isBootManager)
        {
            continue;
        }
        m_defaultIdentifierText = readElementValue(entry, QStringList{
            QStringLiteral("default"),
            QStringLiteral("默认")
            });
        break;
    }

    const QString defaultIdLowerText = m_defaultIdentifierText.trimmed().toLower();
    for (BcdEntry& entry : m_entryList)
    {
        if (!defaultIdLowerText.isEmpty()
            && entry.identifierText.trimmed().compare(defaultIdLowerText, Qt::CaseInsensitive) == 0)
        {
            entry.isDefault = true;
        }
    }

    rebuildEntryTable();

    if (m_entryTable->rowCount() > 0)
    {
        m_entryTable->selectRow(0);
    }
    else
    {
        clearEditorForNoSelection();
    }
    updateStatusSummary();
}

void BootEditorTab::rebuildEntryTable()
{
    m_entryTable->setRowCount(0);

    int visibleCount = 0;
    for (int index = 0; index < static_cast<int>(m_entryList.size()); ++index)
    {
        const BcdEntry& entry = m_entryList[static_cast<std::size_t>(index)];
        if (!entryMatchesFilter(entry))
        {
            continue;
        }

        const int rowIndex = visibleCount++;
        m_entryTable->insertRow(rowIndex);

        const QString descriptionText = readElementValue(entry, QStringList{
            QStringLiteral("description"),
            QStringLiteral("描述")
            });
        const QString deviceText = readElementValue(entry, QStringList{
            QStringLiteral("device"),
            QStringLiteral("设备")
            });
        const QString pathText = readElementValue(entry, QStringList{
            QStringLiteral("path"),
            QStringLiteral("路径")
            });
        const QString safeBootText = readElementValue(entry, QStringList{
            QStringLiteral("safeboot")
            });

        QStringList flagTextList;
        if (entry.isBootManager) { flagTextList.push_back(QStringLiteral("BOOTMGR")); }
        if (entry.isCurrent) { flagTextList.push_back(QStringLiteral("当前")); }
        if (entry.isDefault) { flagTextList.push_back(QStringLiteral("默认")); }
        if (!safeBootText.trimmed().isEmpty())
        {
            flagTextList.push_back(buildSafeBootModeText(safeBootText));
        }

        auto makeItem = [index](const QString& text) -> QTableWidgetItem*
            {
                QTableWidgetItem* item = new QTableWidgetItem(text);
                item->setData(Qt::UserRole, index);
                return item;
            };

        m_entryTable->setItem(rowIndex, kColumnIdentifier, makeItem(entry.identifierText));
        m_entryTable->setItem(rowIndex, kColumnDescription, makeItem(descriptionText));
        m_entryTable->setItem(rowIndex, kColumnType, makeItem(entry.objectTypeText));
        m_entryTable->setItem(rowIndex, kColumnDevice, makeItem(deviceText));
        m_entryTable->setItem(rowIndex, kColumnPath, makeItem(pathText));
        m_entryTable->setItem(rowIndex, kColumnFlags, makeItem(flagTextList.join(QStringLiteral(" | "))));
    }

    updateStatusSummary();
}

void BootEditorTab::syncEditorFromSelection()
{
    const BcdEntry* selectedEntry = currentEntry();
    if (selectedEntry == nullptr)
    {
        clearEditorForNoSelection();
        return;
    }

    m_identifierValueLabel->setText(selectedEntry->identifierText);
    m_typeValueLabel->setText(selectedEntry->objectTypeText);
    m_descriptionEdit->setText(readElementValue(*selectedEntry, QStringList{
        QStringLiteral("description"),
        QStringLiteral("描述")
        }));
    m_deviceEdit->setText(readElementValue(*selectedEntry, QStringList{
        QStringLiteral("device"),
        QStringLiteral("设备")
        }));
    m_osDeviceEdit->setText(readElementValue(*selectedEntry, QStringList{
        QStringLiteral("osdevice")
        }));
    m_pathEdit->setText(readElementValue(*selectedEntry, QStringList{
        QStringLiteral("path"),
        QStringLiteral("路径")
        }));
    m_systemRootEdit->setText(readElementValue(*selectedEntry, QStringList{
        QStringLiteral("systemroot")
        }));
    m_localeEdit->setText(readElementValue(*selectedEntry, QStringList{
        QStringLiteral("locale")
        }));

    // bootmenupolicy：没有值时默认“不修改”。
    const QString bootMenuPolicyText = readElementValue(*selectedEntry, QStringList{
        QStringLiteral("bootmenupolicy")
        }).trimmed();
    int policyIndex = m_bootMenuPolicyCombo->findData(bootMenuPolicyText);
    if (policyIndex < 0)
    {
        policyIndex = 0;
    }
    m_bootMenuPolicyCombo->setCurrentIndex(policyIndex);

    // nx：按不区分大小写匹配已知取值；没有值或取值不在列表中时显示“不修改”。
    const QString nxPolicyText = readElementValue(*selectedEntry, QStringList{
        QStringLiteral("nx")
        }).trimmed();
    int nxIndex = 0;
    for (int index = 1; index < m_nxPolicyCombo->count(); ++index)
    {
        const QString optionValue = m_nxPolicyCombo->itemData(index, Qt::UserRole).toString();
        if (!nxPolicyText.isEmpty() && optionValue.compare(nxPolicyText, Qt::CaseInsensitive) == 0)
        {
            nxIndex = index;
            break;
        }
    }
    m_nxPolicyCombo->setCurrentIndex(nxIndex);

    // timeout：优先从 bootmgr 中读取，当前条目没有时保留原值。
    int timeoutValue = m_timeoutSpin->value();
    for (const BcdEntry& entry : m_entryList)
    {
        if (!entry.isBootManager)
        {
            continue;
        }
        const QString timeoutText = readElementValue(entry, QStringList{
            QStringLiteral("timeout"),
            QStringLiteral("超时")
            }).trimmed();
        bool convertOk = false;
        const int convertedValue = timeoutText.toInt(&convertOk);
        if (convertOk)
        {
            timeoutValue = convertedValue;
        }
        break;
    }
    m_timeoutSpin->setValue(timeoutValue);

    // 布尔字段：统一按 yes/no、on/off 兼容读取。
    m_testSigningCheck->setChecked(readElementBool(
        *selectedEntry,
        QStringList{ QStringLiteral("testsigning") },
        false));
    m_noIntegrityCheck->setChecked(readElementBool(
        *selectedEntry,
        QStringList{ QStringLiteral("nointegritychecks") },
        false));
    m_debugCheck->setChecked(readElementBool(
        *selectedEntry,
        QStringList{ QStringLiteral("debug") },
        false));
    m_bootLogCheck->setChecked(readElementBool(
        *selectedEntry,
        QStringList{ QStringLiteral("bootlog") },
        false));
    m_baseVideoCheck->setChecked(readElementBool(
        *selectedEntry,
        QStringList{ QStringLiteral("basevideo") },
        false));
    m_recoveryEnabledCheck->setChecked(readElementBool(
        *selectedEntry,
        QStringList{ QStringLiteral("recoveryenabled") },
        true));

    // safeboot 模式：
    // - alternateshell 使用 safeboot + safebootalternateshell 组合判定。
    const QString safeBootText = readElementValue(*selectedEntry, QStringList{
        QStringLiteral("safeboot")
        }).trimmed().toLower();
    const bool alternateShellEnabled = readElementBool(
        *selectedEntry,
        QStringList{ QStringLiteral("safebootalternateshell") },
        false);
    int safeBootIndex = 0;
    if (safeBootText == QStringLiteral("minimal") && alternateShellEnabled)
    {
        safeBootIndex = 3;
    }
    else if (safeBootText == QStringLiteral("minimal"))
    {
        safeBootIndex = 1;
    }
    else if (safeBootText == QStringLiteral("network"))
    {
        safeBootIndex = 2;
    }
    m_safeBootCombo->setCurrentIndex(safeBootIndex);

    m_rawOutputEdit->setPlainText(selectedEntry->rawBlockText);
}

void BootEditorTab::clearEditorForNoSelection()
{
    m_identifierValueLabel->setText(QStringLiteral("-"));
    m_typeValueLabel->setText(QStringLiteral("-"));
    m_descriptionEdit->clear();
    m_deviceEdit->clear();
    m_osDeviceEdit->clear();
    m_pathEdit->clear();
    m_systemRootEdit->clear();
    m_localeEdit->clear();
    m_bootMenuPolicyCombo->setCurrentIndex(0);
    m_nxPolicyCombo->setCurrentIndex(0);
    m_safeBootCombo->setCurrentIndex(0);
    m_testSigningCheck->setChecked(false);
    m_noIntegrityCheck->setChecked(false);
    m_debugCheck->setChecked(false);
    m_bootLogCheck->setChecked(false);
    m_baseVideoCheck->setChecked(false);
    m_recoveryEnabledCheck->setChecked(true);
    m_rawOutputEdit->clear();
}

void BootEditorTab::updateStatusSummary()
{
    const int totalCount = static_cast<int>(m_entryList.size());
    const int visibleCount = m_entryTable->rowCount();
    QString statusText = QStringLiteral("状态：总条目 %1，筛选后 %2")
        .arg(totalCount)
        .arg(visibleCount);

    if (!m_defaultIdentifierText.trimmed().isEmpty())
    {
        statusText += QStringLiteral("，默认项 %1").arg(m_defaultIdentifierText.trimmed());
    }
    m_statusLabel->setText(statusText);
}

