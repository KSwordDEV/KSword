#include "../UI/StructuredFieldView.h"
// ============================================================
// MinidumpDock.cpp
// 作用：
// - 实现转储分析页的界面骨架与交互：
//   工具栏（路径 + 浏览 + 系统目录 + 解析 + 导出）、状态栏与结果页签；
// - 解析任务通过全局线程池执行，用 generation + 共享 owner 状态
//   防止过期结果回写与退出阶段竞态（与 ScannerDock 相同的模式）；
// - 表格渲染与报告生成的实现位于 MinidumpDock.Tables.cpp。
// ============================================================

#include "MinidumpDock.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PerfTrace.h"
#include "../UI/AsyncOperation.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/InlineProgressStrip.h"     // 解析链的页内阶段进度行。
#include "../UI/InlineProgressStripHost.h" // 进度行登记在页面名下，不扩充 MinidumpDock.h 成员。
#include "../UI/InlineProgressRun.h"       // 结果视图进度行被报告生成与表格填充共用，按轮次号区分。
#include "../UI/ParameterForm.h"           // 来源工具带的“转储文件 / 符号路径”字段行。

#include "../Framework.h"
#include "CrashHistory.h"
#include "DumpAnalyzer.h"
#include "DumpAutoCheck.h"
#include "DumpMemoryView.h"
#include "DumpPoolTag.h"
#include "DumpSymbolResolver.h"
#include "Internationalization/LanguageManager.h"
#include "MinidumpNavigation.h" // 页面登记表：“在转储分析中打开”跳转据此找到本页。
#include "MinidumpParser.h"
#include "UI/CodeEditorWidget.h"
#include "theme.h"

#include <QDateTime>
#include <QDesktopServices>
#include <QDir>
#include <QEvent>
#include <QFile>
#include <QSaveFile>
#include <QPointer>
#include <QFileDialog>
#include <QFileInfo>
#include <QHBoxLayout>
#include "../UI/PrimaryPageStyle.h"
#include "../UI/FlatButtonTheme.h"
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMetaObject>
#include <QPushButton>
#include <QStyle>
#include <QTabWidget>
#include <QShowEvent>
#include <QTableWidget>
#include <QTextBrowser>
#include <QThreadPool>
#include <QUrl>
#include <QVBoxLayout>

#include <exception>
#include <mutex>
#include <utility>

// MinidumpAsyncState 作用：把 worker 的回投目标放在共享互斥状态中。
// 析构前先清空 owner；worker 只有在同一把锁保护下才能提交 queued 调用，
// 从而消除应用退出阶段的接收者竞态。
struct MinidumpExportRequest
{
    std::shared_ptr<const ks::minidump::DumpParseResult> result;
    QString savePath;
    std::shared_ptr<const ks::ui::FieldDocument> document;
    std::function<QString(const QString&)> translate;
};

struct MinidumpExportResult
{
    QString savePath;
    QString errorText;
    bool ok = false;
};

struct MinidumpAsyncState
{
    std::mutex mutex;               // mutex：保护 owner 的读写。
    MinidumpDock* owner = nullptr;  // owner：结果回投的目标控件；析构后为空。
    ks::minidump::DumpCancellationToken cancellation; // One explicit parse request.
    ks::minidump::DumpCancellationToken historyCancellation; // historyCancellation：当前崩溃历史读取任务的取消标记。
};

namespace
{
    // parseProgressKey 作用：返回解析链进度行的登记名（登记对象挂在 MinidumpDock 下）。
    QString parseProgressKey()
    {
        return QStringLiteral("minidump_parse_progress");
    }

    // historyProgressKey 作用：返回“读取崩溃历史”进度行的登记名；与解析进度行分开，两者可同时显示。
    QString historyProgressKey()
    {
        return QStringLiteral("minidump_history_progress");
    }

    // exportProgressKey 作用：返回“导出解析报告”进度行的登记名。
    QString exportProgressKey()
    {
        return QStringLiteral("minidump_export_progress");
    }

    // finishStripByKey 作用：按登记名取回进度行并结束；未登记或已销毁时忽略，可重复调用。
    // 传入：owner 为页面；key 为登记名。
    void finishStripByKey(const QObject* const owner, const QString& key)
    {
        if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(owner, key))
        {
            strip->finish();
        }
    }

    // kParseStageCount：解析链的阶段数：解析文件、加载符号、归属池标记、读取崩溃历史。
    constexpr int kParseStageCount = 4;

    // parseStageProgress 作用：生成解析链某一阶段的进度描述。
    // 传入：stageIndex 为阶段序号（0 起）。
    // 传出：只带阶段信息的进度；阶段文字为中文源文，由进度行在界面线程翻译。
    ks::ui::AsyncProgress parseStageProgress(const int stageIndex)
    {
        ks::ui::AsyncProgress progress;
        switch (stageIndex)
        {
        case 0:
            progress.stageSource = QStringLiteral("正在解析转储文件");
            break;
        case 1:
            progress.stageSource = QStringLiteral("正在加载符号");
            break;
        case 2:
            progress.stageSource = QStringLiteral("正在归属池标记");
            break;
        default:
            progress.stageSource = QStringLiteral("正在读取崩溃历史");
            break;
        }
        progress.stageIndex = stageIndex;
        progress.stageCount = kParseStageCount;
        return progress;
    }

    // 枚举顺序必须与下方 kInitialBody 数组逐项一致。
    enum class InitialBodyText
    {
        PathLabel, PathPlaceholder, Browse, SystemDirectory, CrashHistory, Parse, Export,
        SymbolLabel, SymbolPlaceholder, Idle
    };
    struct InitialBodyEntry
    {
        const char* targetObjectName;
        const char* key;
        const char* fallback;
        bool mnemonic;
    };
    // The UI and cold search consume the same text/target definitions. No
    // result-page content is searchable before a real dump has been parsed.
    constexpr InitialBodyEntry kInitialBody[] = {
        {"ksword_minidump_path_label", "minidump.path.label", "转储文件", false},
        {"ksword_minidump_path_input", "minidump.path.placeholder",
            "选择要解析的转储文件（应用崩溃 .dmp / 蓝屏 Minidump / MEMORY.DMP）", false},
        {"ksword_minidump_browse", "minidump.action.browse", "浏览…", true},
        {"ksword_minidump_system_directory", "minidump.action.system_dir", "系统转储", true},
        // 无需转储即可查看的系统崩溃时间线入口，同样进入冷搜索正文。
        {"ksword_minidump_crash_history", "minidump.action.crash_history", "查看崩溃历史", true},
        {"ksword_minidump_parse", "minidump.action.parse", "解析", true},
        {"ksword_minidump_export", "minidump.action.export", "导出报告", true},
        {"ksword_minidump_symbol_label", "minidump.symbol.label", "符号路径", false},
        {"ksword_minidump_symbol_input", "minidump.symbol.placeholder",
            "留空则搜索转储所在目录与本机符号缓存；分号分隔可加自己的构建输出目录", false},
        {"ksword_minidump_status", "minidump.status.idle",
            "选择一个转储文件开始解析：支持应用崩溃 MDMP 与系统蓝屏 DMP。", false}
    };
    const InitialBodyEntry& initialBodyEntry(const InitialBodyText id)
    {
        return kInitialBody[static_cast<int>(id)];
    }
    QString initialBodyText(const InitialBodyText id)
    {
        const auto& entry = initialBodyEntry(id);
        return ks::i18n::text(QString::fromLatin1(entry.key), QString::fromUtf8(entry.fallback));
    }
    QString initialBodyObjectName(const InitialBodyText id)
    {
        return QString::fromLatin1(initialBodyEntry(id).targetObjectName);
    }
    // All encoding and file work is worker-owned. The writer adapter also permits
    // pure-value short-write/failure tests without touching a real filesystem.
    template<class Writer>
    bool writeExportBytes(Writer& file, const QByteArray& bytes, QString& errorText)
    {
        if (!file.open(QIODevice::WriteOnly))
        {
            errorText = file.errorString();
            return false;
        }
        qint64 offset = 0;
        while (offset < bytes.size())
        {
            const qint64 written = file.write(bytes.constData() + offset, bytes.size() - offset);
            if (written <= 0 || written > bytes.size() - offset)
            {
                errorText = file.errorString();
                file.cancelWriting();
                return false;
            }
            offset += written;
        }
        if (!file.commit())
        {
            errorText = file.errorString();
            return false;
        }
        return true;
    }


    // defaultDumpDirectory 作用：给文件选择器一个有意义的起始目录。
    // 优先系统蓝屏小型转储目录，其次 Windows 目录（MEMORY.DMP 所在），
    // 都不存在时回退用户主目录；返回本地风格路径。
    QString defaultDumpDirectory()
    {
        // systemRoot：SystemRoot 环境变量；服务化环境可能为空。
        const QString systemRoot = qEnvironmentVariable("SystemRoot", QStringLiteral("C:\\Windows"));
        const QString minidumpDir = systemRoot + QStringLiteral("\\Minidump");
        if (QFileInfo::exists(minidumpDir))
        {
            return QDir::toNativeSeparators(minidumpDir);
        }
        if (QFileInfo::exists(systemRoot))
        {
            return QDir::toNativeSeparators(systemRoot);
        }
        return QDir::toNativeSeparators(QDir::homePath());
    }
}

QVector<ks::ui::PageSearchBodyText> MinidumpDock::coldSearchBody()
{
    QVector<ks::ui::PageSearchBodyText> body;
    body.reserve(static_cast<qsizetype>(sizeof(kInitialBody) / sizeof(kInitialBody[0])));
    for (const auto& entry : kInitialBody)
    {
        body.append({ks::i18n::text(QString::fromLatin1(entry.key), QString::fromUtf8(entry.fallback)),
            QString::fromLatin1(entry.targetObjectName), {}, entry.mnemonic});
    }
    return body;
}

MinidumpDock::MinidumpDock(QWidget* parent)
    : QWidget(parent)
{
    // m_asyncState：与 worker 共享的生命周期状态，必须先于任何解析建立。
    m_asyncState = std::make_shared<MinidumpAsyncState>();
    m_asyncState->owner = this;
    buildUi();
    retranslateUi();
    const auto& idle = initialBodyEntry(InitialBodyText::Idle);
    setStatus(idle.key, idle.fallback);
    // 转储页头与结果共用整页外框，结果Tab本身不制造外圆，原8px留白保持一致。
    ks::ui::StyleWorkspaceContentFrame(this, 8);
    // 登记本页：其它页面的“在转储分析中打开”跳转据此把文件交给本页解析。
    ks::minidump::RegisterAnalyzerPage(this);
}

MinidumpDock::~MinidumpDock()
{
    // 先移除登记，之后排队中的跳转不会再访问正在销毁的页面。
    ks::minidump::UnregisterAnalyzerPage(this);
    // 页面销毁：解析进度行先收起，下面再按原逻辑取消在途解析与历史读取。
    if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(this, parseProgressKey()))
    {
        strip->finish();
    }
    if (m_reportBuildOperation != nullptr) m_reportBuildOperation->close();
    if (m_exportOperation != nullptr) m_exportOperation->close();
    // 加锁清空 owner：此后 worker 即使完成也不会再向本控件投递结果。
    std::lock_guard<std::mutex> lock(m_asyncState->mutex);
    m_asyncState->owner = nullptr;
    if (m_asyncState->cancellation)
    {
        m_asyncState->cancellation->store(true, std::memory_order_relaxed);
    }
    // 崩溃历史读取同样在页面销毁时取消，worker 在两次日志查询之间退出。
    if (m_asyncState->historyCancellation)
    {
        m_asyncState->historyCancellation->store(true, std::memory_order_relaxed);
    }
}

void MinidumpDock::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event != nullptr && event->type() == QEvent::LanguageChange)
    {
        retranslateUi();
    }
}

void MinidumpDock::buildUi()
{
    // rootLayout：承载路径工具条、状态提示与结果页签。
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(8, 8, 8, 8);
    rootLayout->setSpacing(0); // 来源、诊断状态与结果Tab连成同宽头部。

    // sourceToolbar：转储与符号来源集中在结果上方，不挤占各结果页工具栏。
    auto* sourceToolbar = new QWidget(this);
    auto* sourceLayout = new QVBoxLayout(sourceToolbar);
    sourceLayout->setContentsMargins(6, 4, 6, 6);
    sourceLayout->setSpacing(8);
    // sourceForm：“转储文件”“符号路径”两行字段，标签列对齐，每行下方一行释义；窄窗自动改为标签在上。
    auto* sourceForm = new ks::ui::ParameterForm(sourceToolbar);
    m_pathEdit = new QLineEdit(sourceForm);
    m_pathEdit->setObjectName(initialBodyObjectName(InitialBodyText::PathPlaceholder));
    m_pathEdit->setClearButtonEnabled(true);
    m_browseButton = new QPushButton(sourceForm);
    m_browseButton->setObjectName(initialBodyObjectName(InitialBodyText::Browse));
    m_systemDirButton = new QPushButton(sourceForm);
    m_systemDirButton->setObjectName(initialBodyObjectName(InitialBodyText::SystemDirectory));
    // 崩溃历史只读系统日志，不依赖转储文件，与浏览/系统转储同属“来源”一组。
    m_crashHistoryButton = new QPushButton(sourceForm);
    m_crashHistoryButton->setObjectName(initialBodyObjectName(InitialBodyText::CrashHistory));
    m_parseButton = new QPushButton(sourceForm);
    m_parseButton->setObjectName(initialBodyObjectName(InitialBodyText::Parse));
    m_exportButton = new QPushButton(sourceForm);
    m_exportButton->setObjectName(initialBodyObjectName(InitialBodyText::Export));
    // 图标：含义简单的按钮用标准图标表达，文字配合悬停释义。
    m_browseButton->setIcon(style()->standardIcon(QStyle::SP_DialogOpenButton));
    m_systemDirButton->setIcon(style()->standardIcon(QStyle::SP_DirIcon));
    m_crashHistoryButton->setIcon(style()->standardIcon(QStyle::SP_FileDialogDetailedView));
    m_parseButton->setIcon(style()->standardIcon(QStyle::SP_BrowserReload));
    m_exportButton->setIcon(style()->standardIcon(QStyle::SP_DialogSaveButton));
    m_exportButton->setEnabled(false);

    // pathField：路径输入占据剩余宽度，来源与解析/导出按钮紧跟在右侧，行高由表单统一。
    QWidget* pathField = ks::ui::ParameterForm::combineFields(
        { m_pathEdit, m_browseButton, m_systemDirButton, m_crashHistoryButton, m_parseButton, m_exportButton },
        0,
        sourceForm);
    // 标签文字与语言包键共用初始正文定义；标签由表单创建，保留原 objectName 供冷搜索定位。
    ks::ui::ParameterFieldRow* pathRow = sourceForm->addField(
        initialBodyText(InitialBodyText::PathLabel),
        pathField,
        QStringLiteral("要解析的转储文件路径；解析过程只读，不修改文件"));
    m_pathLabel = pathRow->label();
    m_pathLabel->setObjectName(initialBodyObjectName(InitialBodyText::PathLabel));

    // 符号路径行：默认路径覆盖不到"自己编译出来的驱动"这种最常见的自查场景——
    // 它的 .pdb 通常躺在构建输出目录里，既不在转储旁边也不在系统符号缓存里。
    // 没有这个入口，本项目自己的驱动崩溃就永远只能看到 模块+偏移。
    m_symbolPathEdit = new QLineEdit(sourceForm);
    m_symbolPathEdit->setObjectName(initialBodyObjectName(InitialBodyText::SymbolPlaceholder));
    m_symbolPathEdit->setClearButtonEnabled(true);
    // 文件路径和符号路径采用普通参数输入，不套搜索语义或改变加载时机；外观由标准输入主题唯一拥有。
    ks::ui::StyleStandaloneInput(m_pathEdit);
    ks::ui::StyleStandaloneInput(m_symbolPathEdit);
    ks::ui::ParameterFieldRow* symbolRow = sourceForm->addField(
        initialBodyText(InitialBodyText::SymbolLabel),
        m_symbolPathEdit,
        QStringLiteral("PDB 所在目录；修改后需重新解析才生效"));
    m_symbolPathLabel = symbolRow->label();
    m_symbolPathLabel->setObjectName(initialBodyObjectName(InitialBodyText::SymbolLabel));
    sourceLayout->addWidget(sourceForm);
    ks::ui::StylePrimaryToolbar(sourceToolbar);
    rootLayout->addWidget(sourceToolbar);
    // 解析是当前页面的主动作，来源选择和导出使用同一中性操作底面。
    ks::ui::ApplyFlatButtonTheme(m_parseButton, ks::ui::FlatButtonTone::Accent);
    for (QPushButton* action : {m_browseButton, m_systemDirButton, m_crashHistoryButton, m_exportButton})
    {
        ks::ui::ApplyFlatButtonTheme(action, ks::ui::FlatButtonTone::Neutral,
            ks::ui::FlatButtonAppearance::Solid);
    }

    // m_statusLabel：允许复制诊断状态，长路径自动换行。
    m_statusLabel = new QLabel(this);
    m_statusLabel->setObjectName(initialBodyObjectName(InitialBodyText::Idle));
    m_statusLabel->setWordWrap(true);
    m_statusLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
    sourceLayout->addWidget(m_statusLabel);

    // 解析进度行：紧跟状态说明，按“解析 → 符号 → 池标记 → 崩溃历史”四个阶段显示；
    // 停止按钮置位本次解析的取消标记，worker 在下一个检查点退出，不投递部分结果。
    if (ks::ui::InlineProgressStrip* const parseStrip =
            ks::ui::InstallInlineProgressStrip(this, parseProgressKey(), sourceLayout))
    {
        parseStrip->setCancelHandler([this]() {
            if (!m_parseBusy)
            {
                return;
            }
            {
                std::lock_guard<std::mutex> lock(m_asyncState->mutex);
                if (m_asyncState->cancellation)
                {
                    m_asyncState->cancellation->store(true, std::memory_order_relaxed);
                }
            }
            // 作废本代解析并恢复入口；上一次的解析结果保持显示。
            ++m_parseGeneration;
            setBusy(false);
            if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(this, parseProgressKey()))
            {
                strip->finish();
            }
            setStatus("minidump.status.parse_cancelled", "已停止解析，可重新解析或选择其它文件。");
        });
    }

    // 崩溃历史读取进度行：与解析进度行分开登记，二者可同时显示；取消置位本次读取的停止标记，
    // 后台在逐条读取事件日志之间检查，不投递部分结果，当前结果页保持不变。
    if (ks::ui::InlineProgressStrip* const historyStrip =
            ks::ui::InstallInlineProgressStrip(this, historyProgressKey(), sourceLayout))
    {
        historyStrip->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止读取崩溃历史，保留当前结果")));
        historyStrip->setCancelHandler([this]() {
            if (!m_historyBusy)
            {
                return;
            }
            {
                std::lock_guard<std::mutex> lock(m_asyncState->mutex);
                if (m_asyncState->historyCancellation)
                {
                    m_asyncState->historyCancellation->store(true, std::memory_order_relaxed);
                }
            }
            // 读取已作废：恢复入口按钮与开始读取前的状态文字，结果页保持原样。
            m_historyBusy = false;
            m_crashHistoryButton->setEnabled(!m_parseBusy);
            finishStripByKey(this, historyProgressKey());
            if (m_statusKey == QStringLiteral("minidump.status.history_loading")
                && !m_historyPreviousStatusKey.isEmpty())
            {
                m_statusKey = m_historyPreviousStatusKey;
                m_statusFallback = m_historyPreviousStatusFallback;
                m_statusArguments = m_historyPreviousStatusArguments;
                refreshStatus();
            }
        });
    }

    // 结果视图进度行：全文报告生成与结果表分批填充共用，按轮次号区分；两者都不提供取消，
    // 停止后报告页或表格会停在未完成状态。
    ks::ui::InstallInlineProgressStrip(this, resultViewProgressKey(), sourceLayout);

    // 报告导出进度行：写入事务一旦受理不可撤回，不提供取消。
    ks::ui::InstallInlineProgressStrip(this, exportProgressKey(), sourceLayout);

    // m_resultTabs：解析结果页签；具体页在 renderResult 里按数据动态挂载。
    m_resultTabs = new QTabWidget(this);
    m_resultTabs->setDocumentMode(true);
    ks::ui::StyleJoinedResultTabs(m_resultTabs, sourceToolbar);
    rootLayout->addWidget(m_resultTabs, 1);

    // 预创建全部表格与报告编辑器：语言切换/重复解析时复用，不反复销毁。
    m_analysisView = new QTextBrowser(m_resultTabs);
    m_analysisView->setOpenExternalLinks(false);
    m_analysisView->setFrameShape(QFrame::NoFrame);
    m_blameTable = createReadOnlyTable(m_resultTabs);
    m_stackTable = createReadOnlyTable(m_resultTabs);
    m_registerTable = createReadOnlyTable(m_resultTabs);
    // 寄存器和摘要属于单份转储的属性投影，不展示快照/导出条占据阅读空间。
    ks::ui::SetTableActionBarMode(m_registerTable, ks::ui::TableActionBarMode::None);
    m_overviewTable = createReadOnlyTable(m_resultTabs);
    ks::ui::SetTableActionBarMode(m_overviewTable, ks::ui::TableActionBarMode::None);
    m_exceptionTable = createReadOnlyTable(m_resultTabs);
    ks::ui::SetTableActionBarMode(m_exceptionTable, ks::ui::TableActionBarMode::None);
    m_executionContextTable = createReadOnlyTable(m_resultTabs);
    ks::ui::SetTableActionBarMode(m_executionContextTable, ks::ui::TableActionBarMode::None);
    m_streamTable = createReadOnlyTable(m_resultTabs);
    m_moduleTable = createReadOnlyTable(m_resultTabs);
    m_threadTable = createReadOnlyTable(m_resultTabs);
    m_memoryTable = createReadOnlyTable(m_resultTabs);
    m_handleTable = createReadOnlyTable(m_resultTabs);
    m_unloadedTable = createReadOnlyTable(m_resultTabs);
    m_symbolTable = createReadOnlyTable(m_resultTabs);
    m_poolTagTable = createReadOnlyTable(m_resultTabs);
    m_crashHistoryTable = createReadOnlyTable(m_resultTabs);
    // 历史跨多次转储更新，保留完整快照与比对；其它解析证据表只需复制/导出。
    ks::ui::SetTableActionBarMode(m_crashHistoryTable, ks::ui::TableActionBarMode::Full);
    m_crashHistoryTable->setWordWrap(true);
    // 肇事模块表的证据列是长文本，允许换行以免被省略号截断。
    m_blameTable->setWordWrap(true);
    // 符号状态表的"说明"列同理：不匹配的具体差异必须完整读到，不能被截断。
    m_symbolTable->setWordWrap(true);
    m_poolTagTable->setWordWrap(true);
    // 调用栈表不拆 A/B/C：它的“来源”列标着「栈扫描（可能误报）」，
    // 一旦被列组预设隐藏，整页就再没有任何地方提示这些帧是猜的。
    // 六列在正常窗口宽度下放得下，没必要为它牺牲这条提示。
    m_stackPage = m_stackTable;
    // 宽表包装成 A/B/C 列组页；列数与 Tables.cpp 的填充逻辑保持一致。
    m_modulePage = createStructuredTablePage(m_moduleTable, 8);
    m_threadPage = createStructuredTablePage(m_threadTable, 13);
    m_memoryPage = createStructuredTablePage(m_memoryTable, 6);
    m_handlePage = createStructuredTablePage(m_handleTable, 7);
    // 逐页引导目标：各结果页的主表格。只在所属页签显示时可见，同一 Dock 内按可见性区分不会混淆。
    m_blameTable->setProperty("ks_tour_target", QStringLiteral("ks_minidump_blame_table"));
    // 逐页引导目标：调用栈表
    m_stackTable->setProperty("ks_tour_target", QStringLiteral("ks_minidump_stack_table"));
    // 逐页引导目标：寄存器表
    m_registerTable->setProperty("ks_tour_target", QStringLiteral("ks_minidump_register_table"));
    // 逐页引导目标：概览表
    m_overviewTable->setProperty("ks_tour_target", QStringLiteral("ks_minidump_overview_table"));
    // 逐页引导目标：异常信息表
    m_exceptionTable->setProperty("ks_tour_target", QStringLiteral("ks_minidump_exception_table"));
    // 逐页引导目标：崩溃现场表
    m_executionContextTable->setProperty("ks_tour_target", QStringLiteral("ks_minidump_context_table"));
    // 逐页引导目标：流目录 / 数据布局表
    m_streamTable->setProperty("ks_tour_target", QStringLiteral("ks_minidump_stream_table"));
    // 逐页引导目标：模块 / 驱动表
    m_moduleTable->setProperty("ks_tour_target", QStringLiteral("ks_minidump_module_table"));
    // 逐页引导目标：线程表
    m_threadTable->setProperty("ks_tour_target", QStringLiteral("ks_minidump_thread_table"));
    // 逐页引导目标：内存区域表
    m_memoryTable->setProperty("ks_tour_target", QStringLiteral("ks_minidump_memory_table"));
    // 逐页引导目标：句柄表
    m_handleTable->setProperty("ks_tour_target", QStringLiteral("ks_minidump_handle_table"));
    // 逐页引导目标：已卸载模块表
    m_unloadedTable->setProperty("ks_tour_target", QStringLiteral("ks_minidump_unloaded_table"));
    // 逐页引导目标：池标记表
    m_poolTagTable->setProperty("ks_tour_target", QStringLiteral("ks_minidump_pool_tag_table"));
    // 逐页引导目标：崩溃历史表
    m_crashHistoryTable->setProperty("ks_tour_target", QStringLiteral("ks_minidump_crash_history_table"));
    m_rawMemoryTabs = new QTabWidget(m_resultTabs);
    m_rawMemoryTabs->setDocumentMode(true);
    ks::ui::StylePageTabs(m_rawMemoryTabs);
    m_memoryView = new DumpMemoryView(m_resultTabs);
    m_reportEditor = new ks::ui::StructuredFieldView(m_resultTabs);
    m_reportEditor->setValueModelProjection();
    m_reportEditor->setHiddenProjectionDeferred();


    // 预创建的页全部以 m_resultTabs 为父，但此刻一个都还没 addTab。
    // 有父而未进 tab 栈的控件会作为 QTabWidget 的普通子控件浮在客户区上，
    // 表现就是"几个表格和列组按钮叠在一起"。必须显式隐藏，
    // 由 addTab 负责在需要时显示；clearResultTabs 移除后也要重新隐藏。
    for (QWidget* const pendingPage : {
            static_cast<QWidget*>(m_analysisView),
            static_cast<QWidget*>(m_blameTable),
            static_cast<QWidget*>(m_overviewTable),
            static_cast<QWidget*>(m_exceptionTable),
            static_cast<QWidget*>(m_executionContextTable),
            static_cast<QWidget*>(m_streamTable),
            static_cast<QWidget*>(m_unloadedTable),
            static_cast<QWidget*>(m_registerTable),
            static_cast<QWidget*>(m_symbolTable),
            static_cast<QWidget*>(m_poolTagTable),
            static_cast<QWidget*>(m_crashHistoryTable),
            m_stackPage, m_modulePage, m_threadPage, m_memoryPage, m_handlePage,
            static_cast<QWidget*>(m_rawMemoryTabs),
            static_cast<QWidget*>(m_memoryView),
            static_cast<QWidget*>(m_reportEditor) })
    {
        if (pendingPage != nullptr)
        {
            pendingPage->hide();
        }
    }

    // 结果表右键/双击动作：地址跳内存查看器、崩溃历史解析转储（MinidumpDock.ResultMenus.cpp）。
    installResultMenus();

    connect(m_resultTabs, &QTabWidget::currentChanged, this,
        [this](int) { renderCurrentResultPage(); });
    connect(m_rawMemoryTabs, &QTabWidget::currentChanged, this,
        [this](int) { renderCurrentRawMemoryPage(); });

    // 所有动作统一进入成员函数的校验流程。
    connect(m_browseButton, &QPushButton::clicked, this, [this]() { chooseFile(); });
    connect(m_systemDirButton, &QPushButton::clicked, this, [this]()
        {
            // 系统目录按钮：直接把选择器定位到蓝屏转储目录。
            m_pathEdit->setText(defaultDumpDirectory());
            chooseFile();
        });
    connect(m_crashHistoryButton, &QPushButton::clicked, this, [this]() { showCrashHistory(); });
    connect(m_parseButton, &QPushButton::clicked, this, [this]() { beginParse(); });
    connect(m_exportButton, &QPushButton::clicked, this, [this]() { exportReport(); });
    connect(m_pathEdit, &QLineEdit::returnPressed, this, [this]() { beginParse(); });
}

QString MinidumpDock::translated(const char* key, const char* fallback) const
{
    return ks::i18n::text(
        QString::fromLatin1(key),
        QString::fromUtf8(fallback));
}

void MinidumpDock::retranslateUi()
{
    m_pathLabel->setText(initialBodyText(InitialBodyText::PathLabel));
    m_pathEdit->setPlaceholderText(initialBodyText(InitialBodyText::PathPlaceholder));
    m_symbolPathLabel->setText(initialBodyText(InitialBodyText::SymbolLabel));
    m_symbolPathEdit->setPlaceholderText(initialBodyText(InitialBodyText::SymbolPlaceholder));
    m_symbolPathEdit->setToolTip(translated(
        "minidump.symbol.tooltip",
        "只搜索本地目录，不联网下载符号。"
        "映像与转储记录不一致时会明确判为不匹配，并拒绝给出会误导人的行号。"));
    m_browseButton->setText(initialBodyText(InitialBodyText::Browse));
    m_browseButton->setToolTip(translated(
        "minidump.action.browse.tooltip",
        "选择一个转储文件进行只读解析"));
    m_systemDirButton->setText(initialBodyText(InitialBodyText::SystemDirectory));
    m_systemDirButton->setToolTip(translated(
        "minidump.action.system_dir.tooltip",
        "定位到系统蓝屏转储目录（C:\\Windows\\Minidump）"));
    m_crashHistoryButton->setText(initialBodyText(InitialBodyText::CrashHistory));
    m_crashHistoryButton->setToolTip(translated(
        "minidump.action.crash_history.tooltip",
        "读取系统日志中最近 30 天的蓝屏与异常关机记录，无需转储文件"));
    m_parseButton->setText(initialBodyText(InitialBodyText::Parse));
    m_parseButton->setToolTip(translated(
        "minidump.action.parse.tooltip",
        "在后台解析转储结构，不会修改目标文件"));
    m_exportButton->setText(initialBodyText(InitialBodyText::Export));
    m_exportButton->setToolTip(translated(
        "minidump.action.export.tooltip",
        "把当前解析结果的全文报告保存为文本文件"));
    refreshStatus();

    // 表格按语言失效后仅投影当前页；规范字段视图自行重译，不重读内存。
    retranslateResultPages();
}

void MinidumpDock::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    renderCurrentResultPage();
}

void MinidumpDock::chooseFile()
{
    // startDir：优先当前输入的路径（或其所在目录），否则用系统转储目录。
    QString startDir = m_pathEdit->text().trimmed();
    if (!startDir.isEmpty())
    {
        const QFileInfo startInfo(startDir);
        startDir = startInfo.isDir() ? startInfo.absoluteFilePath() : startInfo.absolutePath();
    }
    if (startDir.isEmpty() || !QFileInfo::exists(startDir))
    {
        startDir = defaultDumpDirectory();
    }
    // 过滤器包含 .kmdump：内存页“Dump内存到文件”导出的进程内存转储同样在本页打开。
    const QString selectedPath = QFileDialog::getOpenFileName(
        this,
        translated("minidump.dialog.choose_file", "选择转储文件"),
        startDir,
        ks::i18n::sourceText(QStringLiteral("转储文件 (*.dmp *.mdmp *.hdmp *.kdmp *.kmdump);;所有文件 (*.*)")));
    if (selectedPath.isEmpty())
    {
        return;
    }
    m_pathEdit->setText(QDir::toNativeSeparators(selectedPath));
    beginParse();
}

void MinidumpDock::beginParse()
{
    if (m_parseBusy)
    {
        return;
    }

    // fileInfo：启动线程前先排除空路径、目录和不存在的目标。
    const QString path = QDir::toNativeSeparators(m_pathEdit->text().trimmed());
    const QFileInfo fileInfo(path);
    if (path.isEmpty() || !fileInfo.exists() || !fileInfo.isFile())
    {
        QMessageBox::warning(
            this,
            translated("minidump.dialog.invalid_file.title", "无法解析"),
            translated("minidump.dialog.invalid_file.body", "请选择一个存在的转储文件。"));
        return;
    }

    m_pathEdit->setText(path);
    setBusy(true);
    setStatus(
        "minidump.status.parsing",
        "正在解析：%1",
        QStringList{ path });

    {
        // 解析开始日志：整个动作链共用一个 kLogEvent 便于追踪。
        kLogEvent parseEvent;
        info << parseEvent << "MinidumpDock 开始解析转储文件: "
             << path.toStdString() << eol;
    }

    // generation：只有最新一代结果可以回写，避免旧解析覆盖新目标。
    const std::uint64_t generation = ++m_parseGeneration;
    const std::shared_ptr<MinidumpAsyncState> asyncState = m_asyncState;
    const auto cancellation = std::make_shared<std::atomic_bool>(false);
    {
        std::lock_guard<std::mutex> lock(asyncState->mutex);
        if (asyncState->cancellation)
        {
            asyncState->cancellation->store(true, std::memory_order_relaxed);
        }
        asyncState->cancellation = cancellation;
    }
    // symbolPath：在 UI 线程取值后按值带进 worker，worker 内不得触碰控件。
    const QString symbolPath = m_symbolPathEdit->text().trimmed();
    // 进度行：从第 1 阶段“解析转储文件”开始；后续阶段由 worker 经 owner 守卫回投。
    if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(this, parseProgressKey()))
    {
        strip->start(parseStageProgress(0).stageSource);
        strip->setProgress(parseStageProgress(0));
    }
    QThreadPool::globalInstance()->start(
        [asyncState, generation, path, symbolPath, cancellation]()
        {
            // postStage：worker 进入下一阶段时回投到界面线程，沿用结果回投的 owner 互斥守卫；
            // 只传阶段序号这个值，界面线程再核对 owner、取消标记与代次后刷新进度行。
            const auto postStage = [asyncState, generation, cancellation](const int stageIndex)
            {
                std::lock_guard<std::mutex> lock(asyncState->mutex);
                MinidumpDock* receiver = asyncState->owner;
                if (receiver == nullptr || cancellation->load(std::memory_order_relaxed))
                {
                    return;
                }
                QMetaObject::invokeMethod(
                    receiver,
                    [asyncState, generation, cancellation, stageIndex]()
                    {
                        MinidumpDock* owner = nullptr;
                        {
                            std::lock_guard<std::mutex> stateLock(asyncState->mutex);
                            owner = asyncState->owner;
                        }
                        if (owner == nullptr
                            || cancellation->load(std::memory_order_relaxed)
                            || generation != owner->m_parseGeneration.load())
                        {
                            return;
                        }
                        if (ks::ui::InlineProgressStrip* const strip =
                                ks::ui::FindInlineProgressStrip(owner, parseProgressKey()))
                        {
                            strip->setProgress(parseStageProgress(stageIndex));
                        }
                    },
                    Qt::QueuedConnection);
            };

            // result：worker 中完成的解析产物；自包含，与文件映射无关联。
            // 解析的输入是不可信文件，畸形样本可能让某个列表申请超大内存。
            // 线程池 worker 里逃逸的异常会直接 std::terminate 掉整个进程，
            // 因此这里必须兜住，把它降级成一次“解析失败”。
            std::shared_ptr<ks::minidump::DumpParseResult> result;
            try
            {
                const ks::minidump::ScopedDumpCancellation cancellationScope(cancellation);
                ks::minidump::CheckDumpCancellation();
                result = std::make_shared<ks::minidump::DumpParseResult>(
                    ks::minidump::ParseDumpFile(path, cancellation));
                ks::minidump::CheckDumpCancellation();
                // 符号化放在解析之后、回主线程之前：DbgHelp 加载 PDB 可能耗时到
                // 秒级，绝不能放在 UI 线程上。失败不影响已有结论，因此不改 success。
                // KSword 进程内存转储没有模块、停止码和崩溃时刻，符号、池标记与崩溃历史三步都跳过。
                if (result->success
                    && result->kind != ks::minidump::DumpKind::KswordProcessMemory)
                {
                    postStage(1);
                    ks::minidump::ApplySymbols(symbolPath, *result, cancellation);
                    ks::minidump::CheckDumpCancellation();
                    // 池标记归属同样可能读大量磁盘（要在模块映像里搜标记字节），
                    // 一并留在 worker 里做。
                    postStage(2);
                    ks::minidump::ApplyPoolTagAttribution(*result, cancellation);
                    ks::minidump::CheckDumpCancellation();
                    // 崩溃时间线：单看一个转储答不出"这次是蓝屏还是没转储的硬挂死"，
                    // 也答不出"崩溃当时跑的是哪一次构建的驱动"。筛选器名过滤成
                    // Ksword，是因为本项目最需要对账的就是自己那个驱动的映像时间戳。
                    postStage(3);
                    QString historyError;
                    result->crashHistory = ks::minidump::CollectCrashHistory(
                        30, QStringLiteral("Ksword"), &historyError, cancellation);
                    ks::minidump::CheckDumpCancellation();
                    if (!historyError.isEmpty())
                    {
                        result->diagnostics.append(historyError);
                    }
                }
            }
            catch (const ks::minidump::DumpWorkCancelled&)
            {
                return; // Unwind the mapping/session/handles; no partial UI result.
            }
            catch (const std::exception& error)
            {
                result = std::make_shared<ks::minidump::DumpParseResult>();
                result->filePath = path;
                result->errorText =
                    QStringLiteral("解析过程中发生异常，文件可能已损坏或结构异常：%1")
                        .arg(QString::fromUtf8(error.what()));
            }
            catch (...)
            {
                result = std::make_shared<ks::minidump::DumpParseResult>();
                result->filePath = path;
                result->errorText =
                    QStringLiteral("解析过程中发生未知异常，文件可能已损坏或结构异常。");
            }
            std::lock_guard<std::mutex> lock(asyncState->mutex);
            MinidumpDock* receiver = asyncState->owner;
            if (receiver == nullptr || cancellation->load(std::memory_order_relaxed))
            {
                return;
            }
            QMetaObject::invokeMethod(
                receiver,
                [asyncState, generation, cancellation, result = std::move(result)]()
                {
                    // owner 复核：queued 回调真正执行时控件可能已析构。
                    MinidumpDock* owner = nullptr;
                    {
                        std::lock_guard<std::mutex> stateLock(asyncState->mutex);
                        owner = asyncState->owner;
                    }
                    if (owner != nullptr &&
                        !cancellation->load(std::memory_order_relaxed))
                    {
                        owner->finishParse(generation, result);
                    }
                },
                Qt::QueuedConnection);
        });
}

void MinidumpDock::finishParse(
    const std::uint64_t generation,
    std::shared_ptr<ks::minidump::DumpParseResult> result)
{
    if (generation != m_parseGeneration.load() || !result)
    {
        return;
    }

    // 采集：解析完成回到 UI 线程后的整体收尾（含结果渲染）耗时。
    ks::ui::PerfScope finishParsePerf("perf_dump_finish_parse", QString());
    // 解析链已结束（成功或失败）：进度行收起，结果随后渲染。
    if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(this, parseProgressKey()))
    {
        strip->finish();
    }
    setBusy(false);
    m_lastResult = std::move(result);
    renderResult(*m_lastResult);
    // KSword 进程内存转储的主体是区域列表：解析完成后直接切到“内存区域”页，双击区域即可看字节。
    if (m_lastResult->success
        && m_lastResult->kind == ks::minidump::DumpKind::KswordProcessMemory)
    {
        // memoryIndex：“内存区域”页签下标；没有任何区域行时该页签不存在，保持默认页。
        const int memoryIndex = m_resultTabs->indexOf(m_memoryPage);
        if (memoryIndex >= 0)
        {
            m_resultTabs->setCurrentIndex(memoryIndex);
        }
    }
    m_exportButton->setEnabled(m_lastResult->success &&
        (m_exportOperation == nullptr || !m_exportOperation->isBusy()));

    {
        // 解析结束日志：记录结果类别与成败，方便回溯。
        kLogEvent parseEvent;
        if (m_lastResult->success)
        {
            info << parseEvent << "MinidumpDock 解析完成: "
                 << m_lastResult->filePath.toStdString()
                 << " 模块 " << m_lastResult->modules.size()
                 << " 线程 " << m_lastResult->threads.size() << eol;
        }
        else
        {
            warn << parseEvent << "MinidumpDock 解析失败: "
                 << m_lastResult->filePath.toStdString()
                 << " 原因: " << m_lastResult->errorText.toStdString() << eol;
        }
    }

    if (m_lastResult->success)
    {
        // kindText：结果类别的状态词，走词条翻译后再代入状态文本。
        QString kindText;
        switch (m_lastResult->kind)
        {
        case ks::minidump::DumpKind::UserMinidump:
            kindText = translated("minidump.kind.user", "用户态 MDMP");
            break;
        case ks::minidump::DumpKind::KernelDump64:
            kindText = translated("minidump.kind.kernel64", "64 位内核转储");
            break;
        case ks::minidump::DumpKind::KernelDump32:
            kindText = translated("minidump.kind.kernel32", "32 位内核转储");
            break;
        case ks::minidump::DumpKind::KswordProcessMemory:
            kindText = ks::i18n::sourceText(QStringLiteral("KSword 进程内存转储"));
            break;
        default:
            kindText = translated("minidump.kind.unknown", "未知");
            break;
        }
        // 状态行放结论而不是路径：路径就在上方的输入框里，重复一遍没有信息量，
        // 而"结论 + 可信度"是用户解析完最想立刻看到的一句话。
        if (!m_lastResult->analysis.headline.isEmpty())
        {
            setStatus(
                "minidump.status.success_analysis",
                "%1（%2 · 可信度 %3）",
                QStringList{
                    ks::i18n::sourceText(m_lastResult->analysis.headline),
                    kindText,
                    ks::i18n::sourceText(ks::minidump::AnalysisConfidenceText(
                        m_lastResult->analysis.confidence)) });
        }
        else
        {
            setStatus(
                "minidump.status.success",
                "解析完成：%1（%2）。",
                QStringList{ m_lastResult->filePath, kindText });
        }
    }
    else if (m_lastResult->recognized)
    {
        // errorText 为解析层产出的中文规范文本，整串词条翻译后代入。
        setStatus(
            "minidump.status.malformed",
            "已识别转储格式，但内容损坏或截断：%1",
            QStringList{ ks::i18n::sourceText(m_lastResult->errorText) });
    }
    else
    {
        setStatus(
            "minidump.status.unrecognized",
            "不是受支持的转储文件：%1",
            QStringList{ ks::i18n::sourceText(m_lastResult->errorText) });
    }

    if (m_lastResult->success)
    {
        promptKswordRelatedCrash(*m_lastResult);
    }
}

void MinidumpDock::openDumpFile(const QString& filePath)
{
    const QString normalizedPath = QDir::toNativeSeparators(filePath.trimmed());
    if (normalizedPath.isEmpty() || m_pathEdit == nullptr)
    {
        return;
    }
    // 解析进行中 beginParse 会忽略新请求：先说明原因并保留当前路径，避免跳转过来后看起来没反应。
    if (m_parseBusy)
    {
        QMessageBox::information(
            this,
            translated("minidump.dialog.invalid_file.title", "无法解析"),
            ks::i18n::sourceText(QStringLiteral("正在解析其他转储，完成后再试")));
        return;
    }
    m_pathEdit->setText(normalizedPath);
    beginParse();
}

void MinidumpDock::showCrashHistory()
{
    // 解析或上一次读取尚未结束时不重复发起。
    if (m_parseBusy || m_historyBusy)
    {
        return;
    }

    // 已解析成功的转储自带崩溃历史页：直接切过去，不重复读取日志。
    const int existingHistoryIndex = m_resultTabs->indexOf(m_crashHistoryTable);
    if (existingHistoryIndex >= 0 && m_lastResult && m_lastResult->success)
    {
        m_resultTabs->setCurrentIndex(existingHistoryIndex);
        return;
    }

    // base：当前显示的成功解析结果；读取完成后在它的副本上补时间线，解析页不会丢失。
    std::shared_ptr<const ks::minidump::DumpParseResult> base;
    if (m_lastResult && m_lastResult->success)
    {
        base = m_lastResult;
    }
    // parseGeneration：发起时的解析代次；期间开始新解析则本次结果作废。
    const std::uint64_t parseGeneration = m_parseGeneration.load();

    m_historyBusy = true;
    m_crashHistoryButton->setEnabled(false);
    // 记下读取前的状态文字：用户停止读取时恢复，不留下“正在读取”的过期说明。
    m_historyPreviousStatusKey = m_statusKey;
    m_historyPreviousStatusFallback = m_statusFallback;
    m_historyPreviousStatusArguments = m_statusArguments;
    setStatus("minidump.status.history_loading", "正在读取崩溃历史…");
    // 页内进度行：查询系统事件日志（最近 30 天）没有可靠总数，显示忙碌滑块与用时。
    if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(this, historyProgressKey()))
    {
        strip->start(QStringLiteral("正在读取系统事件日志"), 0);
    }

    {
        kLogEvent historyEvent;
        info << historyEvent << "MinidumpDock 开始读取崩溃历史（不依赖转储文件）" << eol;
    }

    // cancellation：本次读取的取消标记；页面析构时由析构函数置位。
    const auto cancellation = std::make_shared<std::atomic_bool>(false);
    const std::shared_ptr<MinidumpAsyncState> asyncState = m_asyncState;
    {
        std::lock_guard<std::mutex> lock(asyncState->mutex);
        asyncState->historyCancellation = cancellation;
    }
    QThreadPool::globalInstance()->start(
        [asyncState, parseGeneration, base, cancellation]()
        {
            // result：带崩溃历史的新结果；errorText：读日志失败原因。
            auto result = std::make_shared<ks::minidump::DumpParseResult>();
            QString errorText;
            try
            {
                // 与解析流程相同的入口与参数：最近 30 天，筛选器加载记录只看 Ksword。
                std::vector<ks::minidump::CrashHistoryEntry> history =
                    ks::minidump::CollectCrashHistory(
                        30, QStringLiteral("Ksword"), &errorText, cancellation);
                if (base)
                {
                    // 解析结果按不可变值使用：复制一份再补时间线，旧结果的报告缓存不受影响。
                    result = std::make_shared<ks::minidump::DumpParseResult>(*base);
                }
                else
                {
                    // 只有时间线的结果：概览页写明来源与读取时间，不显示一张空表。
                    result->overview.push_back({
                        QStringLiteral("来源"),
                        QStringLiteral("系统事件日志（最近 30 天）") });
                    result->overview.push_back({
                        QStringLiteral("读取时间"),
                        QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss")) });
                }
                result->crashHistory = std::move(history);
                // 部分查询失败时与解析流程一致：原因进入概览页的告警行。
                if (!errorText.isEmpty() && !result->diagnostics.contains(errorText))
                {
                    result->diagnostics.append(errorText);
                }
            }
            catch (const ks::minidump::DumpWorkCancelled&)
            {
                return; // 页面已销毁，不回投任何结果。
            }
            catch (const std::exception& error)
            {
                result->crashHistory.clear();
                errorText = QString::fromUtf8(error.what());
            }
            catch (...)
            {
                result->crashHistory.clear();
                errorText = QString::number(ERROR_UNHANDLED_EXCEPTION);
            }
            // 与解析任务相同：持锁确认 owner 仍在，再排队回到 UI 线程。
            std::lock_guard<std::mutex> lock(asyncState->mutex);
            MinidumpDock* receiver = asyncState->owner;
            if (receiver == nullptr || cancellation->load(std::memory_order_relaxed))
            {
                return;
            }
            QMetaObject::invokeMethod(
                receiver,
                [asyncState, parseGeneration, base, cancellation, result, errorText]()
                {
                    // owner 复核：queued 回调真正执行时控件可能已析构。
                    MinidumpDock* owner = nullptr;
                    {
                        std::lock_guard<std::mutex> stateLock(asyncState->mutex);
                        owner = asyncState->owner;
                    }
                    if (owner != nullptr &&
                        !cancellation->load(std::memory_order_relaxed))
                    {
                        owner->finishCrashHistory(parseGeneration, base, result, errorText);
                    }
                },
                Qt::QueuedConnection);
        });
}

void MinidumpDock::finishCrashHistory(
    const std::uint64_t parseGeneration,
    std::shared_ptr<const ks::minidump::DumpParseResult> base,
    std::shared_ptr<ks::minidump::DumpParseResult> result,
    QString errorText)
{
    // 无论结果是否采用，读取都已结束，按钮恢复到与解析状态一致，进度行收起。
    m_historyBusy = false;
    m_crashHistoryButton->setEnabled(!m_parseBusy);
    finishStripByKey(this, historyProgressKey());

    // superseded：期间开始了新解析，或显示的结果已被替换；作废时不覆盖新状态。
    const std::shared_ptr<const ks::minidump::DumpParseResult> current = m_lastResult;
    const bool superseded = m_parseBusy
        || parseGeneration != m_parseGeneration.load()
        || (base && current != base);
    if (superseded || !result)
    {
        return;
    }

    // historyEvent：本次读取结果的日志事件，出错原因与条数共用同一事件。
    kLogEvent historyEvent;
    if (!errorText.isEmpty())
    {
        warn << historyEvent << "MinidumpDock 读取崩溃历史出错: "
             << errorText.toStdString() << eol;
    }
    info << historyEvent << "MinidumpDock 崩溃历史读取完成, 条数="
         << result->crashHistory.size() << eol;

    if (result->crashHistory.empty())
    {
        // 没有记录时保留当前页面，只在状态行说明结果。
        if (!errorText.isEmpty())
        {
            setStatus(
                "minidump.status.history_failed",
                "读取崩溃历史失败：%1",
                QStringList{ ks::i18n::sourceText(errorText) });
        }
        else
        {
            setStatus("minidump.status.history_empty", "最近 30 天没有崩溃记录。");
        }
        return;
    }

    // 采用新结果：重建结果页并切到崩溃历史页；只有时间线的结果不可导出报告。
    m_lastResult = std::move(result);
    renderResult(*m_lastResult);
    m_exportButton->setEnabled(m_lastResult->success &&
        (m_exportOperation == nullptr || !m_exportOperation->isBusy()));
    const int historyIndex = m_resultTabs->indexOf(m_crashHistoryTable);
    if (historyIndex >= 0)
    {
        m_resultTabs->setCurrentIndex(historyIndex);
    }
    setStatus(
        "minidump.status.history_ready",
        "崩溃历史：%1 条记录（最近 30 天）",
        QStringList{ QString::number(m_lastResult->crashHistory.size()) });
}

void MinidumpDock::promptKswordRelatedCrash(const ks::minidump::DumpParseResult& result)
{
    const ks::minidump::KswordRelevance relevance =
        ks::minidump::EvaluateKswordRelevance(result);
    if (!relevance.related)
    {
        return;
    }

    {
        kLogEvent relatedEvent;
        warn << relatedEvent << "MinidumpDock 解析结果指向 KSword 自身组件: "
             << result.filePath.toStdString()
             << " 命中 " << relevance.matchedModules.join(QStringLiteral(",")).toStdString()
             << eol;
    }

    QMessageBox messageBox(this);
    messageBox.setIcon(QMessageBox::Warning);
    messageBox.setWindowTitle(
        translated("minidump.dialog.ksword_related.title", "这次崩溃与 KSword 有关"));
    messageBox.setText(
        translated("minidump.dialog.ksword_related.text", "这次崩溃与 KSword 有关"));
    messageBox.setInformativeText(
        ks::minidump::BuildKswordReportGuidance(relevance, result.filePath));

    QPushButton* const qqButton = messageBox.addButton(
        translated("minidump.dialog.ksword_related.qq", "加入 QQ 群反馈"),
        QMessageBox::ActionRole);
    QPushButton* const issueButton = messageBox.addButton(
        translated("minidump.dialog.ksword_related.issue", "打开 GitHub Issues"),
        QMessageBox::ActionRole);
    QPushButton* const exportButton = messageBox.addButton(
        translated("minidump.dialog.ksword_related.export", "先导出报告"),
        QMessageBox::ActionRole);
    messageBox.addButton(
        translated("minidump.dialog.ksword_related.close", "知道了"),
        QMessageBox::RejectRole);
    messageBox.exec();

    // 三个动作按钮都不关闭"下次还提示"的开关：与 KSword 有关的崩溃每次都值得提醒。
    if (messageBox.clickedButton() == qqButton)
    {
        QDesktopServices::openUrl(QUrl(ks::minidump::KswordQqGroupUrl()));
    }
    else if (messageBox.clickedButton() == issueButton)
    {
        QDesktopServices::openUrl(QUrl(ks::minidump::KswordIssuesUrl()));
    }
    else if (messageBox.clickedButton() == exportButton)
    {
        exportReport();
    }
}

QString MinidumpDock::resultViewProgressKey()
{
    return QStringLiteral("minidump_view_progress");
}

void MinidumpDock::requestReportDocument()
{
    if (!m_lastResult) return;
    const std::shared_ptr<const ks::minidump::DumpParseResult> snapshot = m_lastResult;
    if (m_cachedReportSource == snapshot && m_cachedReportDocument)
    {
        m_reportEditor->setDocument(*m_cachedReportDocument);
        m_reportEditor->setEnabled(true);
        return;
    }
    if (m_reportBuildOperation == nullptr)
    {
        m_reportBuildOperation = std::make_unique<ks::ui::AsyncOperation>(this);
        m_reportBuildOperation->setStateChangedCallback([this]()
            {
                // 报告生成结束（完成、失败、被替代或回投丢失）：收起报告生成占用的结果视图进度行。
                if (!m_reportBuildOperation->isBusy())
                {
                    if (ks::ui::InlineProgressStrip* const strip =
                            ks::ui::FindInlineProgressStrip(this, resultViewProgressKey()))
                    {
                        ks::ui::FinishInlineProgressOwner(strip, QStringLiteral("minidump_report"));
                    }
                }
                if (m_reportBuildOperation->isBusy() ||
                    (m_cachedReportSource == m_lastResult && m_cachedReportDocument)) return;
                // A dropped GUI delivery must not leave the report disabled indefinitely.
                m_projectedResultPages.remove(m_reportEditor);
                m_reportEditor->setEnabled(true);
                if (m_resultTabs->currentWidget() == m_reportEditor &&
                    m_statusKey == QStringLiteral("minidump.status.projecting"))
                    setStatus("minidump.status.report_failed", "报告视图生成失败：%1；重新打开报告页可重试。",
                        {QString::number(ERROR_OPERATION_ABORTED)});
            });
    }
    m_reportEditor->setDocument({});
    m_reportEditor->setEnabled(false);
    if (m_statusKey != QStringLiteral("minidump.status.projecting") &&
        m_statusKey != QStringLiteral("minidump.status.report_failed"))
    {
        m_projectionPreviousStatusKey = m_statusKey;
        m_projectionPreviousStatusFallback = m_statusFallback;
        m_projectionPreviousStatusArguments = m_statusArguments;
    }
    setStatus("minidump.status.projecting", "正在更新结果视图：%1 / %2", {QStringLiteral("0"), QStringLiteral("1")});
    using Source = std::shared_ptr<const ks::minidump::DumpParseResult>;
    using Document = std::shared_ptr<const ks::ui::FieldDocument>;
    // reportTicket：本次报告生成的请求代次；受理后才显示进度行。
    const std::uint64_t reportTicket = m_reportBuildOperation->submit<Source, Document>(snapshot,
        [](const Source& source, const ks::ui::AsyncOperationToken& token)
        {
            if (token.isCanceled()) return Document{};
            return Document(new ks::ui::FieldDocument(buildReportText(*source)),
                [](const ks::ui::FieldDocument* document)
                {
                    // A superseded large value document is never recursively freed on GUI.
                    auto* release = QRunnable::create([document]() { delete document; });
                    release->setAutoDelete(true);
                    QThreadPool::globalInstance()->start(release, -1);
                });
        },
        [this, snapshot](const Document& document, std::uint64_t)
        {
            if (m_lastResult != snapshot || !document) return true;
            m_cachedReportSource = snapshot;
            m_cachedReportDocument = document;
            const QPointer<MinidumpDock> guardThis(this);
            m_reportEditor->setDocument(*document);
            if (guardThis == nullptr) return true;
            m_reportEditor->setEnabled(true);
            if (m_resultTabs->currentWidget() == m_reportEditor) restoreResultProjectionStatus();
            return true;
        },
        [this, snapshot](std::exception_ptr failure)
        {
            if (m_lastResult != snapshot) return;
            m_projectedResultPages.remove(m_reportEditor);
            m_reportEditor->setEnabled(true);
            if (m_resultTabs->currentWidget() != m_reportEditor) return;
            QString detail = QString::number(ERROR_UNHANDLED_EXCEPTION);
            try { if (failure) std::rethrow_exception(failure); }
            catch (const std::exception& error) { detail = QString::fromUtf8(error.what()); }
            catch (...) {}
            setStatus("minidump.status.report_failed", "报告视图生成失败：%1；重新打开报告页可重试。", {detail});
        });
    // 结果视图进度行：生成全文报告是一次整体构建，没有可报告的计数，显示忙碌滑块；
    // 不提供取消，停止后报告页会停在空白不可用状态。结束时由上面的状态回调收起。
    if (reportTicket != 0)
    {
        if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(this, resultViewProgressKey()))
        {
            ks::ui::BeginInlineProgressRun(strip, QStringLiteral("minidump_report"), QStringLiteral("正在生成全文报告"), 0);
        }
    }
}

MinidumpExportResult MinidumpDock::exportReportSnapshot(const MinidumpExportRequest& request)
{
    MinidumpExportResult result;
    result.savePath = request.savePath;
    const QByteArray bytes = request.document
        ? request.document->toPlainText(request.translate).toUtf8()
        : buildReportText(*request.result).toPlainText(request.translate).toUtf8();
    QSaveFile file(request.savePath);
    result.ok = writeExportBytes(file, bytes, result.errorText);
    return result;
}

void MinidumpDock::exportReport()
{
    if (!m_lastResult || !m_lastResult->success ||
        (m_exportOperation != nullptr && m_exportOperation->isBusy())) return;
    // Bind the accepted export to the originally chosen result, even across a modal dialog.
    const auto snapshot = m_lastResult;
    const QFileInfo dumpInfo(snapshot->filePath);
    const QString suggestedName = dumpInfo.completeBaseName() + QStringLiteral("_report.txt");
    const QPointer<MinidumpDock> guardThis(this);
    const QString savePath = QFileDialog::getSaveFileName(this,
        translated("minidump.dialog.export_report", "导出解析报告"),
        QDir::toNativeSeparators(dumpInfo.absolutePath() + QStringLiteral("/") + suggestedName),
        translated("minidump.dialog.report_filter", "文本文件 (*.txt);;所有文件 (*.*)"));
    if (guardThis == nullptr || savePath.isEmpty()) return;
    if (m_exportOperation == nullptr)
    {
        m_exportOperation = std::make_unique<ks::ui::AsyncOperation>(this);
        m_exportOperation->setStateChangedCallback([this]()
            {
                m_exportButton->setEnabled(!m_parseBusy && m_lastResult && m_lastResult->success &&
                    !m_exportOperation->isBusy());
                // 导出事务结束（成功、失败或回投丢失）：导出进度行收起。
                if (!m_exportOperation->isBusy())
                {
                    finishStripByKey(this, exportProgressKey());
                }
            });
    }
    const auto translator = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
    MinidumpExportRequest request;
    request.result = snapshot;
    if (m_cachedReportSource == snapshot) request.document = m_cachedReportDocument;
    request.savePath = savePath;
    request.translate = [translator](const QString& source) { return translator.sourceText(source); };
    const auto ticket = m_exportOperation->submitTransaction<MinidumpExportRequest, MinidumpExportResult>(
        std::move(request),
        [](const MinidumpExportRequest& value) { return exportReportSnapshot(value); },
        [this, snapshot](const MinidumpExportResult& result, std::uint64_t)
        {
            // 写入已结束：先收起进度行，再弹出结果提示。
            finishStripByKey(this, exportProgressKey());
            if (!result.ok)
            {
                QMessageBox::warning(this,
                    translated("minidump.dialog.export_failed.title", "导出失败"),
                    translated("minidump.dialog.export_failed.body", "无法写入目标文件：%1")
                        .arg(QDir::toNativeSeparators(result.savePath) + QLatin1Char('\n') + result.errorText));
            }
            else if (!m_parseBusy && m_lastResult == snapshot)
            {
                setStatus("minidump.status.exported", "报告已导出：%1",
                    {QDir::toNativeSeparators(result.savePath)});
            }
            else
            {
                // Do not replace the state of a newer parse with an older export completion.
                QMessageBox::information(this,
                    translated("minidump.action.export", "导出报告"),
                    translated("minidump.status.exported", "报告已导出：%1")
                        .arg(QDir::toNativeSeparators(result.savePath)));
            }
            return true;
        },
        [this, savePath](std::exception_ptr failure)
        {
            // 写入失败：先收起进度行，再弹出失败提示。
            finishStripByKey(this, exportProgressKey());
            QString detail = QString::number(ERROR_UNHANDLED_EXCEPTION);
            try { if (failure) std::rethrow_exception(failure); }
            catch (const std::exception& error) { detail = QString::fromUtf8(error.what()); }
            catch (...) {}
            QMessageBox::warning(this,
                translated("minidump.dialog.export_failed.title", "导出失败"),
                translated("minidump.dialog.export_failed.body", "无法写入目标文件：%1")
                    .arg(QDir::toNativeSeparators(savePath) + QLatin1Char('\n') + detail));
        });
    if (ticket == 0)
    {
        QMessageBox::warning(this,
            translated("minidump.dialog.export_failed.title", "导出失败"),
            translated("minidump.dialog.export_failed.body", "无法写入目标文件：%1")
                .arg(QDir::toNativeSeparators(savePath) + QLatin1Char('\n') +
                    QString::number(ERROR_OPERATION_ABORTED)));
    }
    else if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(this, exportProgressKey()))
    {
        // 导出已受理：报告未缓存时先生成全文再写入文件，两步都没有可报告的计数，显示忙碌滑块；
        // 写入事务不可撤回，不提供取消。
        strip->start(QStringLiteral("正在写入解析报告"), 0);
    }
}

void MinidumpDock::setStatus(
    const char* key,
    const char* fallback,
    const QStringList& arguments)
{
    // 记录键与参数：语言切换时 refreshStatus 按新语言重新渲染。
    m_statusKey = QString::fromLatin1(key);
    m_statusFallback = QString::fromUtf8(fallback);
    m_statusArguments = arguments;
    refreshStatus();
}

void MinidumpDock::refreshStatus()
{
    if (m_statusLabel == nullptr || m_statusKey.isEmpty())
    {
        return;
    }
    // text：先取词条再依次代入参数；参数本身保持原样（路径等动态内容）。
    QString text = ks::i18n::text(m_statusKey, m_statusFallback);
    for (const QString& argument : m_statusArguments)
    {
        text = text.arg(argument);
    }
    m_statusLabel->setText(text);
}

void MinidumpDock::setBusy(const bool busy)
{
    m_parseBusy = busy;
    // 解析期间冻结全部入口按钮，防止并发解析同一控件状态。
    m_parseButton->setEnabled(!busy);
    m_browseButton->setEnabled(!busy);
    m_systemDirButton->setEnabled(!busy);
    // 崩溃历史按钮在解析或自身读取期间都不可用，避免两个任务同时改写结果页。
    m_crashHistoryButton->setEnabled(!busy && !m_historyBusy);
    m_exportButton->setEnabled(!busy && m_lastResult && m_lastResult->success &&
        (m_exportOperation == nullptr || !m_exportOperation->isBusy()));
}
