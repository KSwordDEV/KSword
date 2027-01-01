// ============================================================
// MinidumpDock.ResultMenus.cpp
// 作用：
// - 实现转储结果表的右键与双击动作：
//   1) 带地址列的表（肇事模块、调用栈、线程、模块/驱动、内存区域、已卸载模块）
//      右键“在内存视图中查看”，切到本页“内存查看器”页签并定位到该地址；
//   2) 崩溃历史表右键“解析这个转储”，双击同样解析，走现有 openDumpFile 流程；
//   3) 内存区域表双击一行，同样切到内存查看器并定位到该区域起始地址；
// - 菜单项在弹出前冻结当前解析结果、地址和转储路径，点击时不再读取当前选中行；
// - 复制/导出等共享表格菜单项由全局表格设施在菜单显示时自动补上，这里不重复添加；
// - 只做只读跳转，不改转储解析本身，也不修改任何文件。
// 调用方式：
// - MinidumpDock::buildUi 预创建表格后调用 installResultMenus() 一次。
// ============================================================

#include "MinidumpDock.h"
#include "../UI/KeyboardItemActivation.h"

#include "DumpMemoryView.h"
#include "Internationalization/LanguageManager.h"
#include "MinidumpFormat.h"
#include "theme.h"

#include <QAction>
#include <QDir>
#include <QFileInfo>
#include <QIcon>
#include <QList>
#include <QMenu>
#include <QMessageBox>
#include <QModelIndex>
#include <QPoint>
#include <QTabWidget>
#include <QTableWidget>
#include <QTableWidgetItem>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace
{
    // MemoryJumpCandidate：结果表一行里可以跳到内存查看器的一个地址。
    struct MemoryJumpCandidate
    {
        QString label;             // label：该地址所在列的表头文字（已按当前语言显示）。
        std::uint64_t address = 0; // address：该列对应的虚拟地址，0 表示此行没有记录。
    };

    // CrashDumpState：崩溃历史某一行能否“解析这个转储”。
    enum class CrashDumpState
    {
        NoRow,   // NoRow：右键点在空白处，没有命中任何记录。
        Loading, // Loading：表格还没按当前结果填完，行号暂时对不上记录。
        NoDump,  // NoDump：这条记录本身没有转储路径（硬挂死、筛选器加载等）。
        Missing, // Missing：记录里有路径，但文件已不存在。
        Busy,    // Busy：正在解析其他转储，现有解析流程会忽略新的请求。
        Ready    // Ready：可以立即解析。
    };

    // CrashDumpTarget：弹菜单或双击时冻结的转储目标。
    struct CrashDumpTarget
    {
        CrashDumpState state = CrashDumpState::NoRow; // state：该行当前能否解析。
        QString path;                                  // path：本地风格的转储完整路径，可为空。
    };

    // formatAddress 作用：把地址格式化成 0x 大写十六进制，与结果表的显示一致。
    // 传入 value 地址；返回显示文本。
    QString formatAddress(const std::uint64_t value)
    {
        return QStringLiteral("0x%1").arg(QString::number(value, 16).toUpper());
    }

    // notCapturedText 作用：地址不在转储保存的内存里时的说明，先写发生了什么，再写能做什么。
    // 传入 address 目标地址；返回菜单悬停说明与弹窗共用的文字。
    QString notCapturedText(const std::uint64_t address)
    {
        return ks::i18n::sourceText(QStringLiteral("地址 %1 不在转储保存的内存里，转储可能只包含部分内存。改用完整内存转储可以看到更多地址。"))
            .arg(formatAddress(address));
    }

    // missingDumpText 作用：转储文件已不存在时的说明，写明路径。
    // 传入 path 转储路径；返回菜单悬停说明与弹窗共用的文字。
    QString missingDumpText(const QString& path)
    {
        return ks::i18n::sourceText(QStringLiteral("文件不存在，可能已被清理：%1")).arg(path);
    }

    // busyParseText 作用：正在解析其他转储时的说明；返回菜单悬停说明与弹窗共用的文字。
    QString busyParseText()
    {
        return ks::i18n::sourceText(QStringLiteral("正在解析其他转储，完成后再试"));
    }

    // loadingRowsText 作用：表格还在填充、行号暂时对不上记录时的说明。
    QString loadingRowsText()
    {
        return ks::i18n::sourceText(QStringLiteral("结果还在填充，稍后再试"));
    }

    // resolveCrashDumpTarget 作用：根据当前结果和行号，判断崩溃历史这一行能否解析转储。
    // 传入 result 当前解析结果（可为空）、row 行号（-1 表示空白处）、
    // tableCurrent 表格是否已按当前结果填完、parseBusy 是否正在解析；返回冻结后的目标。
    // 文件存在性只取本地文件属性，不打开文件。
    CrashDumpTarget resolveCrashDumpTarget(
        const ks::minidump::DumpParseResult* const result,
        const int row,
        const bool tableCurrent,
        const bool parseBusy)
    {
        CrashDumpTarget target; // target：返回给菜单/双击的目标，默认“未命中记录”。
        if (result == nullptr || row < 0)
        {
            return target;
        }

        // 表格未填完或行号越界：行号还不能对应 crashHistory 里的同一条记录。
        if (!tableCurrent || static_cast<std::size_t>(row) >= result->crashHistory.size())
        {
            target.state = CrashDumpState::Loading;
            return target;
        }

        // 路径来自系统日志，统一转成本地风格分隔符后再判断。
        target.path = QDir::toNativeSeparators(
            result->crashHistory[static_cast<std::size_t>(row)].dumpPath.trimmed());
        if (target.path.isEmpty())
        {
            target.state = CrashDumpState::NoDump;
        }
        else if (!QFileInfo(target.path).isFile())
        {
            target.state = CrashDumpState::Missing;
        }
        else if (parseBusy)
        {
            target.state = CrashDumpState::Busy;
        }
        else
        {
            target.state = CrashDumpState::Ready;
        }
        return target;
    }

    // crashDumpToolTip 作用：按目标状态生成“解析这个转储”的悬停说明。
    // 传入 target 冻结的目标；返回悬停文字，禁用时写明原因。
    QString crashDumpToolTip(const CrashDumpTarget& target)
    {
        switch (target.state)
        {
        case CrashDumpState::NoRow:
            return ks::i18n::sourceText(QStringLiteral("请在一条蓝屏记录上右键"));
        case CrashDumpState::Loading:
            return loadingRowsText();
        case CrashDumpState::NoDump:
            return ks::i18n::sourceText(QStringLiteral("这条记录没有转储文件"));
        case CrashDumpState::Missing:
            return missingDumpText(target.path);
        case CrashDumpState::Busy:
            return busyParseText();
        case CrashDumpState::Ready:
            break;
        }
        return ks::i18n::sourceText(QStringLiteral("在此页解析 %1，只读不修改文件")).arg(target.path);
    }
}

void MinidumpDock::installResultMenus()
{
    // addressTables：带地址列的结果表；每张表有哪些地址列见 showAddressTableMenu。
    const QList<QTableWidget*> addressTables{
        m_blameTable,
        m_stackTable,
        m_threadTable,
        m_moduleTable,
        m_memoryTable,
        m_unloadedTable };
    for (QTableWidget* const table : addressTables)
    {
        if (table == nullptr)
        {
            continue;
        }
        // 改成自定义菜单后，全局表格设施会在菜单显示时补上复制/导出，原有菜单项保持不变。
        table->setContextMenuPolicy(Qt::CustomContextMenu);
        connect(table, &QTableWidget::customContextMenuRequested, this,
            [this, table](const QPoint& position) { showAddressTableMenu(table, position); });
    }

    // 内存区域表：双击（或无鼠标模式回车）一行，切到内存查看器并定位到该区域起始地址，
    // 与右键“在内存视图中查看基址”走同一个跳转入口。
    connect(m_memoryTable, &QTableWidget::cellDoubleClicked, this,
        [this](const int row, const int) { activateMemoryRegionRow(row); });
    ks::ui::InstallKeyboardItemActivation(m_memoryTable);

    // 崩溃历史表：右键与双击都解析该行记录的转储；原先双击没有动作。
    m_crashHistoryTable->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_crashHistoryTable, &QTableWidget::customContextMenuRequested, this,
        [this](const QPoint& position) { showCrashHistoryMenu(position); });
    connect(m_crashHistoryTable, &QTableWidget::cellDoubleClicked, this,
        [this](const int row, const int) { activateCrashHistoryRow(row); });
    // 无鼠标模式下回车等同双击，与驱动页等列表的默认动作一致。
    ks::ui::InstallKeyboardItemActivation(m_crashHistoryTable);
}

bool MinidumpDock::isResultTableCurrent(QTableWidget* const table) const
{
    if (table == nullptr || !m_lastResult)
    {
        return false;
    }

    // page：表格所在的页签页；宽表外面包着 A/B/C 列组页，已投影集合登记的是外层页。
    QWidget* page = table;
    if (table == m_moduleTable)
    {
        page = m_modulePage;
    }
    else if (table == m_threadTable)
    {
        page = m_threadPage;
    }
    else if (table == m_memoryTable)
    {
        page = m_memoryPage;
    }
    else if (table == m_handleTable)
    {
        page = m_handlePage;
    }
    else if (table == m_stackTable)
    {
        page = m_stackPage;
    }

    // 换结果时 renderResult 会清空已投影页集合；页仍在集合里且分批填充已结束，
    // 说明表格内容正是按当前 m_lastResult 填出来的，行号即结果下标（本页各表不排序）。
    return m_projectedResultPages.contains(page)
        && m_resultTableProjections.find(table) == m_resultTableProjections.end();
}

void MinidumpDock::showAddressTableMenu(QTableWidget* const table, const QPoint& position)
{
    if (table == nullptr)
    {
        return;
    }

    // snapshot：弹菜单这一刻的解析结果；菜单项只使用它里面的地址。
    const std::shared_ptr<const ks::minidump::DumpParseResult> snapshot = m_lastResult;
    // clickedIndex：右键命中的单元格；点在空白处时无效。
    const QModelIndex clickedIndex = table->indexAt(position);
    // rowReady：命中了某一行，且表格已按当前结果填完，行号能对应结果里的同一条记录。
    const bool rowReady = snapshot && clickedIndex.isValid() && isResultTableCurrent(table);
    // row：命中行在结果数组中的下标，仅 rowReady 时有效。
    const std::size_t row = rowReady ? static_cast<std::size_t>(clickedIndex.row()) : 0;

    // candidates：这一行可以跳转的地址列（列标题 + 地址值）。
    std::vector<MemoryJumpCandidate> candidates;
    // addCandidate：按列号取表头文字并登记地址；列号与 MinidumpDock.Tables.cpp 的填充顺序一致。
    const auto addCandidate = [table, &candidates](const int column, const std::uint64_t address)
    {
        const QTableWidgetItem* const header = table->horizontalHeaderItem(column);
        candidates.push_back({ header != nullptr ? header->text() : QString(), address });
    };

    // ---- 按表取这一行的地址：只读冻结的 snapshot，不读单元格文字 ----
    if (rowReady)
    {
        const ks::minidump::DumpParseResult& result = *snapshot; // result：冻结结果的只读引用。
        if (table == m_blameTable && row < result.analysis.blame.size())
        {
            // 肇事模块：第 2 列“命中地址”。
            addCandidate(2, result.analysis.blame[row].address);
        }
        else if (table == m_stackTable && row < result.stackFrames.size())
        {
            // 调用栈：第 4 列“返回地址”（第 0 帧即崩溃指令地址）、第 5 列“栈地址”。
            addCandidate(4, result.stackFrames[row].address);
            addCandidate(5, result.stackFrames[row].stackAddress);
        }
        else if (table == m_threadTable && row < result.threads.size())
        {
            // 线程：第 3 列“指令指针”、第 5 列“起始地址”、第 9 列“栈基址”。
            addCandidate(3, result.threads[row].instructionPointer);
            addCandidate(5, result.threads[row].startAddress);
            addCandidate(9, result.threads[row].stackBase);
        }
        else if (table == m_moduleTable && row < result.modules.size())
        {
            // 模块/驱动：第 1 列“基址”。
            addCandidate(1, result.modules[row].base);
        }
        else if (table == m_memoryTable && row < result.memoryRegions.size())
        {
            // 内存区域：第 0 列“基址”（区域起始地址）。
            addCandidate(0, result.memoryRegions[row].base);
        }
        else if (table == m_unloadedTable && row < result.unloadedModules.size())
        {
            // 已卸载模块：第 1 列“基址”。
            addCandidate(1, result.unloadedModules[row].base);
        }
    }

    // menu：仅在本次右键期间存在；显式不透明样式，避免透明继承导致黑底黑字。
    QMenu menu(table);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    // 禁用原因写在悬停说明里，必须打开菜单 tooltip。
    menu.setToolTipsVisible(true);
    // memoryIcon：内存查看动作的图标（十六进制视图）。
    const QIcon memoryIcon(QStringLiteral(":/Icon/memwb_tab_hex.svg"));

    // 没有命中可用行时仍放一项禁用说明，让用户知道这里能做什么；菜单也不会是空的。
    if (candidates.empty())
    {
        QAction* const placeholderAction = menu.addAction(
            memoryIcon, ks::i18n::sourceText(QStringLiteral("在内存视图中查看")));
        placeholderAction->setEnabled(false);
        placeholderAction->setToolTip(clickedIndex.isValid() && !rowReady
            ? loadingRowsText()
            : ks::i18n::sourceText(QStringLiteral("请在有地址的行上右键")));
    }

    // hasCapturedMemory：转储是否保存了可直接读取的内存；没有时内存查看器页签也不存在。
    const bool hasCapturedMemory = snapshot && !snapshot->capturedMemoryRanges.empty();
    for (const MemoryJumpCandidate& candidate : candidates)
    {
        // actionText：带上列名，区分同一行里的多个地址。
        const QString actionText = candidate.label.isEmpty()
            ? ks::i18n::sourceText(QStringLiteral("在内存视图中查看"))
            : ks::i18n::sourceText(QStringLiteral("在内存视图中查看%1")).arg(candidate.label);
        QAction* const jumpAction = menu.addAction(memoryIcon, actionText);

        // canJump/toolTip：能否跳转及悬停说明；不能跳转时说明原因与可做的事。
        bool canJump = false;
        QString toolTip;
        if (candidate.address == 0)
        {
            toolTip = ks::i18n::sourceText(QStringLiteral("此行没有记录这个地址"));
        }
        else if (!hasCapturedMemory)
        {
            toolTip = ks::i18n::sourceText(QStringLiteral("这份转储没有保存可查看的内存，改用完整内存转储再试"));
        }
        else if (!DumpMemoryView::isAddressCaptured(*snapshot, candidate.address))
        {
            toolTip = notCapturedText(candidate.address);
        }
        else
        {
            canJump = true;
            toolTip = ks::i18n::sourceText(QStringLiteral("切到内存查看器，只读查看 %1"))
                .arg(formatAddress(candidate.address));
        }
        jumpAction->setEnabled(canJump);
        jumpAction->setToolTip(toolTip);

        // frozenAddress：按值冻结的目标地址，点击时与 snapshot 一起交给跳转入口。
        const std::uint64_t frozenAddress = candidate.address;
        connect(jumpAction, &QAction::triggered, &menu,
            [this, snapshot, frozenAddress]() { jumpToMemoryView(snapshot, frozenAddress); });
    }

    // 菜单显示时全局表格设施会在末尾补上复制/导出项。
    menu.exec(table->viewport()->mapToGlobal(position));
}

void MinidumpDock::jumpToMemoryView(
    const std::shared_ptr<const ks::minidump::DumpParseResult>& snapshot,
    const std::uint64_t address)
{
    // title：本函数各种失败弹窗共用的标题。
    const QString title = ks::i18n::sourceText(QStringLiteral("无法查看内存"));

    // 菜单打开期间解析结果可能被新解析替换：冻结的地址属于旧结果，不能拿去读新转储。
    if (!snapshot || snapshot != m_lastResult)
    {
        QMessageBox::information(this, title,
            ks::i18n::sourceText(QStringLiteral("解析结果已经更新，这个地址属于上一份结果。请在新结果里重新右键选择。")));
        return;
    }

    // memoryIndex：内存查看器页签下标；转储没有保存可读内存时该页签不存在。
    const int memoryIndex = m_resultTabs->indexOf(m_memoryView);
    if (memoryIndex < 0 || !DumpMemoryView::isAddressCaptured(*snapshot, address))
    {
        QMessageBox::information(this, title, notCapturedText(address));
        return;
    }

    // 切页签：首次进入时 currentChanged 会调用 setDumpData，把当前转储关联到查看器。
    m_resultTabs->setCurrentIndex(memoryIndex);
    // 查看器按同一份范围表复核；正常情况下必定接受，拒绝时同样说明原因，不静默失败。
    if (!m_memoryView->showAddress(address))
    {
        QMessageBox::information(this, title, notCapturedText(address));
    }
}

void MinidumpDock::showCrashHistoryMenu(const QPoint& position)
{
    // clickedIndex：右键命中的单元格；点在空白处时无效。
    const QModelIndex clickedIndex = m_crashHistoryTable->indexAt(position);
    // target：弹菜单这一刻冻结的转储目标（路径 + 能否解析）。
    const CrashDumpTarget target = resolveCrashDumpTarget(
        m_lastResult.get(),
        clickedIndex.isValid() ? clickedIndex.row() : -1,
        isResultTableCurrent(m_crashHistoryTable),
        m_parseBusy);

    // menu：仅在本次右键期间存在；显式不透明样式，避免透明继承导致黑底黑字。
    QMenu menu(m_crashHistoryTable);
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    // 禁用原因（无转储、文件已被清理、正在解析）写在悬停说明里，必须打开菜单 tooltip。
    menu.setToolTipsVisible(true);

    // parseAction：解析这一行记录的转储；只有文件存在且没有其他解析时可用。
    QAction* const parseAction = menu.addAction(
        QIcon(QStringLiteral(":/Icon/disk_analyze.svg")),
        ks::i18n::sourceText(QStringLiteral("解析这个转储")));
    parseAction->setEnabled(target.state == CrashDumpState::Ready);
    parseAction->setToolTip(crashDumpToolTip(target));

    // frozenPath：按值冻结的转储路径，点击时不再读取当前选中行。
    const QString frozenPath = target.path;
    connect(parseAction, &QAction::triggered, &menu,
        [this, frozenPath]() { openCrashHistoryDump(frozenPath); });

    // 菜单显示时全局表格设施会在末尾补上复制/导出项。
    menu.exec(m_crashHistoryTable->viewport()->mapToGlobal(position));
}

void MinidumpDock::activateCrashHistoryRow(const int row)
{
    // target：双击这一刻冻结的转储目标。
    const CrashDumpTarget target = resolveCrashDumpTarget(
        m_lastResult.get(), row, isResultTableCurrent(m_crashHistoryTable), m_parseBusy);
    switch (target.state)
    {
    case CrashDumpState::Ready:
    case CrashDumpState::Missing:
    case CrashDumpState::Busy:
        // 有转储路径的记录：交给统一入口，文件缺失或正在解析时由它弹窗说明。
        openCrashHistoryDump(target.path);
        return;
    case CrashDumpState::NoRow:
    case CrashDumpState::Loading:
    case CrashDumpState::NoDump:
        // 没有转储可解析：保持原来的双击无动作。
        return;
    }
}

void MinidumpDock::activateMemoryRegionRow(const int row)
{
    // snapshot：双击这一刻的解析结果；跳转入口会再核对它仍是当前结果。
    const std::shared_ptr<const ks::minidump::DumpParseResult> snapshot = m_lastResult;
    // 表格未按当前结果填完时行号还对不上 memoryRegions 下标，保持无动作。
    if (!snapshot || row < 0 || !isResultTableCurrent(m_memoryTable)
        || static_cast<std::size_t>(row) >= snapshot->memoryRegions.size())
    {
        return;
    }

    // regionBase：被双击区域的起始地址；只记录了属性、没有保存字节的区域不跳转。
    const std::uint64_t regionBase = snapshot->memoryRegions[static_cast<std::size_t>(row)].base;
    if (regionBase == 0 || !DumpMemoryView::isAddressCaptured(*snapshot, regionBase))
    {
        return;
    }
    jumpToMemoryView(snapshot, regionBase);
}

void MinidumpDock::openCrashHistoryDump(const QString& dumpPath)
{
    // title：失败弹窗标题，沿用已有的“无法解析”词条。
    const QString title = translated("minidump.dialog.invalid_file.title", "无法解析");

    // 菜单打开到点击之间文件可能被清理，执行前再确认一次。
    if (dumpPath.isEmpty() || !QFileInfo(dumpPath).isFile())
    {
        QMessageBox::information(this, title, missingDumpText(dumpPath));
        return;
    }

    // 现有解析流程在解析进行中会忽略新请求，这里先说明原因，避免点了看起来没反应。
    if (m_parseBusy)
    {
        QMessageBox::information(this, title, busyParseText());
        return;
    }

    // 走现有打开流程：填入路径输入框并在后台解析，结果替换当前页面。
    openDumpFile(dumpPath);
}
