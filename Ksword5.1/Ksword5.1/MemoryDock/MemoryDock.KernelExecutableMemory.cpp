#include "MemoryDock.Internal.h"
#include "../UI/TableContextMenu.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/PageControlStyle.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/AdaptivePageScroll.h" // ks::ui::EnablePageInnerScroll：页内滚动壳。
#include "../UI/TableInteractionSupport.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/DetailLayoutRegistry.h"
/* 统一入口：这一页不需要知道 GPA、EPT 叶或 ruleId。 */
#include "../UI/HvmWatchDialog.h"
#include "../UI/VerdictPresentation.h" // 判定等级、判定文字颜色与判定角色。
#include "../UI/VerdictTableSupport.h" // VerdictRowRoleData：自定义模型 data() 里的判定整行淡底色与判定角色。

#include "../UI/InlineProgressStrip.h"     // 内核可执行页扫描的页内进度行。
#include "../UI/InlineProgressStripHost.h" // 进度行登记在页面名下，不扩充 MemoryDock.h 成员。

#include <QColor>      // QColor：风险标志列判定文字颜色。
#include <QPixmap>

#include <chrono>      // std::chrono::steady_clock：记录扫描耗时，写进页底摘要行。
#include <memory>
#include "../UI/TableColumnAutoFit.h"
#include "../UI/TableRowFilterSupport.h"

using namespace ksword::memory_dock_internal;

namespace
{
    // KernelExecutableColumn:
    // - Input: table column enum used by MemoryDock's kernel executable scan UI.
    // - Processing: keeps column numbers stable when rows are rebuilt or sorted.
    // - Return behavior: enum values are converted to int at call sites.
    enum class KernelExecutableColumn : int
    {
        Va = 0,
        RegionSize,
        PageCount,
        PageSize,
        Permissions,
        Owner,
        ModuleBase,
        ModulePath,
        RiskFlags,
        Verdict, // 判定列：逻辑列追加在最后（保存的列号不变），显示时移到 VA 右侧。
        Count
    };

    int kernelExecutableColumnIndex(const KernelExecutableColumn column)
    {
        // 输入：KernelExecutableColumn 枚举值。
        // 处理：执行窄化到 QTableWidget 使用的 int 列号。
        // 返回：对应的表格列号。
        return static_cast<int>(column);
    }

    QString wideToQString(const std::wstring& text)
    {
        // 输入：ArkDriverClient 返回的 UTF-16 宽字符串。
        // 处理：统一转为 QString，空文本保留为空。
        // 返回：可供 Qt UI 展示和过滤的 QString。
        return text.empty() ? QString() : QString::fromStdWString(text);
    }

    QString kernelExecutableIoMessageText(const std::string& messageText)
    {
        // 输入：ArkDriverClient 返回的原始 io.message。
        // 处理：将 DeviceIoControl/unsupported/空消息等底层字符串转换为用户可读说明。
        // 返回：适合状态栏和详情区展示的中文文本。
        if (messageText.empty())
        {
            return QStringLiteral("无额外驱动消息");
        }

        const QString rawText = QString::fromStdString(messageText).trimmed();
        if (rawText.isEmpty())
        {
            return QStringLiteral("无额外驱动消息");
        }
        if (rawText.contains(QStringLiteral("DeviceIoControl"), Qt::CaseInsensitive))
        {
            return QStringLiteral("驱动接口调用失败或当前驱动版本不支持内核可执行页扫描入口");
        }
        if (rawText.contains(QStringLiteral("unsupported"), Qt::CaseInsensitive) ||
            rawText.contains(QStringLiteral("not implemented"), Qt::CaseInsensitive))
        {
            return QStringLiteral("当前驱动版本尚未提供内核可执行页扫描入口");
        }
        if (rawText.contains(QStringLiteral("too small"), Qt::CaseInsensitive) ||
            rawText.contains(QStringLiteral("invalid"), Qt::CaseInsensitive))
        {
            return QStringLiteral("驱动返回数据格式不完整，当前扫描结果已丢弃");
        }
        return rawText;
    }

    QString hexValue(const std::uint64_t value)
    {
        // 输入：64 位诊断值。
        // 处理：格式化为固定宽度十六进制，便于地址列排序外的文本展示。
        // 返回：0x 前缀大写十六进制字符串。
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(value), 16, 16, QChar('0'))
            .toUpper();
    }

    QString byteSizeText(const std::uint64_t byteCount)
    {
        // 输入：字节数，用于区域大小这类需要横向比较体量的列。
        // 处理：按 1024 进位折算到 KB/MB/GB，1KB 以下保留原始字节数，避免小页区间被折没。
        // 返回：带单位的可读文本；真正的排序依据由 NumericTableItem 的原始字节数提供。
        constexpr double kUnitStep = 1024.0;
        if (byteCount < 1024ULL)
        {
            return QStringLiteral("%1 B").arg(static_cast<qulonglong>(byteCount));
        }

        double scaledValue = static_cast<double>(byteCount) / kUnitStep;
        // 单位表按 KB 起步，最大到 TB；超出范围时停在最后一个单位上继续放大数值。
        constexpr int kUnitCount = 4;
        const char* const unitNames[kUnitCount] = { "KB", "MB", "GB", "TB" };
        int unitIndex = 0;
        while (scaledValue >= kUnitStep && unitIndex + 1 < kUnitCount)
        {
            scaledValue /= kUnitStep;
            ++unitIndex;
        }
        return QStringLiteral("%1 %2")
            .arg(scaledValue, 0, 'f', 2)
            .arg(QString::fromLatin1(unitNames[unitIndex]));
    }

    QString permissionText(const std::uint32_t flags)
    {
        // 输入：KernelExecutableMemoryPermission* 位集合。
        // 处理：转换为紧凑权限文本，保留 NX/Large/User/Global 等诊断位。
        // 返回：权限展示字符串，例如 R-X | Large | Global。
        QStringList parts;
        QString rwx;
        rwx += (flags & ksword::ark::KernelExecutableMemoryPermissionPresent) ? QChar('R') : QChar('-');
        rwx += (flags & ksword::ark::KernelExecutableMemoryPermissionWritable) ? QChar('W') : QChar('-');
        rwx += (flags & ksword::ark::KernelExecutableMemoryPermissionNoExecute) ? QChar('-') : QChar('X');
        parts << rwx;
        if (flags & ksword::ark::KernelExecutableMemoryPermissionNoExecute)
        {
            parts << QStringLiteral("NX");
        }
        if (flags & ksword::ark::KernelExecutableMemoryPermissionLargePage)
        {
            parts << QStringLiteral("Large");
        }
        if (flags & ksword::ark::KernelExecutableMemoryPermissionUser)
        {
            parts << QStringLiteral("User");
        }
        if (flags & ksword::ark::KernelExecutableMemoryPermissionGlobal)
        {
            parts << QStringLiteral("Global");
        }
        return parts.join(QStringLiteral(" | "));
    }

    QString riskFlagsText(const std::uint32_t flags)
    {
        // 输入：KernelExecutableMemoryRisk* 位集合。
        // 处理：标签与判定骨架共用一份（KernelExecutableRiskFlagSources），表格、详情与说明条写法一致；
        //       “非模块执行”“页首读取失败”两位以前没有文字，只带这两位的行风险列是空的。
        // 返回：无风险时返回“正常”；只有未识别的位时返回原始十六进制；否则返回用竖线分隔的风险标签。
        if (flags == 0U)
        {
            return QStringLiteral("正常");
        }
        const QStringList parts = ksword::memory_dock::KernelExecutableRiskFlagSources(flags);
        if (parts.isEmpty())
        {
            return QStringLiteral("0x%1").arg(flags, 8, 16, QChar('0'));
        }
        return parts.join(QStringLiteral(" | "));
    }

    QString ownerKindText(const std::uint32_t ownerKind)
    {
        // 输入：Prompt-1 响应中的 ownerKind 枚举值。
        // 处理：只按共享协议定义的 ownerKind 做 UI 文本映射，不推断额外语义。
        // 返回：Owner 列和详情页可直接展示的中文分类文本。
        switch (ownerKind)
        {
        case KSWORD_ARK_KERNEL_EXEC_OWNER_MODULE_TEXT:
            return QStringLiteral("模块 .text");
        case KSWORD_ARK_KERNEL_EXEC_OWNER_MODULE_NON_TEXT:
            return QStringLiteral("模块非 .text");
        case KSWORD_ARK_KERNEL_EXEC_OWNER_MODULE_WRITABLE_EXECUTABLE:
            return QStringLiteral("模块 WX");
        case KSWORD_ARK_KERNEL_EXEC_OWNER_UNKNOWN:
        default:
            return QStringLiteral("未知(%1)").arg(ownerKind);
        }
    }

    QTableWidgetItem* createTextItem(const QString& text)
    {
        // 输入：单元格展示文本。
        // 处理：创建只读表格项并设置垂直居中。
        // 返回：交给 QTableWidget 接管生命周期的 item 指针。
        QTableWidgetItem* item = new QTableWidgetItem(text);
        item->setTextAlignment(Qt::AlignVCenter | Qt::AlignLeft);
        return item;
    }

    QString kernelExecutableCopyMenuStyle()
    {
        // 输入：无。
        // 处理：生成不透明右键菜单样式，避免透明父容器造成黑底黑字。
        // 返回：可直接设置到 QMenu 的样式字符串。
        // 右键菜单一律走全局主题实现，避免每个页面各拼一份互相漂移的 QSS。
        return KswordTheme::ContextMenuStyle();
    }

    QString kernelExecutableRowText(MemoryTableView* table, const int rowIndex)
    {
        // 输入：内核可执行页表和目标行号。
        // 处理：按当前列顺序读取单元格，拼接为 TSV。
        // 返回：可写入剪贴板的单行文本。
        if (table == nullptr || rowIndex < 0 || rowIndex >= table->rowCount())
        {
            return QString();
        }

        QStringList fields;
        fields.reserve(table->columnCount());
        for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
        {
            const QModelIndex item = table->model()->index(rowIndex, columnIndex);
            fields.push_back(item.isValid() ? item.data(Qt::DisplayRole).toString() : QString());
        }
        return fields.join(QLatin1Char('\t'));
    }

    void installKernelExecutableCopyMenu(MemoryTableView* table)
    {
        // 输入：内核可执行页扫描表。
        // 处理：安装只读“复制当前行”菜单。
        // 返回：无，不触发任何 R0 操作。
        if (table == nullptr)
        {
            return;
        }

        table->setContextMenuPolicy(Qt::CustomContextMenu);
        QObject::connect(table, &QTableView::customContextMenuRequested, table, [table](const QPoint& localPosition)
        {
            const QModelIndex clickedIndex = table->indexAt(localPosition);
            const int rowIndex = clickedIndex.isValid() ? clickedIndex.row() : table->currentRow();
            if (clickedIndex.isValid())
            {
                table->setCurrentCell(clickedIndex.row(), clickedIndex.column());
                table->selectRow(clickedIndex.row());
            }

            QMenu menu(table);
            menu.setStyleSheet(kernelExecutableCopyMenuStyle());
            QAction* copyRowAction = menu.addAction(
                QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
                QStringLiteral("复制当前行"));
            // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
            ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
            copyRowAction->setEnabled(rowIndex >= 0 && rowIndex < table->rowCount());
            // 内核可执行页的 VA 是内核虚拟地址：在工作台里切到内核范围打开。
            (void)addOpenInWorkbenchAction(
                menu, table, rowIndex, kernelExecutableColumnIndex(KernelExecutableColumn::Va), true);

            /*
             * 三种访问各给一项，而不是一个"监视"再弹二级菜单。
             *
             * 选哪一种不是偏好，是在问不同的问题：写=谁改它，执行=谁跑它，
             * 读=谁在扫它。把三者折进一个入口，用户就得先想明白自己要问什么
             * 才点得下去，而这一页的读者往往正是还不确定的那个人。
             */
            const quint64 rowAddress = (rowIndex >= 0 && table->model()->index(rowIndex, 0).isValid())
                ? table->model()->index(rowIndex, 0).data(Qt::UserRole).toULongLong()
                : 0ULL;
            menu.addSeparator();
            QMenu* const watchMenu = menu.addMenu(QStringLiteral("HVM 监视这一页的下一次访问"));
            watchMenu->setStyleSheet(kernelExecutableCopyMenuStyle());
            QAction* const watchWrite = watchMenu->addAction(QStringLiteral("写入"));
            QAction* const watchExecute = watchMenu->addAction(QStringLiteral("执行"));
            QAction* const watchRead = watchMenu->addAction(QStringLiteral("读取"));
            watchMenu->setEnabled(rowAddress != 0ULL);
            /*
             * 另加一条：谁改了这一页的**映射**。
             *
             * 与上面三条问的不是一件事。上面盯页里的内容，这一条盯指向这一页
             * 的那一项 PTE——一段可执行内核内存被整页重映射到别处时，页里一个
             * 字节都不用改，上面三条永远不会响。
             */
            QAction* const watchPte = menu.addAction(
                QStringLiteral("HVM 监视这一页的页表项（谁改了它的映射）"));
            watchPte->setEnabled(rowAddress != 0ULL);
            // 与“内核内存证据”表的同名菜单项共用一句说明。
            watchPte->setToolTip(ks::i18n::sourceText(QStringLiteral(
                "监视指向这一页的页表项。整页被换到别处时，内容不变，只有这一项会变。")));
            // QMenu 默认不显示 QAction 的 tooltip，打开后上面这句说明才看得到。
            menu.setToolTipsVisible(true);

            QAction* const chosen = menu.exec(table->viewport()->mapToGlobal(localPosition));
            if (chosen == watchPte && rowAddress != 0ULL)
            {
                ks::ui::openHvmWatchOnPte(
                    table,
                    rowAddress,
                    QStringLiteral("可执行内核内存 %1")
                        .arg(rowAddress, 16, 16, QLatin1Char('0')));
                return;
            }
            if (chosen == copyRowAction)
            {
                QClipboard* clipboard = QApplication::clipboard();
                if (clipboard != nullptr)
                {
                    clipboard->setText(kernelExecutableRowText(table, rowIndex));
                }
            }
            else if (rowAddress != 0ULL &&
                     (chosen == watchWrite || chosen == watchExecute || chosen == watchRead))
            {
                ks::ui::HvmWatchRequest request;
                request.virtualAddress = true;
                request.address = rowAddress;
                // 这一页上选中的是一整块可执行区域，没有更细的"用户关心的
                // 几个字节"可言，所以请求范围就是整页。
                request.length = 0ULL;
                request.access = chosen == watchWrite
                    ? KSWORD_ARK_HVM_EPT_ACCESS_WRITE
                    : chosen == watchExecute
                        ? KSWORD_ARK_HVM_EPT_ACCESS_EXECUTE
                        : KSWORD_ARK_HVM_EPT_ACCESS_READ;
                request.label = QStringLiteral("可执行内核内存 %1")
                    .arg(rowAddress, 16, 16, QLatin1Char('0'));
                ks::ui::openHvmWatch(table, request);
            }
        });
    }



    QTableWidgetItem* createNumericItem(const QString& text, const qulonglong numericValue)
    {
        // 输入：展示文本（十六进制 VA、带单位大小、纯数字计数皆可）与参与排序的原始数值。
        // 处理：统一改用全局 ks::ui::NumericTableItem，排序读 NumericSortRole，DisplayRole 文本不被覆盖；
        //       另外把原始数值写进 Qt::UserRole，供详情面板按 VA 反查缓存行（沿用旧的反查约定）。
        // 返回：交给 QTableWidget 接管生命周期的 item 指针。
        ks::ui::NumericTableItem* item = new ks::ui::NumericTableItem(text, numericValue);
        item->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(numericValue));
        item->setTextAlignment(Qt::AlignVCenter | Qt::AlignLeft);
        return item;
    }

    bool entryMatchesModuleFilter(
        const ksword::ark::KernelExecutableMemoryPageEntry& entry,
        const QString& moduleFilter)
    {
        // 输入：R3 扫描行和模块路径过滤文本。
        // 处理：只按模块路径字段做本地包含匹配；空过滤直接通过。
        // 返回：true 表示该行应显示。
        if (moduleFilter.isEmpty())
        {
            return true;
        }

        return wideToQString(entry.modulePath).contains(moduleFilter, Qt::CaseInsensitive);
    }

    ks::ui::FieldDocument buildKernelExecutableDetailDocument(
        const ksword::ark::KernelExecutableMemoryPageEntry& entry)
    {
        // 输入：当前选中的内核可执行页扫描行。
        // 处理：生成适合 StructuredFieldView 展示的多行诊断文本。
        // 返回：详情文本，调用方直接 setText。
        ks::ui::FieldDocument document;
        document.section(QStringLiteral("内核可执行页扫描详情"));
        document.field(QStringLiteral("VA"), QStringLiteral("%1").arg(hexValue(entry.virtualAddress)));
        document.field(QStringLiteral("RegionSize"), QStringLiteral("%1").arg(hexValue(entry.regionSize)));
        document.field(QStringLiteral("PageCount"), QStringLiteral("%1").arg(entry.pageCount));
        document.field(QStringLiteral("PageSize"), QStringLiteral("%1").arg(entry.pageSize));
        document.field(QStringLiteral("Permissions"), QStringLiteral("%1 (0x%2)")
            .arg(permissionText(entry.permissionFlags))
            .arg(entry.permissionFlags, 8, 16, QChar('0')), true);
        document.field(QStringLiteral("RiskFlags"), QStringLiteral("%1 (0x%2)")
            .arg(riskFlagsText(entry.riskFlags))
            .arg(entry.riskFlags, 8, 16, QChar('0')), true);
        document.field(QStringLiteral("Status"), QStringLiteral("%1").arg(entry.status));
        document.field(QStringLiteral("LastStatus"), QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(static_cast<unsigned long>(entry.lastStatus)), 8, 16, QChar('0')));
        document.field(QStringLiteral("OwnerKind"), QStringLiteral("%1").arg(entry.ownerKind), true);
        document.field(QStringLiteral("Owner"), QStringLiteral("%1").arg(ownerKindText(entry.ownerKind)), true);
        document.field(QStringLiteral("OwnerAddress"), QStringLiteral("%1").arg(hexValue(entry.ownerAddress)));
        document.field(QStringLiteral("ModuleBase"), QStringLiteral("%1").arg(hexValue(entry.moduleBase)));
        document.field(QStringLiteral("ModuleSize"), QStringLiteral("%1").arg(hexValue(entry.moduleSize)));
        document.field(QStringLiteral("ModulePath"), QStringLiteral("%1").arg(wideToQString(entry.modulePath)));

        const QString r0Detail = wideToQString(entry.detail).trimmed();
        if (!r0Detail.isEmpty())
        {
            document.field(QStringLiteral("R0 Detail"), r0Detail);
        }
        return document;
    }

    // kernelExecutableProgressKey 作用：返回内核可执行页扫描进度行的登记名。
    // 说明：登记名沿用原进度条的对象名 kernelExecutableScanProgress，登记对象以此为对象名，
    //       页面上原有的对象标识得以保留。
    // 传出：登记名字符串；进度行登记在 m_tabKernelExecutableMemory 名下。
    QString kernelExecutableProgressKey()
    {
        return QStringLiteral("kernelExecutableScanProgress");
    }

    // finishKernelExecutableStrip 作用：结束内核可执行页的扫描进度行；未安装时什么也不做。
    // 传入：page 为 m_tabKernelExecutableMemory（可为空）。
    void finishKernelExecutableStrip(const QWidget* page)
    {
        if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(page, kernelExecutableProgressKey()))
        {
            strip->finish();
        }
    }
}

QString ksword::memory_dock::KernelExecutableGuidanceReason(const ksword::ark::KernelExecutableMemoryPageEntry& entry)
{
    // 输入：说明条当前行对应的扫描记录（界面线程）。
    // 处理：第一行写驱动标出的风险标志，第二行分别写权限与 Owner（含模块路径），全部是已采集的字段。
    // 返回：已翻译的两行原因文字。
    // riskParts：逐个翻译风险标签；组合后的整串不是词条，不能整串查翻译。
    QStringList riskParts;
    const QStringList riskSources = KernelExecutableRiskFlagSources(entry.riskFlags);
    for (const QString& riskSource : riskSources)
    {
        riskParts << ks::i18n::sourceText(riskSource);
    }
    if (riskParts.isEmpty())
    {
        riskParts << riskFlagsText(entry.riskFlags);
    }
    // fieldText：“名称：值”统一写法，复用同一个词条。
    const QString fieldText = ks::i18n::sourceText(QStringLiteral("%1：%2"));
    const QString riskLine = fieldText.arg(ks::i18n::sourceText(QStringLiteral("风险标志")), riskParts.join(QStringLiteral(" | ")));

    // ownerText：Owner 分类，模块路径非空时接在分类后面。
    QString ownerText = ks::i18n::sourceText(ownerKindText(entry.ownerKind));
    // modulePath：所属模块的完整路径；非模块页为空，此时只写分类。
    const QString modulePath = wideToQString(entry.modulePath).trimmed();
    if (!modulePath.isEmpty())
    {
        ownerText += QLatin1Char(' ') + modulePath;
    }
    // ownerLine：权限与 Owner 各带自己的名称，与内核内存证据页的写法一致。
    const QString ownerLine = fieldText.arg(ks::i18n::sourceText(QStringLiteral("权限")), permissionText(entry.permissionFlags))
        + QStringLiteral(" · ")
        + fieldText.arg(ks::i18n::sourceText(QStringLiteral("Owner")), ownerText);
    return riskLine + QLatin1Char('\n') + ownerLine;
}

void MemoryDock::initializeKernelExecutableMemoryScanTab()
{
    // 输入：无，由 initializeTabs 调用。
    // 处理：构建内核可执行页扫描页面，包含刷新入口、风险/路径过滤、表格和详情编辑器。
    // 返回：无。
    kLogEvent tab7InitEvent;
    info << tab7InitEvent
        << "[MemoryDock] initializeKernelExecutableMemoryScanTab: 构建内核可执行页扫描页面。"
        << eol;

    m_tabKernelExecutableMemory = new QWidget(m_tabWidget);
    // 页面自带内部滚动壳：内容放不下时在页内滚动，不把 Dock 撑高。页面指针身份不变，
    // 扫描进度行登记在页面名下，按登记名取回，不受滚动壳嵌套影响。
    QWidget* const tabContent = ks::ui::EnablePageInnerScroll(m_tabKernelExecutableMemory);
    QVBoxLayout* tabLayout = new QVBoxLayout(tabContent);
    tabLayout->setContentsMargins(6, 6, 6, 6);
    tabLayout->setSpacing(6);

    QHBoxLayout* toolLayout = new QHBoxLayout();
    toolLayout->setContentsMargins(0, 0, 0, 0);
    toolLayout->setSpacing(8);

    m_kernelExecutableRefreshButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_refresh.svg")), QStringLiteral("刷新"), m_tabKernelExecutableMemory);
    // 逐页引导目标：“内核可执行页”页的刷新扫描按钮。
    m_kernelExecutableRefreshButton->setProperty("ks_tour_target", QStringLiteral("ks_memory_kernel_exec_refresh"));
    m_kernelExecutableRefreshButton->setToolTip(QStringLiteral("扫描内核可执行内存"));
    m_kernelExecutableRefreshButton->setStyleSheet(buildBlueButtonStyle());

    // 旧“仅风险项”勾选已换成工具行末尾的判定筛选标签（默认“风险项”，同一批行），由 EvidenceVerdictPanel 创建。
    // 旧工具行忙碌进度条已换成工具行下方的页内进度行（见下方 InstallInlineProgressStrip）。
    m_kernelExecutableModuleFilterEdit = new QLineEdit(m_tabKernelExecutableMemory);
    m_kernelExecutableModuleFilterEdit->setClearButtonEnabled(true);
    m_kernelExecutableModuleFilterEdit->setPlaceholderText(QStringLiteral("按模块路径过滤，如 ntoskrnl.exe / drivers\\xxx.sys"));
    m_kernelExecutableModuleFilterEdit->setToolTip(QStringLiteral("按模块路径子串过滤扫描结果，不区分大小写；留空显示全部"));
    m_kernelExecutableModuleFilterEdit->setStyleSheet(buildBlueInputStyle());
    ks::ui::StyleSearchField(m_kernelExecutableModuleFilterEdit);

    // 工具行：[刷新][模块过滤（伸缩）][判定筛选标签]；采集状态统一写在表格下方的摘要行。
    toolLayout->addWidget(m_kernelExecutableRefreshButton, 0);
    toolLayout->addWidget(m_kernelExecutableModuleFilterEdit, 1);
    ks::ui::NormalizeToolbarRow(toolLayout);
    tabLayout->addLayout(toolLayout);

    // 扫描进度行：紧跟工具行，替代原工具行里的忙碌进度条。R0 扫描一次返回、没有分段进度，
    // 进度行显示忙碌滑块与用时；单次驱动请求无法中途停止，不提供取消按钮。
    ks::ui::InstallInlineProgressStrip(m_tabKernelExecutableMemory, kernelExecutableProgressKey(), tabLayout);

    QSplitter* splitter = new QSplitter(Qt::Vertical, m_tabKernelExecutableMemory);
    tabLayout->addWidget(splitter, 1);

    m_kernelExecutableTable = new MemoryTableView(splitter);
    // 逐页引导目标：“内核可执行页”页的结果表。
    m_kernelExecutableTable->setProperty("ks_tour_target", QStringLiteral("ks_memory_kernel_exec_table"));
    ks::ui::SetTableActionBarMode(m_kernelExecutableTable, ks::ui::TableActionBarMode::Full);
    m_kernelExecutableTable->setHorizontalHeaderLabels(QStringList{
        QStringLiteral("VA"),
        QStringLiteral("区域大小"),
        QStringLiteral("页数"),
        QStringLiteral("页大小"),
        QStringLiteral("权限"),
        QStringLiteral("Owner"),
        QStringLiteral("模块基址"),
        QStringLiteral("模块路径"),
        QStringLiteral("风险标志"),
        QStringLiteral("判定")
        });
    m_kernelExecutableTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_kernelExecutableTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_kernelExecutableTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_kernelExecutableTable->setAlternatingRowColors(true);
    m_kernelExecutableTable->setSortingEnabled(true);
    m_kernelExecutableTable->verticalHeader()->setVisible(false);
    m_kernelExecutableTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_kernelExecutableTable->horizontalHeader()->setSectionResizeMode(kernelExecutableColumnIndex(KernelExecutableColumn::ModulePath), QHeaderView::Stretch);
    m_kernelExecutableTable->setColumnWidth(kernelExecutableColumnIndex(KernelExecutableColumn::Va), 170);
    m_kernelExecutableTable->setColumnWidth(kernelExecutableColumnIndex(KernelExecutableColumn::ModuleBase), 170);
    m_kernelExecutableTable->setColumnWidth(kernelExecutableColumnIndex(KernelExecutableColumn::Owner), 180);
    m_kernelExecutableTable->setColumnWidth(kernelExecutableColumnIndex(KernelExecutableColumn::RiskFlags), 220);
    installKernelExecutableCopyMenu(m_kernelExecutableTable);
    splitter->addWidget(m_kernelExecutableTable);
    ks::ui::SetTableColumnAutoFitEnabled(m_kernelExecutableTable, false);
    ks::ui::SetTableRowFilterBusinessOwnership(m_kernelExecutableTable, ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
    initializeCoreProjection(CoreKind::KernelExecutable);

    QWidget* detailPanel = new QWidget(splitter);
    QHBoxLayout* detailLayout = new QHBoxLayout(detailPanel);
    detailLayout->setContentsMargins(0, 0, 0, 0);
    detailLayout->setSpacing(8);

    m_kernelExecutableDetailEditor = new ks::ui::StructuredFieldView(detailPanel);
    // 逐页引导目标：“内核可执行页”页的详情区。
    m_kernelExecutableDetailEditor->setProperty("ks_tour_target", QStringLiteral("ks_memory_kernel_exec_detail"));
    m_kernelExecutableDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("请选择一条内核可执行页记录查看详情。")));
    detailLayout->addWidget(m_kernelExecutableDetailEditor, 1);
    splitter->addWidget(detailPanel);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_kernelExecutableTable,
        m_kernelExecutableDetailEditor,
        m_tabKernelExecutableMemory);
    // 自适应详情：条件满足时页详情显示在主窗口右侧面板（标题“详情 · 内核可执行页”），否则仍在下方折叠。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_kernelExecutableDetailEditor,
        QStringLiteral("memory.kernel_exec"),
        QStringLiteral("内核可执行页"));

    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    // 判定骨架：判定列移到 VA 右侧，筛选标签追加在工具行末尾，说明条与摘要行放在结果区下方。
    ksword::memory_dock::EvidenceVerdictPanel::initialize(
        *this,
        ksword::memory_dock::EvidencePage::KernelExecutable,
        m_tabKernelExecutableMemory,
        m_kernelExecutableTable,
        kernelExecutableColumnIndex(KernelExecutableColumn::Verdict),
        toolLayout,
        -1,
        tabLayout);

    m_tabWidget->addTab(m_tabKernelExecutableMemory, QStringLiteral("内核可执行页"));
}

void MemoryDock::refreshKernelExecutableMemoryScanAsync()
{
    // 输入：由刷新按钮或初始化路径触发，无参数。
    // 处理：异步调用 DriverClient::scanKernelExecutableMemory，主线程仅负责落地结果。
    // 返回：无。
    if (m_kernelExecutableRefreshInProgress.exchange(true))
    {
        return;
    }

    // 扫描期间禁用刷新入口，避免重复下发 IOCTL；进度条和页底摘要行同步进入“采集中”表现。
    if (m_kernelExecutableRefreshButton != nullptr)
    {
        m_kernelExecutableRefreshButton->setEnabled(false);
    }
    ksword::memory_dock::EvidenceVerdictPanel::beginCollecting(*this, ksword::memory_dock::EvidencePage::KernelExecutable);
    // 页内进度行：总量未知，显示忙碌滑块；短扫描在 400ms 内结束时不会出现。
    if (ks::ui::InlineProgressStrip* const strip =
            ks::ui::FindInlineProgressStrip(m_tabKernelExecutableMemory, kernelExecutableProgressKey()))
    {
        strip->start(QStringLiteral("正在扫描内核可执行页"));
    }

    const std::uint64_t ticket = m_kernelExecutableRefreshTicket.fetch_add(1U) + 1U;
    const QPointer<MemoryDock> guardThis(this);

    std::thread([guardThis, ticket]() {
        if (guardThis == nullptr)
        {
            return;
        }

        // scanStart：扫描开始时刻，用于摘要行的“用时”。
        const auto scanStart = std::chrono::steady_clock::now();
        const ksword::ark::DriverClient driverClient;
        ksword::ark::KernelExecutableMemoryScanResult scanResult = driverClient.scanKernelExecutableMemory(
            KSWORD_ARK_KERNEL_EXEC_SCAN_FLAG_INCLUDE_ALL,
            4096U,
            std::wstring());
        // scanElapsedMs：本次扫描耗时（毫秒），写进摘要行的用时。
        const qint64 scanElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - scanStart).count();

        // verdictTally：判定计数在扫描线程按整份结果算好（纯函数），界面线程只读，不随文字搜索变化。
        ksword::memory_dock::EvidenceVerdictTally verdictTally =
            ksword::memory_dock::MakeEvidenceVerdictTally(ksword::memory_dock::EvidencePage::KernelExecutable);
        for (const ksword::ark::KernelExecutableMemoryPageEntry& scanEntry : scanResult.entries)
        {
            ksword::memory_dock::AccumulateKernelExecutableTally(verdictTally, scanEntry.riskFlags);
        }

        const auto resultSnapshot = ks::memory_detail::ValueStorage<ksword::ark::KernelExecutableMemoryScanResult>(std::move(scanResult));
        QMetaObject::invokeMethod(
            qApp,
            [guardThis, ticket, resultSnapshot, verdictTally, scanElapsedMs]() {
                if (guardThis == nullptr || ticket != guardThis->m_kernelExecutableRefreshTicket.load()) return;
                auto commitSnapshot = [guardThis, ticket, resultSnapshot, verdictTally, scanElapsedMs]()
                {
                    if (guardThis == nullptr ||
                        ticket < guardThis->m_kernelExecutableRefreshTicket.load())
                    {
                        return;
                    }

                    // 结果回到主线程：先恢复刷新入口和进度条，再按 io.ok 分支写状态摘要。
                    guardThis->m_kernelExecutableRefreshInProgress.store(false);
                    if (guardThis->m_kernelExecutableRefreshButton != nullptr)
                    {
                        guardThis->m_kernelExecutableRefreshButton->setEnabled(true);
                    }
                    // 成功与失败两条路径共用：先收起扫描进度行。
                    finishKernelExecutableStrip(guardThis->m_tabKernelExecutableMemory);

                    const ksword::ark::KernelExecutableMemoryScanResult& snapshot = *resultSnapshot;
                    if (!snapshot.io.ok)
                    {
                        guardThis->m_kernelExecutableCache = ks::memory_detail::ValueStorage<std::vector<ksword::ark::KernelExecutableMemoryPageEntry>>();
                        guardThis->m_kernelExecutableVisibleCount = 0U;
                        guardThis->rebuildKernelExecutableMemoryScanTable();

                        // 摘要行写失败原因：驱动不支持时提示更新驱动，其余写驱动接口返回的说明。
                        QString failureText = kernelExecutableIoMessageText(snapshot.io.message);
                        if (snapshot.unsupported)
                        {
                            failureText = QStringLiteral("当前驱动不支持内核可执行内存扫描，请更新为匹配版本。");
                        }
                        ksword::memory_dock::EvidenceVerdictPanel::commitFailure(
                            *guardThis,
                            ksword::memory_dock::EvidencePage::KernelExecutable,
                            failureText,
                            QStringList(),
                            false);
                        if (guardThis->m_kernelExecutableDetailEditor != nullptr)
                        {
                            ks::ui::FieldDocument diagnostic;
                            diagnostic.section(QStringLiteral("内核可执行页诊断"));
                            if (snapshot.unsupported)
                                diagnostic.note(QStringLiteral("当前驱动不支持内核可执行内存扫描，请更新为匹配版本。"));
                            else
                            {
                                diagnostic.field(QStringLiteral("Win32"), QString::number(snapshot.io.win32Error));
                                diagnostic.field(QStringLiteral("详情"), kernelExecutableIoMessageText(snapshot.io.message));
                            }
                            guardThis->m_extraDiagnosticDocuments[0] = diagnostic;
                            if (guardThis->m_kernelExecutableDetailEditor->isVisible()) { guardThis->m_kernelExecutableDetailEditor->setDocument(diagnostic); }
                        }
                        return;
                    }

                    guardThis->m_extraDiagnosticDocuments[0] = {};
                    guardThis->m_kernelExecutableCache = std::shared_ptr<const std::vector<ksword::ark::KernelExecutableMemoryPageEntry>>(resultSnapshot, &snapshot.entries);

                    // partialFacts：驱动汇总状态与数量，摘要行据此判断结果是否不完整、悬停说明写总数与模块数。
                    ksword::memory_dock::EvidencePartialFacts partialFacts;
                    partialFacts.driverStatus = snapshot.status;
                    partialFacts.driverTotal = snapshot.totalCount;
                    partialFacts.driverReturned = snapshot.returnedCount;
                    partialFacts.entryCount = snapshot.entries.size();
                    partialFacts.moduleCount = snapshot.moduleCount;
                    // driverFailed：驱动接口调用成功，但驱动报告查询失败且一行都没返回。
                    const bool driverFailed = snapshot.entries.empty()
                        && (snapshot.status == KSWORD_ARK_KERNEL_EXEC_SCAN_STATUS_QUERY_FAILED
                            || snapshot.status == KSWORD_ARK_KERNEL_EXEC_SCAN_STATUS_INVALID_RANGE
                            || snapshot.status == KSWORD_ARK_KERNEL_EXEC_SCAN_STATUS_IRQL_REJECTED);
                    if (driverFailed)
                    {
                        // statusHex：驱动最后一个 NTSTATUS 的 8 位十六进制写法，填入失败原因的 %1。
                        const QString statusHex = QStringLiteral("%1")
                            .arg(static_cast<qulonglong>(static_cast<unsigned long>(snapshot.lastStatus)), 8, 16, QChar('0'))
                            .toUpper();
                        ksword::memory_dock::EvidenceVerdictPanel::commitFailure(
                            *guardThis,
                            ksword::memory_dock::EvidencePage::KernelExecutable,
                            QStringLiteral("驱动未能完成扫描（0x%1）"),
                            QStringList{ statusHex },
                            false);
                    }
                    else
                    {
                        ksword::memory_dock::EvidenceVerdictPanel::commitResult(
                            *guardThis,
                            ksword::memory_dock::EvidencePage::KernelExecutable,
                            verdictTally,
                            scanElapsedMs,
                            partialFacts);
                    }
                    guardThis->rebuildKernelExecutableMemoryScanTable();
                    guardThis->showKernelExecutableMemoryDetailByCurrentRow();
                };

                if (ks::ui::DeferItemViewUiCommitIfContextMenuOpen(
                    guardThis.data(),
                    QStringLiteral("memory-kernel-executable-snapshot"),
                    { guardThis->m_kernelExecutableTable },
                    commitSnapshot))
                {
                    return;
                }
                commitSnapshot();
            },
            Qt::QueuedConnection);
    }).detach();
}

void MemoryDock::rebuildKernelExecutableMemoryScanTable()
{
    requestCoreProjection(CoreKind::KernelExecutable, true);
}

void MemoryDock::showKernelExecutableMemoryDetailByCurrentRow()
{
    if (!m_kernelExecutableTable || !m_kernelExecutableTable->isVisible() || !coreProjectionIsCurrent(CoreKind::KernelExecutable)) { return; }
    // 输入：无，依赖当前表格选中行。
    // 处理：把当前行对应的 R3 记录展开到 StructuredFieldView。
    // 返回：无。
    if (m_kernelExecutableDetailEditor == nullptr || m_kernelExecutableTable == nullptr)
    {
        return;
    }

    const int currentRow = m_kernelExecutableTable->currentRow();
    if (currentRow < 0 || currentRow >= m_kernelExecutableTable->rowCount())
    {
        m_kernelExecutableDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("请选择一条内核可执行页记录查看详情。")));
        return;
    }

    const QModelIndex vaItem = m_kernelExecutableTable->model()->index(currentRow, kernelExecutableColumnIndex(KernelExecutableColumn::Va));
    if (!vaItem.isValid())
    {
        m_kernelExecutableDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("当前记录的缓存已失效，请刷新后重试。")));
        return;
    }
    const QString diagnosticText = vaItem.data(Qt::UserRole + 2).toString();
    if (!diagnosticText.isEmpty())
    {
        if (!m_extraDiagnosticDocuments[0].isEmpty()) { m_kernelExecutableDetailEditor->setDocument(m_extraDiagnosticDocuments[0]); return; }
        m_kernelExecutableDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("内核可执行页诊断\n%1").arg(diagnosticText)));
        return;
    }

    bool ok = false;
    const qulonglong va = vaItem.data(Qt::UserRole).toULongLong(&ok);
    if (!ok)
    {
        m_kernelExecutableDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("当前记录的缓存已失效，请刷新后重试。")));
        return;
    }

    const auto sourceIndex = vaItem.data(ks::memory_detail::CoreSourceIndexRole).toULongLong();
    if (sourceIndex < m_kernelExecutableCache->size()) {
        const auto& entry = (*m_kernelExecutableCache)[static_cast<std::size_t>(sourceIndex)];
        if (entry.virtualAddress == va) {
            m_kernelExecutableDetailEditor->setDocument(buildKernelExecutableDetailDocument(entry));
            return;
        }
    }
    m_kernelExecutableDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("当前记录的缓存已失效，请刷新后重试。")));
}

void MemoryDock::captureKernelExecutableProjection(CoreProjectionData& data) const
{
    const auto source = m_kernelExecutableCache;
    data.extraSource = source; data.extraCount = source->size();
    data.filter = m_kernelExecutableModuleFilterEdit ? m_kernelExecutableModuleFilterEdit->text().trimmed() : QString();
    // verdictFilter：判定筛选 id（默认“风险项”，与旧勾选同一批行）；后台投影按它叠加筛选，换标签会重新投影。
    data.verdictFilter = ksword::memory_dock::EvidenceVerdictPanel::currentFilterId(*this, ksword::memory_dock::EvidencePage::KernelExecutable);
    data.extraDiagnostic = source->empty() ? QStringLiteral("内核可执行页扫描当前没有缓存行；可能是驱动未返回结果、扫描失败或尚未刷新。") : ksword::memory_dock::EvidenceFilterHidAllSourceText().arg(source->size());
    data.extraMatches = [source, filter = data.filter, verdictFilter = data.verdictFilter](std::size_t row) {
        // 后台投影线程：只用纯函数判断判定筛选，再叠加模块路径过滤。
        const auto& entry = (*source)[row];
        return ksword::memory_dock::KernelExecutableMatchesFilter(entry.riskFlags, verdictFilter)
            && entryMatchesModuleFilter(entry, filter);
    };
    data.extraKey = [source](std::size_t row) { const auto& entry = (*source)[row]; return QString::number(entry.virtualAddress); };
    data.extraCell = [source, language = data.language, diagnostic = data.extraDiagnostic](std::size_t row, int column, int role) -> QVariant {
        if (row == SIZE_MAX) {
            if (role == Qt::UserRole + 2) { return diagnostic; }
            if (role != Qt::DisplayRole && role != Qt::ToolTipRole) { return {}; }
            const auto columns = QStringList{QStringLiteral("<无可执行页证据>"),QStringLiteral("N/A"),QStringLiteral("N/A"),QStringLiteral("N/A"),QStringLiteral("N/A"),QStringLiteral("诊断"),QStringLiteral("N/A"),QStringLiteral("N/A"),diagnostic,QStringLiteral("N/A")};
            return column >= 0 && column < columns.size() ? QVariant(language.sourceText(columns[column])) : QVariant();
        }
        const auto& entry = (*source)[row];
        if (role == Qt::UserRole + 1 && column == 0) { return QVariant::fromValue<qulonglong>(row); }
        if (role == Qt::UserRole && column == 0) { return QVariant::fromValue<qulonglong>(entry.virtualAddress); }
        // verdictKind/verdictLevel：按风险位即时算出的判定（纯函数）；后台投影线程只会取 NumericSortRole。
        const auto verdictKind = ksword::memory_dock::ClassifyKernelExecutablePage(entry.riskFlags);
        const ks::ui::VerdictLevel verdictLevel = ksword::memory_dock::KernelExecutableVerdictLevel(verdictKind);
        // 整行淡底色：绘制时按当前主题取色，换主题后重绘即跟随。
        if (role == Qt::BackgroundRole)
        {
            return ks::ui::VerdictRowRoleData(verdictLevel, Qt::BackgroundRole);
        }
        if (role == Qt::ForegroundRole)
        {
            // 旧版整行红/橙文字改为整行淡底色，风险标志列保留可疑/高危的着色文字。
            if (column == kernelExecutableColumnIndex(KernelExecutableColumn::RiskFlags)
                && ks::ui::IsAttentionVerdict(verdictLevel))
            {
                return QVariant(QBrush(ks::ui::VerdictTextColor(verdictLevel)));
            }
            return {};
        }
        if (column == kernelExecutableColumnIndex(KernelExecutableColumn::Verdict))
        {
            // 判定列：等级角色给着色委托，排序键给后台投影，文字按投影时的语言快照翻译。
            if (role == ks::ui::kVerdictLevelRole || role == ks::ui::kVerdictSortRole)
            {
                return ks::ui::VerdictRowRoleData(verdictLevel, role);
            }
            if (role == ks::ui::NumericSortRole)
            {
                return QVariant::fromValue<qulonglong>(ksword::memory_dock::KernelExecutableVerdictSortKey(verdictKind));
            }
            if (role == Qt::DisplayRole || role == Qt::ToolTipRole)
            {
                return QVariant(language.sourceText(ksword::memory_dock::KernelExecutableVerdictSourceText(verdictKind)));
            }
            return {};
        }
        const bool numeric = role == ks::ui::NumericSortRole;
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole && !numeric) { return {}; }
        switch (column) {
        case 0: return numeric ? QVariant::fromValue<qulonglong>(entry.virtualAddress) : QVariant(language.sourceText(hexValue(entry.virtualAddress)));
        case 1: return numeric ? QVariant::fromValue<qulonglong>(entry.regionSize) : QVariant(language.sourceText(byteSizeText(entry.regionSize)));
        case 2: return numeric ? QVariant::fromValue<qulonglong>(entry.pageCount) : QVariant(language.sourceText(QString::number(entry.pageCount)));
        case 3: return numeric ? QVariant::fromValue<qulonglong>(entry.pageSize) : QVariant(language.sourceText(QString::number(entry.pageSize)));
        case 4: return QVariant(language.sourceText(permissionText(entry.permissionFlags)));
        case 5: return QVariant(language.sourceText(ownerKindText(entry.ownerKind)));
        case 6: return numeric ? QVariant::fromValue<qulonglong>(entry.moduleBase) : QVariant(language.sourceText(entry.moduleBase != 0ULL ? hexValue(entry.moduleBase) : QStringLiteral("N/A")));
        case 7: return QVariant(language.sourceText(wideToQString(entry.modulePath)));
        case 8: return QVariant(language.sourceText(riskFlagsText(entry.riskFlags)));
        default: return {};
        }
    };
}
