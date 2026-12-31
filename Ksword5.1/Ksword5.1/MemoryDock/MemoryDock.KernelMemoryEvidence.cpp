#include "MemoryDock.Internal.h"
#include "../UI/TableContextMenu.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ParameterForm.h" // ks::ui::ParameterForm：扫描参数分区的字段行表单。
#include "../UI/NumericValueEdit.h" // ks::ui::NumericValueEdit：非模块范围起止地址输入。
#include "../UI/ToolbarMetrics.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/StructuredFieldView.h"
#include "../UI/AdaptivePageScroll.h" // ks::ui::EnablePageInnerScroll：页内滚动壳。
#include "../UI/TableInteractionSupport.h"
#include "../UI/VisibleTableWidget.h"
#include "../UI/DetailLayoutRegistry.h"
#include "../UI/TableColumnAutoFit.h"
// ks::ui::openHvmWatch / openHvmWatchOnPte：右键“HVM 监视”项复用的统一入口，与“内核可执行页”表同一套。
#include "../UI/HvmWatchDialog.h"
#include "../UI/InlineProgressStrip.h"     // 内核内存证据采集的页内进度行。
#include "../UI/InlineProgressStripHost.h" // 进度行登记在页面名下，不扩充 MemoryDock.h 成员。
#include "../UI/VerdictPresentation.h" // 判定等级与判定角色。
#include "../UI/VerdictTableSupport.h" // VerdictRowRoleData：自定义模型 data() 里的判定整行淡底色与判定角色。

#include <chrono>  // std::chrono::steady_clock：记录查询耗时，写进页底摘要行。
#include <memory>
#include "../UI/TableColumnAutoFit.h"
#include "../UI/TableRowFilterSupport.h"

using namespace ksword::memory_dock_internal;

namespace
{
    enum class EvidenceColumn : int
    {
        Address = 0,
        Size,
        Kind,
        Owner,
        Permissions,
        Risk,
        TextHash,
        Detail,
        Verdict, // 判定列：逻辑列追加在最后（保存的列号不变），显示时移到 VA 右侧。
        Count
    };

    int evidenceColumnIndex(const EvidenceColumn column)
    {
        // 输入：内核内存证据列枚举。
        // 处理：转换为 Qt 表格使用的 int 列索引。
        // 返回：对应列号。
        return static_cast<int>(column);
    }

    QString wideToQString(const std::wstring& value)
    {
        // 输入：ArkDriverClient 返回的宽字符串。
        // 处理：转换为 QString；空字符串保持为空。
        // 返回：Qt 可展示文本。
        return value.empty() ? QString() : QString::fromStdWString(value);
    }

    QString memoryEvidenceIoMessageText(const std::string& messageText)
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
            return QStringLiteral("驱动接口调用失败或当前驱动版本不支持该内存证据入口");
        }
        if (rawText.contains(QStringLiteral("unsupported"), Qt::CaseInsensitive) ||
            rawText.contains(QStringLiteral("not implemented"), Qt::CaseInsensitive))
        {
            return QStringLiteral("当前驱动版本尚未提供该内存证据入口");
        }
        if (rawText.contains(QStringLiteral("too small"), Qt::CaseInsensitive) ||
            rawText.contains(QStringLiteral("invalid"), Qt::CaseInsensitive))
        {
            return QStringLiteral("驱动返回数据格式不完整，当前证据表已清空等待下次刷新");
        }
        return rawText;
    }

    QString bytesToHex(const std::vector<std::uint8_t>& bytes)
    {
        // 输入：样本字节数组。
        // 处理：以空格分隔的大写十六进制展示，限制由 R0 协议保证。
        // 返回：可复制的十六进制文本。
        QStringList parts;
        parts.reserve(static_cast<int>(bytes.size()));
        for (const std::uint8_t byteValue : bytes)
        {
            parts << QStringLiteral("%1").arg(byteValue, 2, 16, QChar('0')).toUpper();
        }
        return parts.join(QStringLiteral(" "));
    }

    QString hex64(const std::uint64_t value)
    {
        // 输入：64 位地址或哈希值。
        // 处理：格式化为固定宽度十六进制。
        // 返回：0x 前缀大写字符串。
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(value), 16, 16, QChar('0'))
            .toUpper();
    }

    QString sizeText(const std::uint64_t bytes)
    {
        // 输入：字节数。
        // 处理：在 KB/MB/GB 和原始字节之间选择紧凑展示。
        // 返回：可读大小字符串。
        if (bytes >= 1024ULL * 1024ULL * 1024ULL)
        {
            return QStringLiteral("%1 GB").arg(static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0), 0, 'f', 2);
        }
        if (bytes >= 1024ULL * 1024ULL)
        {
            return QStringLiteral("%1 MB").arg(static_cast<double>(bytes) / (1024.0 * 1024.0), 0, 'f', 2);
        }
        if (bytes >= 1024ULL)
        {
            return QStringLiteral("%1 KB").arg(static_cast<double>(bytes) / 1024.0, 0, 'f', 2);
        }
        return QStringLiteral("%1 B").arg(static_cast<qulonglong>(bytes));
    }

    QString evidenceKindText(const std::uint32_t kind)
    {
        // 输入：KSWORD_ARK_MEMORY_EVIDENCE_KIND_*。
        // 处理：映射为 UI 分组文本。
        // 返回：中文证据类型。
        switch (kind)
        {
        case KSWORD_ARK_MEMORY_EVIDENCE_KIND_EXECUTABLE_RANGE:
            return QStringLiteral("执行页");
        case KSWORD_ARK_MEMORY_EVIDENCE_KIND_BIGPOOL:
            return QStringLiteral("BigPool");
        case KSWORD_ARK_MEMORY_EVIDENCE_KIND_TEXT_SECTION_MEMORY:
            return QStringLiteral("text hash");
        case KSWORD_ARK_MEMORY_EVIDENCE_KIND_UNKNOWN:
        default:
            return QStringLiteral("未知(%1)").arg(kind);
        }
    }

    QString ownerKindText(const std::uint32_t ownerKind)
    {
        // 输入：KSWORD_ARK_MEMORY_EVIDENCE_OWNER_*。
        // 处理：映射为 owner 分类标签。
        // 返回：中文 owner 类型。
        switch (ownerKind)
        {
        case KSWORD_ARK_MEMORY_EVIDENCE_OWNER_LOADED_MODULE:
            return QStringLiteral("LoadedModule");
        case KSWORD_ARK_MEMORY_EVIDENCE_OWNER_NONMODULE:
            return QStringLiteral("NonModule");
        case KSWORD_ARK_MEMORY_EVIDENCE_OWNER_BIGPOOL:
            return QStringLiteral("BigPool");
        case KSWORD_ARK_MEMORY_EVIDENCE_OWNER_SYSTEM_PTE:
            return QStringLiteral("SystemPte");
        case KSWORD_ARK_MEMORY_EVIDENCE_OWNER_MDL_LIKE:
            return QStringLiteral("MdlLike");
        case KSWORD_ARK_MEMORY_EVIDENCE_OWNER_UNKNOWN:
        default:
            return QStringLiteral("Unknown(%1)").arg(ownerKind);
        }
    }

    QString permissionText(const std::uint32_t flags)
    {
        // 输入：KSWORD_ARK_MEMORY_EVIDENCE_PERMISSION_* 位集合。
        // 处理：转换为 R/W/X/NX/Large 等紧凑文本。
        // 返回：权限文本。
        QStringList parts;
        QString rwx;
        rwx += (flags & KSWORD_ARK_MEMORY_EVIDENCE_PERMISSION_READ) ? QChar('R') : QChar('-');
        rwx += (flags & KSWORD_ARK_MEMORY_EVIDENCE_PERMISSION_WRITE) ? QChar('W') : QChar('-');
        rwx += (flags & KSWORD_ARK_MEMORY_EVIDENCE_PERMISSION_EXECUTE) ? QChar('X') : QChar('-');
        parts << rwx;
        if (flags & KSWORD_ARK_MEMORY_EVIDENCE_PERMISSION_PRESENT) parts << QStringLiteral("Present");
        if (flags & KSWORD_ARK_MEMORY_EVIDENCE_PERMISSION_NX) parts << QStringLiteral("NX");
        if (flags & KSWORD_ARK_MEMORY_EVIDENCE_PERMISSION_LARGE) parts << QStringLiteral("Large");
        if (flags & KSWORD_ARK_MEMORY_EVIDENCE_PERMISSION_GLOBAL) parts << QStringLiteral("Global");
        if (flags & KSWORD_ARK_MEMORY_EVIDENCE_PERMISSION_USER) parts << QStringLiteral("User");
        return parts.join(QStringLiteral(" | "));
    }

    QString riskText(const std::uint32_t flags)
    {
        // 输入：KSWORD_ARK_MEMORY_EVIDENCE_RISK_* 位集合。
        // 处理：标签与判定骨架、ARK 风险中心共用一套（KernelEvidenceRiskFlagSources），
        //       “私有可执行”“类映像内存”两个提示位以前没有文字，只带这两位的行风险列是空的。
        // 返回：0 返回“正常”；只有未识别的位时返回原始十六进制；否则返回用竖线分隔的风险标签。
        if (flags == 0U)
        {
            return QStringLiteral("正常");
        }
        const QStringList parts = ksword::memory_dock::KernelEvidenceRiskFlagSources(flags);
        if (parts.isEmpty())
        {
            return QStringLiteral("0x%1").arg(flags, 8, 16, QChar('0'));
        }
        return parts.join(QStringLiteral(" | "));
    }

    QString hashText(const ksword::ark::KernelMemoryEvidenceEntry& entry)
    {
        // 输入：内核内存证据行。
        // 处理：按 hashAlgorithm/contentHash/section 字段生成 text hash 状态。
        // 返回：无 hash 时返回“无”。
        if (entry.hashAlgorithm == KSWORD_ARK_MEMORY_EVIDENCE_HASH_NONE || entry.contentHash == 0ULL)
        {
            return QStringLiteral("无");
        }
        const QString algorithm = entry.hashAlgorithm == KSWORD_ARK_MEMORY_EVIDENCE_HASH_FNV1A64
            ? QStringLiteral("FNV1A64")
            : QStringLiteral("Hash(%1)").arg(entry.hashAlgorithm);
        const QString section = QString::fromStdString(entry.sectionName).trimmed();
        return QStringLiteral("%1 %2 %3").arg(algorithm, section.isEmpty() ? QStringLiteral(".text?") : section, hex64(entry.contentHash));
    }

    QTableWidgetItem* textItem(const QString& text)
    {
        // 输入：展示文本。
        // 处理：创建只读表格项。
        // 返回：交给 QTableWidget 接管生命周期的 item。
        QTableWidgetItem* item = new QTableWidgetItem(text);
        item->setTextAlignment(Qt::AlignVCenter | Qt::AlignLeft);
        return item;
    }

    QString evidenceCopyMenuStyle()
    {
        // 输入：无。
        // 处理：生成不透明右键菜单样式，防止继承透明背景。
        // 返回：可直接用于 QMenu::setStyleSheet 的字符串。
        // 右键菜单一律走全局主题实现，避免每个页面各拼一份互相漂移的 QSS。
        return KswordTheme::ContextMenuStyle();
    }

    QString evidenceRowText(MemoryTableView* table, const int rowIndex)
    {
        // 输入：内核内存证据表和目标行号。
        // 处理：读取当前行所有列并以 Tab 分隔。
        // 返回：可复制的 TSV 文本；行无效时返回空字符串。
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

    void installEvidenceCopyMenu(MemoryTableView* table)
    {
        // 输入：内核内存证据表。
        // 处理：安装右键菜单：“复制当前行”“在内存工作台打开”，以及与“内核可执行页”表一致的
        //       HVM 监视项（下一次写入/执行/读取、页表项），监视项复用 ks::ui::openHvmWatch / openHvmWatchOnPte。
        // 返回：无。复制只读 UI 证据；监视项只打开共享安装对话框，由用户在对话框里确认后才安装。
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

            // 弹菜单前冻结这一行的数据：点击后只用这里取好的值，不再回头读当前选中行。
            // frozenRowText：“复制当前行”要写入剪贴板的整行 TSV；行无效时为空。
            const QString frozenRowText = evidenceRowText(table, rowIndex);
            // addressIndex：这一行 VA 列的模型索引，Qt::UserRole 里存着原始内核虚拟地址。
            const QModelIndex addressIndex = (rowIndex >= 0)
                ? table->model()->index(rowIndex, evidenceColumnIndex(EvidenceColumn::Address))
                : QModelIndex();
            // rowAddress：冻结的内核 VA；点在空白处、或是“无内核内存证据”提示行时取不到，记为 0。
            const quint64 rowAddress = addressIndex.isValid()
                ? addressIndex.data(Qt::UserRole).toULongLong()
                : 0ULL;
            // rowHasAddress：这一行能否发起监视；监视项的启用状态和点击处理都以它为准。
            const bool rowHasAddress = rowAddress != 0ULL;
            // rowWatchLabel：监视对话框顶部的目标描述，地址写法与 VA 列一致，方便和表格对照。
            const QString rowWatchLabel = QStringLiteral("内核内存证据 %1").arg(hex64(rowAddress));
            // noAddressTip：取不到地址时，监视项的禁用原因。
            const QString noAddressTip = QStringLiteral("这一行没有地址，无法监视。请刷新证据后右键一条记录。");

            QMenu menu(table);
            menu.setStyleSheet(evidenceCopyMenuStyle());
            // QMenu 默认不显示 QAction 的 tooltip；监视项的说明和禁用原因写在 tooltip 里。
            menu.setToolTipsVisible(true);
            QAction* copyRowAction = menu.addAction(
                QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
                QStringLiteral("复制当前行"));
            // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
            ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
            copyRowAction->setEnabled(rowIndex >= 0 && rowIndex < table->rowCount());
            // 内核内存证据的 VA 是内核虚拟地址：在工作台里切到内核范围打开。
            (void)addOpenInWorkbenchAction(
                menu, table, rowIndex, evidenceColumnIndex(EvidenceColumn::Address), true);

            // HVM 监视：菜单文字、分组和调用的入口与“内核可执行页”表保持一致。
            // 写入/执行/读取放进同一个子菜单，分别对应“谁改它/谁跑它/谁在读它”。
            menu.addSeparator();
            QMenu* const watchMenu = menu.addMenu(QStringLiteral("HVM 监视这一页的下一次访问"));
            watchMenu->setStyleSheet(evidenceCopyMenuStyle());
            QAction* const watchWrite = watchMenu->addAction(QStringLiteral("写入"));
            QAction* const watchExecute = watchMenu->addAction(QStringLiteral("执行"));
            QAction* const watchRead = watchMenu->addAction(QStringLiteral("读取"));
            watchMenu->setEnabled(rowHasAddress);
            if (!rowHasAddress)
            {
                // 子菜单整体禁用时，说明挂在它在父菜单里的那一项上。
                watchMenu->menuAction()->setToolTip(noAddressTip);
            }

            // 页表项监视：盯指向这一页的那一项页表项，整页被换到别处时只有它会变。
            // 表里只有 VA，页表项地址由 openHvmWatchOnPte 自己去查，这里不需要另外取。
            QAction* const watchPte = menu.addAction(
                QStringLiteral("HVM 监视这一页的页表项（谁改了它的映射）"));
            watchPte->setEnabled(rowHasAddress);
            watchPte->setToolTip(rowHasAddress
                ? QStringLiteral("监视指向这一页的页表项。整页被换到别处时，内容不变，只有这一项会变。")
                : noAddressTip);

            // 执行菜单并按选中项分派；所有分支只用上面冻结的值。
            QAction* const chosen = menu.exec(table->viewport()->mapToGlobal(localPosition));
            if (chosen == copyRowAction)
            {
                QClipboard* clipboard = QApplication::clipboard();
                if (clipboard != nullptr)
                {
                    clipboard->setText(frozenRowText);
                }
            }
            else if (chosen == watchPte && rowHasAddress)
            {
                ks::ui::openHvmWatchOnPte(table, rowAddress, rowWatchLabel);
            }
            else if (rowHasAddress &&
                     (chosen == watchWrite || chosen == watchExecute || chosen == watchRead))
            {
                // 组装监视请求：按 VA 监视整页，选中的访问类型作为对话框里的初始勾选。
                ks::ui::HvmWatchRequest request;
                request.virtualAddress = true;
                request.address = rowAddress;
                // 与“内核可执行页”表一致：请求范围就是整页。
                request.length = 0ULL;
                request.access = chosen == watchWrite
                    ? KSWORD_ARK_HVM_EPT_ACCESS_WRITE
                    : chosen == watchExecute
                        ? KSWORD_ARK_HVM_EPT_ACCESS_EXECUTE
                        : KSWORD_ARK_HVM_EPT_ACCESS_READ;
                request.label = rowWatchLabel;
                ks::ui::openHvmWatch(table, request);
            }
        });
    }



    QTableWidgetItem* numericItem(const QString& text, const qulonglong value)
    {
        // 输入：展示文本（十六进制地址或 KB/MB 大小）和参与排序的真实数值。
        // 处理：统一走全局 ks::ui::NumericTableItem，排序读 NumericSortRole，
        //       不再自建私有 item，也不会和地址列自用的 Qt::UserRole+1 缓存索引抢角色。
        // 返回：交给 QTableWidget 接管生命周期的 item。
        ks::ui::NumericTableItem* item = new ks::ui::NumericTableItem(text, value);
        item->setTextAlignment(Qt::AlignVCenter | Qt::AlignLeft);
        return item;
    }

    QString evidenceTableDetailText(const ksword::ark::KernelMemoryEvidenceEntry& entry)
    {
        // 输入：内核内存证据行。
        // 处理：为表格末列生成中文摘要，避免直接展示原始 R0 detail 长串。
        // 返回：单行摘要；完整原始 detail 仍放在详情编辑器。
        const QString rawDetail = wideToQString(entry.detail).trimmed();
        const QString riskSummary = riskText(entry.riskFlags);
        const QString detailSummary = rawDetail.isEmpty()
            ? QStringLiteral("驱动未返回额外说明")
            : rawDetail.left(160);
        return QStringLiteral("%1；Owner=%2；%3")
            .arg(riskSummary)
            .arg(ownerKindText(entry.ownerKind))
            .arg(detailSummary);
    }

    bool entryMatchesFilter(const ksword::ark::KernelMemoryEvidenceEntry& entry, const QString& filter)
    {
        // 输入：证据行和过滤文本。
        // 处理：在 owner/detail/risk/地址/hash 中做大小写不敏感包含匹配。
        // 返回：true 表示该行应显示。
        if (filter.isEmpty())
        {
            return true;
        }
        const QStringList fields{
            hex64(entry.virtualAddress),
            wideToQString(entry.ownerName),
            wideToQString(entry.detail),
            ownerKindText(entry.ownerKind),
            evidenceKindText(entry.evidenceKind),
            riskText(entry.riskFlags),
            hashText(entry)
        };
        for (const QString& field : fields)
        {
            if (field.contains(filter, Qt::CaseInsensitive))
            {
                return true;
            }
        }
        return false;
    }

    ks::ui::FieldDocument detailDocument(const ksword::ark::KernelMemoryEvidenceEntry& entry)
    {
        // 输入：当前内核内存证据行。
        // 处理：展开全部关键诊断字段，供详情编辑器复制。
        // 返回：结构详情。
        ks::ui::FieldDocument document;
        document.section(QStringLiteral("内核内存证据详情"));
        document.field(QStringLiteral("Address"), QStringLiteral("%1").arg(hex64(entry.virtualAddress)));
        document.field(QStringLiteral("RegionSize"), QStringLiteral("%1 (%2)").arg(hex64(entry.regionSize), sizeText(entry.regionSize)));
        document.field(QStringLiteral("EvidenceKind"), QStringLiteral("%1").arg(evidenceKindText(entry.evidenceKind)), true);
        document.field(QStringLiteral("OwnerKind"), QStringLiteral("%1").arg(ownerKindText(entry.ownerKind)), true);
        document.field(QStringLiteral("OwnerName"), QStringLiteral("%1").arg(wideToQString(entry.ownerName)));
        document.field(QStringLiteral("OwnerAddress"), QStringLiteral("%1").arg(hex64(entry.ownerAddress)));
        document.field(QStringLiteral("ModuleBase"), QStringLiteral("%1").arg(hex64(entry.moduleBase)));
        document.field(QStringLiteral("ModuleSize"), QStringLiteral("%1").arg(sizeText(entry.moduleSize)));
        document.field(QStringLiteral("PermissionFlags"), QStringLiteral("%1 (0x%2)").arg(permissionText(entry.permissionFlags)).arg(entry.permissionFlags, 8, 16, QChar('0')), true);
        document.field(QStringLiteral("RiskFlags"), QStringLiteral("%1 (0x%2)").arg(riskText(entry.riskFlags)).arg(entry.riskFlags, 8, 16, QChar('0')), true);
        document.field(QStringLiteral("BigPoolTag"), QStringLiteral("0x%1").arg(entry.bigPoolTag, 8, 16, QChar('0')));
        document.field(QStringLiteral("BigPoolFlags"), QStringLiteral("0x%1").arg(entry.bigPoolFlags, 8, 16, QChar('0')));
        document.field(QStringLiteral("Section"), QStringLiteral("%1 RVA=0x%2 Size=%3")
            .arg(QString::fromStdString(entry.sectionName).trimmed())
            .arg(entry.sectionRva, 8, 16, QChar('0'))
            .arg(sizeText(entry.sectionSize)));
        document.field(QStringLiteral("Hash"), QStringLiteral("%1").arg(hashText(entry)));
        document.field(QStringLiteral("SampleSize"), QStringLiteral("%1").arg(entry.sampleSize));
        if (!entry.sample.empty())
        {
            document.field(QStringLiteral("Sample"), QStringLiteral("%1").arg(bytesToHex(entry.sample)));
        }
        document.field(QStringLiteral("Confidence"), QStringLiteral("%1").arg(entry.confidence), true);
        document.field(QStringLiteral("LastStatus"), QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(static_cast<unsigned long>(entry.lastStatus)), 8, 16, QChar('0')));
        document.field(QStringLiteral("Detail"), QStringLiteral("%1").arg(wideToQString(entry.detail)));
        return document;
    }

    // kernelEvidenceProgressKey 作用：返回内核内存证据采集进度行的登记名。
    // 传出：登记名字符串；进度行登记在 m_tabKernelMemoryEvidence 名下。
    QString kernelEvidenceProgressKey()
    {
        return QStringLiteral("memory_kernel_evidence_progress");
    }
}

QString ksword::memory_dock::KernelEvidenceGuidanceReason(
    const ksword::ark::KernelMemoryEvidenceEntry& entry,
    const KernelEvidenceVerdict& verdict)
{
    // 输入：说明条当前行对应的证据记录与它的判定（界面线程）。
    // 处理：第一行写驱动标出的风险，第二行写 Owner 与 PTE 权限，第三行写评分与置信度，全部是已采集的字段。
    // 返回：已翻译的三行原因文字。
    // riskParts：逐个翻译风险标签；组合后的整串不是词条。
    QStringList riskParts;
    const QStringList riskSources = KernelEvidenceRiskFlagSources(entry.riskFlags);
    for (const QString& riskSource : riskSources)
    {
        riskParts << ks::i18n::sourceText(riskSource);
    }
    if (riskParts.isEmpty())
    {
        riskParts << riskText(entry.riskFlags);
    }
    // fieldText：“名称：值”统一写法，复用同一个词条。
    const QString fieldText = ks::i18n::sourceText(QStringLiteral("%1：%2"));
    const QString riskLine = fieldText.arg(ks::i18n::sourceText(QStringLiteral("风险")), riskParts.join(QStringLiteral(" | ")));

    // ownerText：Owner 分类与名称（名称为空时只写分类）。
    QString ownerText = ownerKindText(entry.ownerKind);
    const QString ownerName = wideToQString(entry.ownerName).trimmed();
    if (!ownerName.isEmpty())
    {
        ownerText += QLatin1Char(' ') + ownerName;
    }
    const QString ownerLine = fieldText.arg(ks::i18n::sourceText(QStringLiteral("Owner")), ownerText)
        + QStringLiteral(" · ")
        + fieldText.arg(ks::i18n::sourceText(QStringLiteral("PTE权限")), permissionText(entry.permissionFlags));

    // scoreLine：与 ARK 风险中心同一套评分，便于两处对照。
    const QString scoreLine = fieldText.arg(ks::i18n::sourceText(QStringLiteral("评分")), QString::number(verdict.score, 'f', 0))
        + QStringLiteral(" · ")
        + fieldText.arg(ks::i18n::sourceText(QStringLiteral("置信度")), QString::number(entry.confidence));
    return riskLine + QLatin1Char('\n') + ownerLine + QLatin1Char('\n') + scoreLine;
}

void MemoryDock::initializeKernelMemoryEvidenceTab()
{
    // 输入：无，由 initializeTabs 调用。
    // 处理：创建内核内存证据只读页面。非模块执行范围扫描默认关闭，必须填写范围后显式启用。
    // 返回：无。
    m_tabKernelMemoryEvidence = new QWidget(m_tabWidget);
    // 参数独立滚动，刷新固定在参数栏底部，表格和详情持续保留结果区高度。
    QWidget* const tabContent = m_tabKernelMemoryEvidence; // 工作区已管理内部滚动，固定动作与结果不再随整页滚动。
    QVBoxLayout* tabLayout = new QVBoxLayout(tabContent);
    tabLayout->setContentsMargins(6, 6, 6, 6);
    tabLayout->setSpacing(6);
    auto* workspace = new ks::ui::ParameterWorkspace(m_tabKernelMemoryEvidence, 420);
    tabLayout->addWidget(workspace);

    // 执行动作由工作区固定承载，本地筛选仍只改变当前结果视图。
    m_kernelMemoryEvidenceRefreshButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_refresh.svg")), QStringLiteral("刷新证据"), m_tabKernelMemoryEvidence);
    // 逐页引导目标：“内核内存证据”页的刷新证据按钮。
    m_kernelMemoryEvidenceRefreshButton->setProperty("ks_tour_target", QStringLiteral("ks_memory_kernel_evidence_refresh"));
    m_kernelMemoryEvidenceRefreshButton->setToolTip(QStringLiteral("刷新内核内存证据"));
    m_kernelMemoryEvidenceRefreshButton->setStyleSheet(buildBlueButtonStyle());

    m_kernelMemoryEvidenceFilterEdit = new QLineEdit(m_tabKernelMemoryEvidence);
    m_kernelMemoryEvidenceFilterEdit->setClearButtonEnabled(true);
    m_kernelMemoryEvidenceFilterEdit->setPlaceholderText(QStringLiteral("过滤 owner / detail / risk / hash"));
    m_kernelMemoryEvidenceFilterEdit->setToolTip(QStringLiteral("输入关键字后只显示匹配的证据行"));
    m_kernelMemoryEvidenceFilterEdit->setStyleSheet(buildBlueInputStyle());
    ks::ui::StyleSearchField(m_kernelMemoryEvidenceFilterEdit);

    workspace->actions()->addWidget(m_kernelMemoryEvidenceRefreshButton);
    workspace->actions()->addStretch();
    // verdictFilterRow：结果区顶部的判定筛选行（原状态文字的位置）：判定筛选标签由 EvidenceVerdictPanel 插在最前，
    // 关键字过滤框在下方加入并占据剩余宽度；采集状态统一写在表格下方的摘要行。
    QHBoxLayout* const verdictFilterRow = new QHBoxLayout();
    verdictFilterRow->setContentsMargins(0, 0, 0, 0);
    workspace->results()->addLayout(verdictFilterRow);
    // 采集进度行：紧跟筛选行。证据由一次驱动查询返回、没有分段进度，显示忙碌滑块与用时；
    // 单次驱动请求无法中途停止，不提供取消按钮。
    ks::ui::InstallInlineProgressStrip(m_tabKernelMemoryEvidence, kernelEvidenceProgressKey(), workspace->results());

    // 扫描参数分区：返回行数上限与可选的非模块执行范围，只影响下一次刷新。
    QGroupBox* evidenceScanParamGroup = new QGroupBox(QStringLiteral("扫描参数"), m_tabKernelMemoryEvidence);
    // 逐页引导目标：“内核内存证据”页的扫描参数分区。
    evidenceScanParamGroup->setProperty("ks_tour_target", QStringLiteral("ks_memory_kernel_evidence_params"));
    // evidenceScanParamLayout：分区布局，只承载字段表单；标题、分隔线和留白由共享分区入口管理。
    QVBoxLayout* evidenceScanParamLayout = new QVBoxLayout(evidenceScanParamGroup);
    ks::ui::StyleParameterSection(evidenceScanParamGroup);
    ks::ui::SetParameterSectionDescription(evidenceScanParamGroup,
        QStringLiteral("设置下一次刷新的采集范围和行数上限"));
    // evidenceScanParamForm：字段行表单，标签在左、字段在右，每行带一句说明。
    ks::ui::ParameterForm* evidenceScanParamForm = new ks::ui::ParameterForm(evidenceScanParamGroup);
    evidenceScanParamLayout->addWidget(evidenceScanParamForm);

    // 最大行数：取值范围与默认值沿用驱动协议常量。
    m_kernelMemoryEvidenceMaxRowsSpin = new QSpinBox(evidenceScanParamForm);
    m_kernelMemoryEvidenceMaxRowsSpin->setRange(16, static_cast<int>(KSWORD_ARK_MEMORY_EVIDENCE_HARD_MAX_ROWS));
    m_kernelMemoryEvidenceMaxRowsSpin->setValue(static_cast<int>(KSWORD_ARK_MEMORY_EVIDENCE_DEFAULT_MAX_ROWS));
    m_kernelMemoryEvidenceMaxRowsSpin->setToolTip(QStringLiteral("最大返回行数"));
    evidenceScanParamForm->addField(QStringLiteral("最大行数"), m_kernelMemoryEvidenceMaxRowsSpin,
        QStringLiteral("单次刷新最多返回的证据行数"));

    // 非模块执行范围开关：默认关闭，勾选后才显示并要求填写起止地址。
    m_kernelMemoryEvidenceIncludeNonModuleCheck = new QCheckBox(QStringLiteral("包含非模块执行范围"), evidenceScanParamForm);
    m_kernelMemoryEvidenceIncludeNonModuleCheck->setToolTip(QStringLiteral("需要填写起止地址；不会默认扫描全内核地址空间。"));
    evidenceScanParamForm->addWideField(m_kernelMemoryEvidenceIncludeNonModuleCheck,
        QStringLiteral("额外扫描下方地址区间内不属于模块的执行页"));

    // 起止 VA：地址输入默认十六进制，0x 前缀同样按十六进制；占位符给出典型内核地址写法。
    // 成员按 QLineEdit 保存，刷新时转换回 NumericValueEdit 读取数值。
    auto* nonModuleStartEdit = new ks::ui::NumericValueEdit(evidenceScanParamForm, 16);
    nonModuleStartEdit->setPlaceholderText(QStringLiteral("0xFFFFF80000000000"));
    nonModuleStartEdit->setToolTip(QStringLiteral("非模块执行范围扫描的起始虚拟地址，勾选后必填"));
    m_kernelMemoryEvidenceStartEdit = nonModuleStartEdit;
    // nonModuleStartRow：起始 VA 字段行，按开关显隐。
    ks::ui::ParameterFieldRow* nonModuleStartRow = evidenceScanParamForm->addField(
        QStringLiteral("起始 VA"), nonModuleStartEdit,
        QStringLiteral("非模块范围的起点，无前缀按十六进制"));

    // nonModuleEndEdit：结束 VA 输入框，默认十六进制，勾选开关后必填。
    auto* nonModuleEndEdit = new ks::ui::NumericValueEdit(evidenceScanParamForm, 16);
    nonModuleEndEdit->setPlaceholderText(QStringLiteral("0xFFFFF80001000000"));
    nonModuleEndEdit->setToolTip(QStringLiteral("非模块执行范围扫描的结束虚拟地址，必须大于起始地址"));
    m_kernelMemoryEvidenceEndEdit = nonModuleEndEdit;
    // nonModuleEndRow：结束 VA 字段行，按开关显隐。
    ks::ui::ParameterFieldRow* nonModuleEndRow = evidenceScanParamForm->addField(
        QStringLiteral("结束 VA"), nonModuleEndEdit,
        QStringLiteral("非模块范围的终点，必须大于起始 VA"));

    // 起止地址只在勾选开关后参与查询：未勾选时整行隐藏，勾选后再显示。
    nonModuleStartRow->setVisible(false);
    nonModuleEndRow->setVisible(false);
    connect(m_kernelMemoryEvidenceIncludeNonModuleCheck, &QCheckBox::toggled, evidenceScanParamForm,
        [nonModuleStartRow, nonModuleEndRow](const bool checked)
        {
            nonModuleStartRow->setVisible(checked);
            nonModuleEndRow->setVisible(checked);
        });
    workspace->parameters()->addWidget(evidenceScanParamGroup);

    // 结果筛选：关键字过滤框加入结果区顶部的判定筛选行并占据剩余宽度，只改变当前表格显示，不重新采集。
    // 旧“仅显示风险项”勾选已换成同一行最前面的判定筛选标签（默认“风险项”，同一批行）。
    verdictFilterRow->addWidget(m_kernelMemoryEvidenceFilterEdit, 1);
    ks::ui::NormalizeToolbarRow(verdictFilterRow);

    QSplitter* splitter = new QSplitter(Qt::Vertical, m_tabKernelMemoryEvidence);
    workspace->results()->addWidget(splitter, 1);

    m_kernelMemoryEvidenceTable = new MemoryTableView(splitter);
    // 逐页引导目标：“内核内存证据”页的证据表。
    m_kernelMemoryEvidenceTable->setProperty("ks_tour_target", QStringLiteral("ks_memory_kernel_evidence_table"));
    // Hash/权限与风险变更有前后对比价值，保留完整操作栏。
    ks::ui::SetTableActionBarMode(m_kernelMemoryEvidenceTable, ks::ui::TableActionBarMode::Full);
    m_kernelMemoryEvidenceTable->setHorizontalHeaderLabels(QStringList{
        QStringLiteral("VA"),
        QStringLiteral("大小"),
        QStringLiteral("类型"),
        QStringLiteral("Owner"),
        QStringLiteral("PTE权限"),
        QStringLiteral("风险"),
        QStringLiteral("text hash/diff"),
        QStringLiteral("Detail"),
        QStringLiteral("判定")
        });
    m_kernelMemoryEvidenceTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_kernelMemoryEvidenceTable->setSelectionMode(QAbstractItemView::SingleSelection);
    m_kernelMemoryEvidenceTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_kernelMemoryEvidenceTable->setAlternatingRowColors(true);
    m_kernelMemoryEvidenceTable->setSortingEnabled(true);
    m_kernelMemoryEvidenceTable->verticalHeader()->setVisible(false);
    installEvidenceCopyMenu(m_kernelMemoryEvidenceTable);
    splitter->addWidget(m_kernelMemoryEvidenceTable);
    ks::ui::SetTableColumnAutoFitEnabled(m_kernelMemoryEvidenceTable, false);
    ks::ui::SetTableRowFilterBusinessOwnership(m_kernelMemoryEvidenceTable, ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
    initializeCoreProjection(CoreKind::KernelEvidence);

    m_kernelMemoryEvidenceDetailEditor = new ks::ui::StructuredFieldView(splitter);
    m_kernelMemoryEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral(
        "请选择一条内核内存证据记录查看详情。\n"
        "说明：text diff 的磁盘对比由 R3 后续阶段完成，本页当前展示 R0 内存 hash/sample 状态。")));
    splitter->addWidget(m_kernelMemoryEvidenceDetailEditor);

    ks::ui::DetailLayoutRegistry::registerStructuredHost(
        m_kernelMemoryEvidenceTable,
        m_kernelMemoryEvidenceDetailEditor,
        m_tabKernelMemoryEvidence);
    // 自适应详情：条件满足时证据详情显示在主窗口右侧面板（标题“详情 · 内核内存证据”），否则仍在下方折叠。
    ks::ui::DetailLayoutRegistry::enableAdaptiveSidePanel(
        m_kernelMemoryEvidenceDetailEditor,
        QStringLiteral("memory.kernel_evidence"),
        QStringLiteral("内核内存证据"));
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 2);

    // 判定骨架：判定列移到 VA 右侧，筛选标签放在结果区顶部，说明条与摘要行追加在结果区底部。
    ksword::memory_dock::EvidenceVerdictPanel::initialize(
        *this,
        ksword::memory_dock::EvidencePage::KernelEvidence,
        m_tabKernelMemoryEvidence,
        m_kernelMemoryEvidenceTable,
        evidenceColumnIndex(EvidenceColumn::Verdict),
        verdictFilterRow,
        0,
        workspace->results());

    workspace->finish();
    m_tabWidget->addTab(m_tabKernelMemoryEvidence, QStringLiteral("内核内存证据"));
}

void MemoryDock::refreshKernelMemoryEvidenceAsync()
{
    // 输入：由刷新按钮或全局刷新触发。
    // 处理：验证非模块范围边界，后台调用 ArkDriverClient，回主线程更新缓存和状态。
    // 返回：无。
    if (m_kernelMemoryEvidenceRefreshInProgress.exchange(true))
    {
        return;
    }

    std::uint64_t startAddress = 0;
    std::uint64_t endAddress = 0;
    unsigned long flags =
        KSWORD_ARK_MEMORY_EVIDENCE_FLAG_INCLUDE_LOADED_MODULE_EXECUTABLE |
        KSWORD_ARK_MEMORY_EVIDENCE_FLAG_INCLUDE_BIGPOOL |
        KSWORD_ARK_MEMORY_EVIDENCE_FLAG_INCLUDE_TEXT_SECTION_SAMPLES |
        KSWORD_ARK_MEMORY_EVIDENCE_FLAG_INCLUDE_SUSPECTED_BIGPOOL;

    if (m_kernelMemoryEvidenceIncludeNonModuleCheck != nullptr &&
        m_kernelMemoryEvidenceIncludeNonModuleCheck->isChecked())
    {
        // 起止地址由共享数值输入框解析（无前缀按十六进制，0x 前缀同样按十六进制）；
        // 留空或内容无效时 value() 报告不合法，与原来的解析失败处理一致。
        // nonModuleStartEdit / nonModuleEndEdit：成员按 QLineEdit 保存，这里转换回实际的数值输入框。
        const auto* nonModuleStartEdit = qobject_cast<const ks::ui::NumericValueEdit*>(m_kernelMemoryEvidenceStartEdit);
        const auto* nonModuleEndEdit = qobject_cast<const ks::ui::NumericValueEdit*>(m_kernelMemoryEvidenceEndEdit);
        bool startOk = false; // startOk：起始地址是否合法。
        bool endOk = false;   // endOk：结束地址是否合法。
        if (nonModuleStartEdit != nullptr)
        {
            startAddress = nonModuleStartEdit->value(&startOk);
        }
        if (nonModuleEndEdit != nullptr)
        {
            endAddress = nonModuleEndEdit->value(&endOk);
        }
        if (!startOk || !endOk || startAddress >= endAddress)
        {
            // 参数校验失败直接退出采集态：此处尚未置灰按钮，只需还原忙标志并提示。
            m_kernelMemoryEvidenceRefreshInProgress.store(false);
            kLogEvent invalidRangeEvent;
            info << invalidRangeEvent
                << "[MemoryDock] refreshKernelMemoryEvidenceAsync: 非模块执行范围起止 VA 无效，已放弃本次采集。"
                << eol;
            // 没有发起采集：表格仍是上一次的结果（计数保留），摘要行写明这次没刷新的原因。
            ksword::memory_dock::EvidenceVerdictPanel::commitFailure(
                *this,
                ksword::memory_dock::EvidencePage::KernelEvidence,
                QStringLiteral("非模块执行范围需要有效的起始/结束 VA。"),
                QStringList(),
                true);
            return;
        }
        flags |= KSWORD_ARK_MEMORY_EVIDENCE_FLAG_INCLUDE_NONMODULE_EXECUTABLE_RANGES;
    }

    const unsigned long maxRows = static_cast<unsigned long>(
        m_kernelMemoryEvidenceMaxRowsSpin != nullptr
            ? m_kernelMemoryEvidenceMaxRowsSpin->value()
            : static_cast<int>(KSWORD_ARK_MEMORY_EVIDENCE_DEFAULT_MAX_ROWS));

    // 进入采集态：按钮置灰并改写提示，页底摘要行给出“采集中”，
    // 两者都在结果回到主线程后由 commitSnapshot 统一恢复。
    if (m_kernelMemoryEvidenceRefreshButton != nullptr)
    {
        m_kernelMemoryEvidenceRefreshButton->setEnabled(false);
        m_kernelMemoryEvidenceRefreshButton->setToolTip(QStringLiteral("正在采集内核内存证据，请等待本轮查询结束"));
    }
    ksword::memory_dock::EvidenceVerdictPanel::beginCollecting(*this, ksword::memory_dock::EvidencePage::KernelEvidence);
    // 页内进度行：总量未知，显示忙碌滑块；结果回到主线程时由 commitSnapshot 收起。
    if (ks::ui::InlineProgressStrip* const strip =
            ks::ui::FindInlineProgressStrip(m_tabKernelMemoryEvidence, kernelEvidenceProgressKey()))
    {
        strip->start(QStringLiteral("正在采集内核内存证据"));
    }

    const std::uint64_t ticket = m_kernelMemoryEvidenceRefreshTicket.fetch_add(1U) + 1U;
    const QPointer<MemoryDock> guardThis(this);

    std::thread([guardThis, ticket, flags, maxRows, startAddress, endAddress]() {
        // queryStart：查询开始时刻，用于摘要行的“用时”。
        const auto queryStart = std::chrono::steady_clock::now();
        const ksword::ark::DriverClient client;
        ksword::ark::KernelMemoryEvidenceResult result = client.queryKernelMemoryEvidence(
            flags,
            maxRows,
            startAddress,
            endAddress,
            KSWORD_ARK_MEMORY_EVIDENCE_DEFAULT_MAX_BYTES,
            KSWORD_ARK_MEMORY_EVIDENCE_DEFAULT_BIGPOOL_ROWS,
            KSWORD_ARK_MEMORY_EVIDENCE_DEFAULT_SAMPLE_BYTES);
        // queryElapsedMs：本次查询耗时（毫秒），写进摘要行的用时。
        const qint64 queryElapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - queryStart).count();

        // verdictTally：判定计数在采集线程按整份结果算好，规则与 ARK 风险中心相同（ArkRiskScore）。
        ksword::memory_dock::EvidenceVerdictTally verdictTally =
            ksword::memory_dock::MakeEvidenceVerdictTally(ksword::memory_dock::EvidencePage::KernelEvidence);
        for (const ksword::ark::KernelMemoryEvidenceEntry& evidenceEntry : result.entries)
        {
            ksword::memory_dock::AccumulateKernelEvidenceTally(verdictTally, evidenceEntry.riskFlags, evidenceEntry.confidence);
        }

        const auto resultSnapshot = ks::memory_detail::ValueStorage<ksword::ark::KernelMemoryEvidenceResult>(std::move(result));
        QMetaObject::invokeMethod(
            qApp,
            [guardThis, ticket, resultSnapshot, verdictTally, queryElapsedMs]() {
                if (guardThis == nullptr || ticket != guardThis->m_kernelMemoryEvidenceRefreshTicket.load()) return;
                auto commitSnapshot = [guardThis, ticket, resultSnapshot, verdictTally, queryElapsedMs]()
                {
                    if (guardThis == nullptr ||
                        ticket < guardThis->m_kernelMemoryEvidenceRefreshTicket.load())
                    {
                        return;
                    }

                    guardThis->m_kernelMemoryEvidenceRefreshInProgress.store(false);
                    // 退出采集态先收起进度行，成功/失败两条路径共用。
                    if (ks::ui::InlineProgressStrip* const strip = ks::ui::FindInlineProgressStrip(
                            guardThis->m_tabKernelMemoryEvidence, kernelEvidenceProgressKey()))
                    {
                        strip->finish();
                    }
                    // 退出采集态：按钮恢复可点并把 tooltip 换回常态文案，成功/失败两条路径共用。
                    if (guardThis->m_kernelMemoryEvidenceRefreshButton != nullptr)
                    {
                        guardThis->m_kernelMemoryEvidenceRefreshButton->setEnabled(true);
                        guardThis->m_kernelMemoryEvidenceRefreshButton->setToolTip(
                            QStringLiteral("刷新内核内存证据"));
                    }

                    const ksword::ark::KernelMemoryEvidenceResult& snapshot = *resultSnapshot;
                    if (!snapshot.io.ok)
                    {
                        guardThis->m_kernelMemoryEvidenceCache = ks::memory_detail::ValueStorage<std::vector<ksword::ark::KernelMemoryEvidenceEntry>>();
                        guardThis->m_kernelMemoryEvidenceVisibleCount = 0U;
                        guardThis->rebuildKernelMemoryEvidenceTable();
                        const QString message = snapshot.unsupported
                            ? QStringLiteral("未集成/驱动过旧，等待 R0 支持")
                            : QStringLiteral("查询失败: %1").arg(
                                memoryEvidenceIoMessageText(snapshot.io.message));
                        // 摘要行写失败原因：不支持时提示驱动版本，其余写驱动接口返回的说明
                        // （摘要行自带“采集失败”前缀，这里不再重复“查询失败”）。
                        QString failureText = memoryEvidenceIoMessageText(snapshot.io.message);
                        if (snapshot.unsupported)
                        {
                            failureText = QStringLiteral("未集成/驱动过旧，等待 R0 支持");
                        }
                        ksword::memory_dock::EvidenceVerdictPanel::commitFailure(
                            *guardThis,
                            ksword::memory_dock::EvidencePage::KernelEvidence,
                            failureText,
                            QStringList(),
                            false);
                        if (guardThis->m_kernelMemoryEvidenceDetailEditor != nullptr)
                        {
                            guardThis->m_extraDiagnosticDocuments[1] = ks::ui::FieldDocument{}.note(message);
                            if (guardThis->m_kernelMemoryEvidenceDetailEditor->isVisible()) { guardThis->m_kernelMemoryEvidenceDetailEditor->setDocument(guardThis->m_extraDiagnosticDocuments[1]); }
                        }
                        return;
                    }

                    guardThis->m_extraDiagnosticDocuments[1] = {};
                    guardThis->m_kernelMemoryEvidenceCache = std::shared_ptr<const std::vector<ksword::ark::KernelMemoryEvidenceEntry>>(resultSnapshot, &snapshot.entries);

                    // partialFacts：驱动汇总状态、截断标志与数量，摘要行据此写“不完整”原因与悬停说明。
                    ksword::memory_dock::EvidencePartialFacts partialFacts;
                    partialFacts.driverStatus = snapshot.status;
                    partialFacts.responseFlags = snapshot.responseFlags;
                    partialFacts.sourceFlags = snapshot.sourceFlags;
                    partialFacts.driverTotal = snapshot.totalRows;
                    partialFacts.driverReturned = snapshot.returnedRows;
                    partialFacts.entryCount = snapshot.entries.size();
                    partialFacts.moduleCount = snapshot.moduleCount;
                    partialFacts.bigPoolRowsSeen = snapshot.bigPoolRowsSeen;
                    partialFacts.bigPoolQueryStatus = snapshot.bigPoolQueryStatus;
                    // driverFailed：驱动接口调用成功，但驱动报告查询失败且一行都没返回。
                    const bool driverFailed = snapshot.entries.empty()
                        && (snapshot.status == KSWORD_ARK_MEMORY_EVIDENCE_STATUS_QUERY_FAILED
                            || snapshot.status == KSWORD_ARK_MEMORY_EVIDENCE_STATUS_INVALID_REQUEST
                            || snapshot.status == KSWORD_ARK_MEMORY_EVIDENCE_STATUS_IRQL_REJECTED);
                    if (driverFailed)
                    {
                        // statusHex：驱动最后一个 NTSTATUS 的 8 位十六进制写法，填入失败原因的 %1。
                        const QString statusHex = QStringLiteral("%1")
                            .arg(static_cast<qulonglong>(static_cast<unsigned long>(snapshot.lastStatus)), 8, 16, QChar('0'))
                            .toUpper();
                        ksword::memory_dock::EvidenceVerdictPanel::commitFailure(
                            *guardThis,
                            ksword::memory_dock::EvidencePage::KernelEvidence,
                            QStringLiteral("驱动未能完成扫描（0x%1）"),
                            QStringList{ statusHex },
                            false);
                    }
                    else
                    {
                        ksword::memory_dock::EvidenceVerdictPanel::commitResult(
                            *guardThis,
                            ksword::memory_dock::EvidencePage::KernelEvidence,
                            verdictTally,
                            queryElapsedMs,
                            partialFacts);
                    }
                    guardThis->rebuildKernelMemoryEvidenceTable();
                    guardThis->showKernelMemoryEvidenceDetailByCurrentRow();
                };

                if (ks::ui::DeferItemViewUiCommitIfContextMenuOpen(
                    guardThis.data(),
                    QStringLiteral("memory-kernel-evidence-snapshot"),
                    { guardThis->m_kernelMemoryEvidenceTable },
                    commitSnapshot))
                {
                    return;
                }
                commitSnapshot();
            },
            Qt::QueuedConnection);
    }).detach();
}

void MemoryDock::rebuildKernelMemoryEvidenceTable()
{
    requestCoreProjection(CoreKind::KernelEvidence, true);
}

void MemoryDock::showKernelMemoryEvidenceDetailByCurrentRow()
{
    if (!m_kernelMemoryEvidenceTable || !m_kernelMemoryEvidenceTable->isVisible() || !coreProjectionIsCurrent(CoreKind::KernelEvidence)) { return; }
    // 输入：无，读取当前表格行。
    // 处理：通过缓存索引写入详情编辑器。
    // 返回：无。
    if (m_kernelMemoryEvidenceDetailEditor == nullptr || m_kernelMemoryEvidenceTable == nullptr)
    {
        return;
    }
    const int row = m_kernelMemoryEvidenceTable->currentRow();
    if (row < 0)
    {
        m_kernelMemoryEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("请选择一条内核内存证据记录查看详情。")));
        return;
    }
    const QModelIndex addressItem = m_kernelMemoryEvidenceTable->model()->index(row, evidenceColumnIndex(EvidenceColumn::Address));
    if (!addressItem.isValid())
    {
        m_kernelMemoryEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("当前记录的缓存已失效，请刷新后重试。")));
        return;
    }
    const QString diagnosticText = addressItem.data(Qt::UserRole + 2).toString();
    if (!diagnosticText.isEmpty())
    {
        if (!m_extraDiagnosticDocuments[1].isEmpty()) { m_kernelMemoryEvidenceDetailEditor->setDocument(m_extraDiagnosticDocuments[1]); return; }
        m_kernelMemoryEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("内核内存证据诊断\n%1").arg(diagnosticText)));
        return;
    }

    bool ok = false;
    const qulonglong cacheIndex = addressItem.data(Qt::UserRole + 1).toULongLong(&ok);
    if (!ok || cacheIndex >= static_cast<qulonglong>(m_kernelMemoryEvidenceCache->size()))
    {
        m_kernelMemoryEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("当前记录的缓存已失效，请刷新后重试。")));
        return;
    }
    m_kernelMemoryEvidenceDetailEditor->setDocument(detailDocument((*m_kernelMemoryEvidenceCache)[static_cast<std::size_t>(cacheIndex)]));
}

void MemoryDock::captureKernelMemoryProjection(CoreProjectionData& data) const
{
    const auto source = m_kernelMemoryEvidenceCache;
    data.extraSource = source; data.extraCount = source->size();
    data.filter = m_kernelMemoryEvidenceFilterEdit ? m_kernelMemoryEvidenceFilterEdit->text().trimmed() : QString();
    // verdictFilter：判定筛选 id（默认“风险项”，与旧勾选同一批行）；后台投影按它叠加筛选，换标签会重新投影。
    data.verdictFilter = ksword::memory_dock::EvidenceVerdictPanel::currentFilterId(*this, ksword::memory_dock::EvidencePage::KernelEvidence);
    data.extraDiagnostic = source->empty() ? QStringLiteral("内核内存证据当前没有缓存行；可能是驱动未返回结果、查询失败或尚未刷新。") : ksword::memory_dock::EvidenceFilterHidAllSourceText().arg(source->size());
    data.extraMatches = [source, filter = data.filter, verdictFilter = data.verdictFilter](std::size_t row) {
        // 后台投影线程：只用纯函数判断判定筛选（与风险中心同一套评分），再叠加文字过滤。
        const auto& entry = (*source)[row];
        return ksword::memory_dock::KernelEvidenceMatchesFilter(entry.riskFlags, entry.confidence, verdictFilter)
            && entryMatchesFilter(entry, filter);
    };
    data.extraKey = [source](std::size_t row) { const auto& entry = (*source)[row]; return QString::number(entry.virtualAddress); };
    data.extraCell = [source, language = data.language, diagnostic = data.extraDiagnostic](std::size_t row, int column, int role) -> QVariant {
        if (row == SIZE_MAX) {
            if (role == Qt::UserRole + 2) { return diagnostic; }
            if (role != Qt::DisplayRole && role != Qt::ToolTipRole) { return {}; }
            const auto columns = QStringList{QStringLiteral("<无内核内存证据>"),QStringLiteral("N/A"),QStringLiteral("诊断"),QStringLiteral("N/A"),QStringLiteral("N/A"),QStringLiteral("提示"),QStringLiteral("N/A"),diagnostic,QStringLiteral("N/A")};
            return column >= 0 && column < columns.size() ? QVariant(language.sourceText(columns[column])) : QVariant();
        }
        const auto& entry = (*source)[row];
        if (role == Qt::UserRole + 1 && column == 0) { return QVariant::fromValue<qulonglong>(row); }
        if (role == Qt::UserRole && column == 0) { return QVariant::fromValue<qulonglong>(entry.virtualAddress); }
        // verdict/verdictLevel：与 ARK 风险中心相同的评分与判定（纯函数）；后台投影线程只会取 NumericSortRole。
        const ksword::memory_dock::KernelEvidenceVerdict verdict =
            ksword::memory_dock::ClassifyKernelEvidence(entry.riskFlags, entry.confidence);
        const ks::ui::VerdictLevel verdictLevel = ksword::memory_dock::KernelEvidenceVerdictLevel(verdict);
        // 整行淡底色：绘制时按当前主题取色，换主题后重绘即跟随。
        if (role == Qt::BackgroundRole)
        {
            return ks::ui::VerdictRowRoleData(verdictLevel, Qt::BackgroundRole);
        }
        if (column == evidenceColumnIndex(EvidenceColumn::Verdict))
        {
            // 判定列：等级角色给着色委托，排序键（判定 × 1000 + 分数）给后台投影，文字按语言快照翻译。
            if (role == ks::ui::kVerdictLevelRole || role == ks::ui::kVerdictSortRole)
            {
                return ks::ui::VerdictRowRoleData(verdictLevel, role);
            }
            if (role == ks::ui::NumericSortRole)
            {
                return QVariant(ksword::memory_dock::KernelEvidenceVerdictSortKey(verdict));
            }
            if (role == Qt::DisplayRole || role == Qt::ToolTipRole)
            {
                return QVariant(language.sourceText(ksword::memory_dock::KernelEvidenceVerdictSourceText(verdict)));
            }
            return {};
        }
        const bool numeric = role == ks::ui::NumericSortRole;
        if (role != Qt::DisplayRole && role != Qt::ToolTipRole && !numeric) { return {}; }
        switch (column) {
        case 0: return numeric ? QVariant::fromValue<qulonglong>(entry.virtualAddress) : QVariant(language.sourceText(hex64(entry.virtualAddress)));
        case 1: return numeric ? QVariant::fromValue<qulonglong>(entry.regionSize) : QVariant(language.sourceText(sizeText(entry.regionSize)));
        case 2: return QVariant(language.sourceText(evidenceKindText(entry.evidenceKind)));
        case 3: return QVariant(language.sourceText(QStringLiteral("%1 %2").arg(ownerKindText(entry.ownerKind), wideToQString(entry.ownerName))));
        case 4: return QVariant(language.sourceText(permissionText(entry.permissionFlags)));
        case 5: return QVariant(language.sourceText(riskText(entry.riskFlags)));
        case 6: return QVariant(language.sourceText(hashText(entry)));
        case 7: return QVariant(language.sourceText(evidenceTableDetailText(entry)));
        default: return {};
        }
    };
}
