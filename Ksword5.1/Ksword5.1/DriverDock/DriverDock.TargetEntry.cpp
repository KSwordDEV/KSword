#include "DriverDock.Internal.h"
#include "../UI/NumericValueEdit.h" // 模块基址框为共享数值输入框，这里写入/读取其文字。
#include "DriverDock.IntegrityVerdict.h"

// ============================================================
// DriverDock.TargetEntry.cpp
// 作用：
// 1) 从驱动服务表、内核模块表推导驱动对象名，供右键菜单打开已有的驱动对象编辑器；
// 2) 把选中驱动的名称与模块基址填入“驱动完整性”页和“模块 Cross-View”页；
// 3) 记录用户最近一次在哪张表里选中驱动，各页的“填充/填入”按钮据此取目标；
// 4) 模块 Cross-View 页目标为空时，带入完整性页已填写的目标；
// 5) 把驱动对象名填入“对象信息”页的 DriverObject 输入框（按钮与两张表的右键菜单共用）。
// 本文件只做界面取值与填写，不访问驱动，也不修改内核对象。
// ============================================================

using namespace ksword::driver_dock_internal;

namespace
{
    // selectedTableRow：
    // - 作用：读取表格当前选中的第一行；
    // - 调用方式：resolveDriverTargetFromSelection 内对服务表、模块表分别调用；
    // - 输入 table：目标表格，可为 nullptr；
    // - 返回：选中行号；没有选中行时返回 -1。
    int selectedTableRow(const QTableWidget* table)
    {
        if (table == nullptr || table->selectionModel() == nullptr)
        {
            return -1;
        }
        // selectedRows：按第 0 列取整行选择，与右键菜单读取选中行的方式一致。
        const QModelIndexList selectedRows = table->selectionModel()->selectedRows(0);
        return selectedRows.isEmpty() ? -1 : selectedRows.front().row();
    }
}

void DriverDock::noteDriverSelectionSource(
    const QTableWidget* table,
    const DriverSelectionSource source,
    const bool force)
{
    // 输入：发生选择变化的表格、对应来源，以及是否跳过焦点检查。
    // 处理：表格有选中行才记录；非强制调用只认持有焦点的表格，
    //       避免刷新、过滤时自动选中的首行抢走用户最近一次的选择。
    // 返回：无。
    if (table == nullptr || table->selectionModel() == nullptr)
    {
        return;
    }
    if (!table->selectionModel()->hasSelection())
    {
        return;
    }
    if (!force && !table->hasFocus())
    {
        return;
    }
    m_lastDriverSelectionSource = source;
}

QString DriverDock::serviceDriverObjectName(
    const QString& serviceName,
    bool* const stoppedOut) const
{
    // 输入：SCM 服务短名；stoppedOut 可为 nullptr，用于返回服务缓存中该驱动是否已停止。
    // 处理：I/O 管理器按服务键名创建驱动对象；
    //       文件系统驱动与识别器驱动位于 \FileSystem\，其余驱动位于 \Driver\。
    // 返回：驱动对象完整名；服务名为空时返回空串。
    if (stoppedOut != nullptr)
    {
        *stoppedOut = false;
    }
    // trimmedServiceName：去掉首尾空白后的服务名。
    const QString trimmedServiceName = serviceName.trimmed();
    if (trimmedServiceName.isEmpty())
    {
        return QString();
    }

    // serviceType：命中服务缓存时的服务类型；找不到时按普通内核驱动处理。
    std::uint32_t serviceType = SERVICE_KERNEL_DRIVER;
    for (const DriverServiceRecord& serviceRecord : m_driverServiceCache)
    {
        if (serviceRecord.serviceName.compare(trimmedServiceName, Qt::CaseInsensitive) != 0)
        {
            continue;
        }
        serviceType = serviceRecord.serviceType;
        if (stoppedOut != nullptr)
        {
            *stoppedOut = serviceRecord.currentState == SERVICE_STOPPED;
        }
        break;
    }

    // fileSystemDriver：该服务的驱动对象是否位于 \FileSystem\ 目录。
    const bool fileSystemDriver =
        (serviceType & (SERVICE_FILE_SYSTEM_DRIVER | SERVICE_RECOGNIZER_DRIVER)) != 0U;
    if (fileSystemDriver)
    {
        return QStringLiteral("\\FileSystem\\%1").arg(trimmedServiceName);
    }
    return QStringLiteral("\\Driver\\%1").arg(trimmedServiceName);
}

QString DriverDock::moduleDriverObjectName(
    const int moduleRowIndex,
    QString* const reasonOut) const
{
    // 输入：内核模块表行号；reasonOut 可为 nullptr，用于返回取不到名称的原因。
    // 处理：读取该行对应的模块证据，只接受已解析且 DriverStart 与模块基址一致的驱动对象；
    //       不按模块文件名猜测，避免把编辑器或查询指向另一个驱动。
    // 返回：驱动对象完整名；没有可信结果时返回空串。
    if (reasonOut != nullptr)
    {
        reasonOut->clear();
    }

    // notFoundReason：证据中没有与该模块一致的驱动对象时的说明。
    const QString notFoundReason = driverText(
        "driver.menu.driver_object_editor.module_not_found",
        QStringLiteral("没有找到这个模块对应的驱动对象。"));
    // moduleNameItem：该行模块名单元格，其中保存缓存下标。
    const QTableWidgetItem* moduleNameItem =
        (m_moduleTable != nullptr && moduleRowIndex >= 0)
        ? m_moduleTable->item(moduleRowIndex, ModuleNameColumn)
        : nullptr;
    // sourceIndex：该行在 m_loadedModuleEvidenceCache 中的下标。
    const std::size_t sourceIndex =
        moduleNameItem != nullptr
        ? static_cast<std::size_t>(moduleNameItem->data(ModuleRecordIndexRole).toULongLong())
        : m_loadedModuleEvidenceCache.size();
    if (sourceIndex >= m_loadedModuleEvidenceCache.size())
    {
        if (reasonOut != nullptr)
        {
            *reasonOut = notFoundReason;
        }
        return QString();
    }

    // 证据尚未采集时提示先刷新证据，而不是笼统地说找不到。
    const LoadedModuleEvidenceRecord& evidence = m_loadedModuleEvidenceCache[sourceIndex];
    if (!evidence.queryAttempted)
    {
        if (reasonOut != nullptr)
        {
            *reasonOut = driverText(
                "driver.menu.driver_object_editor.evidence_pending",
                QStringLiteral("模块证据还没有采集，请先刷新模块证据。"));
        }
        return QString();
    }

    // evidenceDriverObjectName：R0 返回的驱动对象名；exactTarget：对象起始地址与模块基址一致。
    const QString evidenceDriverObjectName = evidence.driverObjectName.trimmed();
    const bool exactTarget =
        evidence.driverObjectResolved &&
        evidence.driverStartMatchesBase &&
        !evidenceDriverObjectName.isEmpty();
    if (!exactTarget)
    {
        if (reasonOut != nullptr)
        {
            *reasonOut = notFoundReason;
        }
        return QString();
    }
    return evidenceDriverObjectName;
}

void DriverDock::prefillIntegrityTarget(
    const QString& driverObjectName,
    const std::uint64_t moduleBase,
    const QString& targetLabel,
    const bool switchToIntegrityPage)
{
    // 输入：驱动对象名（可为空）、模块基址（0 表示清空）、状态栏目标名、是否先切页。
    // 处理：按需切到完整性页，再写入名称框和基址框；基址用与模块表相同的十六进制格式；
    //       只填写不查询，由用户点击查询按钮开始检查。
    // 返回：无。
    if (m_integrityDriverNameEdit == nullptr || m_integrityModuleBaseEdit == nullptr)
    {
        return;
    }
    // 与 focusKernelModuleByText 一致：页面不存在或不可见时不写入，避免改到看不见的状态。
    if (switchToIntegrityPage &&
        activateNavigationDescriptor(QStringLiteral("integrity")) == nullptr)
    {
        return;
    }

    // trimmedDriverObjectName：写入名称框的驱动对象名；baseText：写入基址框的文本。
    const QString trimmedDriverObjectName = driverObjectName.trimmed();
    const QString baseText = moduleBase != 0U ? formatAddress(moduleBase) : QString();
    m_integrityDriverNameEdit->setText(trimmedDriverObjectName);
    m_integrityModuleBaseEdit->setText(baseText);

    // 草稿提示：写明已填入的目标并提示下一步；表格结果属于哪个驱动由页底摘要行写明。
    DriverIntegrityVerdictPages::setHint(
        *this,
        DriverIntegrityVerdictPage::Integrity,
        driverText(
            "driver.integrity.status.target_filled",
            QStringLiteral("状态：已填入 %1，点击查询按钮开始检查。"))
        .arg(targetLabel.trimmed()),
        ks::ui::StatusRole::Info);

    kLogEvent fillEvent;
    info << fillEvent
        << driverText(
            "driver.log.integrity_target_filled",
            QStringLiteral("[DriverDock] 完整性页已填入目标, name="))
        << trimmedDriverObjectName.toStdString()
        << ", base="
        << baseText.toStdString()
        << eol;
}

bool DriverDock::resolveDriverTargetFromSelection(
    QString* const driverObjectNameOut,
    std::uint64_t* const moduleBaseOut,
    QString* const targetLabelOut) const
{
    // 输入：三个输出指针；读取服务表、模块表的当前选择与最近一次选择来源。
    // 处理：最近一次选择来自模块表时取模块的驱动对象名与基址；
    //       否则取服务名推导的驱动对象名，并在模块证据中唯一命中时一并给出基址；
    //       优先的表格没有选中行时改用另一张表。
    // 返回：true 表示取到目标；两张表都取不到时返回 false，输出保持清空。
    if (driverObjectNameOut == nullptr || moduleBaseOut == nullptr || targetLabelOut == nullptr)
    {
        return false;
    }
    driverObjectNameOut->clear();
    *moduleBaseOut = 0U;
    targetLabelOut->clear();

    const int serviceRowIndex = selectedTableRow(m_serviceTable); // serviceRowIndex：服务表选中行。
    const int moduleRowIndex = selectedTableRow(m_moduleTable);   // moduleRowIndex：模块表选中行。

    // useModuleRow：本次是否按模块表选择取目标。
    bool useModuleRow = false;
    if (m_lastDriverSelectionSource == DriverSelectionSource::Module && moduleRowIndex >= 0)
    {
        useModuleRow = true;
    }
    else if (serviceRowIndex < 0 && moduleRowIndex >= 0)
    {
        useModuleRow = true;
    }

    if (useModuleRow)
    {
        // 模块表：名称只取证据中与基址一致的驱动对象，取不到时只给基址。
        // moduleNameItem：选中行的模块名单元格；moduleBaseItem：选中行的基址单元格。
        const QTableWidgetItem* moduleNameItem = m_moduleTable->item(moduleRowIndex, ModuleNameColumn);
        const QTableWidgetItem* moduleBaseItem = m_moduleTable->item(moduleRowIndex, ModuleBaseColumn);
        // moduleBase：模块基址数值，保存在基址列的 UserRole 中。
        const std::uint64_t moduleBase =
            moduleBaseItem != nullptr
            ? static_cast<std::uint64_t>(moduleBaseItem->data(Qt::UserRole).toULongLong())
            : 0U;
        if (moduleBase == 0U)
        {
            return false;
        }
        // 状态栏显示模块名；模块名单元格缺失时退回显示基址。
        *driverObjectNameOut = moduleDriverObjectName(moduleRowIndex, nullptr);
        *moduleBaseOut = moduleBase;
        *targetLabelOut = moduleNameItem != nullptr ? moduleNameItem->text() : formatAddress(moduleBase);
        return true;
    }

    // 服务表：读取服务短名并推导驱动对象名。
    // serviceNameItem：选中行的服务名单元格，UserRole 保存 SCM 服务短名。
    const QTableWidgetItem* serviceNameItem =
        serviceRowIndex >= 0 ? m_serviceTable->item(serviceRowIndex, 0) : nullptr;
    // serviceDriverObject：由服务名推导出的驱动对象完整名。
    const QString serviceDriverObject = serviceNameItem != nullptr
        ? serviceDriverObjectName(serviceNameItem->data(Qt::UserRole).toString(), nullptr)
        : QString();
    if (serviceDriverObject.isEmpty())
    {
        return false;
    }

    // 在模块证据中查找同名且起始地址与基址一致的驱动对象，唯一命中时一并给出基址；
    // 没有或多于一个命中时基址为 0，调用方据此清空基址框，避免沿用上一个目标的基址。
    std::uint64_t matchedModuleBase = 0U;   // matchedModuleBase：最后一次命中的模块基址。
    std::size_t matchedModuleCount = 0U;    // matchedModuleCount：命中的模块数量。
    // evidenceCount：证据缓存与模块缓存按同一下标对应，只遍历两者都有的部分。
    const std::size_t evidenceCount =
        std::min(m_loadedModuleEvidenceCache.size(), m_loadedModuleCache.size());
    for (std::size_t evidenceIndex = 0U; evidenceIndex < evidenceCount; ++evidenceIndex)
    {
        // evidence：当前模块的证据记录。
        const LoadedModuleEvidenceRecord& evidence = m_loadedModuleEvidenceCache[evidenceIndex];
        if (!evidence.driverObjectResolved || !evidence.driverStartMatchesBase)
        {
            continue;
        }
        if (evidence.driverObjectName.trimmed().compare(serviceDriverObject, Qt::CaseInsensitive) != 0)
        {
            continue;
        }
        ++matchedModuleCount;
        matchedModuleBase = m_loadedModuleCache[evidenceIndex].baseAddress;
    }
    *driverObjectNameOut = serviceDriverObject;
    *moduleBaseOut = matchedModuleCount == 1U ? matchedModuleBase : 0U;
    *targetLabelOut = serviceDriverObject;
    return true;
}

void DriverDock::fillIntegrityTargetFromSelection()
{
    // 输入：无，目标由 resolveDriverTargetFromSelection 按最近一次选择推导。
    // 处理：取到目标时写入完整性页；两张表都取不到时在提示标签里提示先选中一行。
    // 返回：无；结果写入完整性页输入框与提示标签。
    QString driverObjectName;      // driverObjectName：推导出的驱动对象名，可能为空。
    std::uint64_t moduleBase = 0U; // moduleBase：推导出的模块基址，0 表示清空基址框。
    QString targetLabel;           // targetLabel：提示标签里显示的目标名。
    if (!resolveDriverTargetFromSelection(&driverObjectName, &moduleBase, &targetLabel))
    {
        DriverIntegrityVerdictPages::setHint(
            *this,
            DriverIntegrityVerdictPage::Integrity,
            driverText(
                "driver.integrity.status.select_driver",
                QStringLiteral("状态：请先在驱动服务或内核模块列表中选中一行。")),
            ks::ui::StatusRole::Warning);
        return;
    }
    prefillIntegrityTarget(driverObjectName, moduleBase, targetLabel, false);
}

void DriverDock::fillModuleCrossViewTargetFromSelection()
{
    // 输入：无，目标由 resolveDriverTargetFromSelection 按最近一次选择推导，与完整性页“填充”按钮相同。
    // 处理：用户点了填入按钮，按选中项覆盖本页名称框和基址框；只填写不查询。
    // 返回：无；结果写入本页输入框与状态栏。
    if (m_moduleCrossViewDriverNameEdit == nullptr || m_moduleCrossViewModuleBaseEdit == nullptr)
    {
        return;
    }

    QString driverObjectName;      // driverObjectName：推导出的驱动对象名，可能为空。
    std::uint64_t moduleBase = 0U; // moduleBase：推导出的模块基址，0 表示清空基址框。
    QString targetLabel;           // targetLabel：状态栏显示的目标名。
    if (!resolveDriverTargetFromSelection(&driverObjectName, &moduleBase, &targetLabel))
    {
        DriverIntegrityVerdictPages::setHint(
            *this,
            DriverIntegrityVerdictPage::CrossView,
            driverText(
                "driver.cross_view.status.select_driver",
                QStringLiteral("状态：没有选中的驱动。请先在驱动服务或内核模块列表中选中一行，再点填入按钮。")),
            ks::ui::StatusRole::Warning);
        return;
    }

    // 基址用与模块表相同的十六进制格式；基址为 0 时清空基址框，避免沿用上一个目标的基址。
    m_moduleCrossViewDriverNameEdit->setText(driverObjectName.trimmed());
    m_moduleCrossViewModuleBaseEdit->setText(moduleBase != 0U ? formatAddress(moduleBase) : QString());

    // 表格里可能还是上一次查询的驱动：填入的只是草稿，状态栏必须同时写明表格结果属于谁，
    // 否则旧结果会被当成新目标的结果。
    // filledStatusText：本次填入后写入状态栏的文字。
    const QString filledStatusText = m_driverIntegrityResultTarget.isEmpty()
        ? driverText(
            "driver.cross_view.status.target_filled",
            QStringLiteral("状态：已填入 %1，点击刷新开始对比。"))
            .arg(targetLabel.trimmed())
        : driverText(
            "driver.cross_view.status.target_filled_keep_result",
            QStringLiteral("状态：已填入 %1，点击刷新开始对比。表格里仍是 %2 的结果，刷新后才会更新。"))
            .arg(targetLabel.trimmed(), m_driverIntegrityResultTarget);
    DriverIntegrityVerdictPages::setHint(
        *this, DriverIntegrityVerdictPage::CrossView, filledStatusText, ks::ui::StatusRole::Info);
}

void DriverDock::prefillModuleCrossViewTargetFromIntegrity()
{
    // 输入：无，读取本页与完整性页的名称框、基址框。
    // 处理：本页两个输入框都为空、完整性页至少填了一项时，把完整性页的值原样带过来；
    //       本页已有任何输入时不改动，只填写不查询。
    // 返回：无。
    if (m_moduleCrossViewDriverNameEdit == nullptr ||
        m_moduleCrossViewModuleBaseEdit == nullptr ||
        m_integrityDriverNameEdit == nullptr ||
        m_integrityModuleBaseEdit == nullptr)
    {
        return;
    }
    if (!m_moduleCrossViewDriverNameEdit->text().trimmed().isEmpty() ||
        !m_moduleCrossViewModuleBaseEdit->text().trimmed().isEmpty())
    {
        return;
    }

    // integrityDriverName / integrityModuleBase：完整性页当前填写的名称与基址文本。
    const QString integrityDriverName = m_integrityDriverNameEdit->text().trimmed();
    const QString integrityModuleBase = m_integrityModuleBaseEdit->text().trimmed();
    if (integrityDriverName.isEmpty() && integrityModuleBase.isEmpty())
    {
        return;
    }

    // 带入后在状态栏说明来源，并提示由用户点刷新开始对比。
    m_moduleCrossViewDriverNameEdit->setText(integrityDriverName);
    m_moduleCrossViewModuleBaseEdit->setText(integrityModuleBase);

    // 与“填入”按钮相同：表格里已有某个驱动的结果时，状态栏同时写明结果属于谁。
    // broughtStatusText：带入后写入状态栏的文字。
    const QString broughtStatusText = m_driverIntegrityResultTarget.isEmpty()
        ? driverText(
            "driver.cross_view.status.target_from_integrity",
            QStringLiteral("状态：已带入完整性页填写的目标，点击刷新开始对比。"))
        : driverText(
            "driver.cross_view.status.target_from_integrity_keep_result",
            QStringLiteral("状态：已带入完整性页填写的目标，点击刷新开始对比。表格里仍是 %1 的结果，刷新后才会更新。"))
            .arg(m_driverIntegrityResultTarget);
    DriverIntegrityVerdictPages::setHint(
        *this, DriverIntegrityVerdictPage::CrossView, broughtStatusText, ks::ui::StatusRole::Info);
}

bool DriverDock::prefillObjectDriverName(
    const QString& driverObjectName,
    const bool switchToObjectPage)
{
    // 输入：驱动对象完整名；switchToObjectPage 表示是否先切到“对象信息”页。
    // 处理：名称为空时不写入；需要切页时经导航目录切换，页面不存在或不可见时不写入；
    //       写入 DriverObject 输入框后在状态栏提示下一步，只填写不查询。
    // 返回：true 表示已写入输入框；否则返回 false，输入框保持原样。
    if (m_objectDriverNameEdit == nullptr)
    {
        return false;
    }
    // trimmedDriverObjectName：写入输入框的驱动对象名。
    const QString trimmedDriverObjectName = driverObjectName.trimmed();
    if (trimmedDriverObjectName.isEmpty())
    {
        return false;
    }
    // 与 prefillIntegrityTarget 一致：页面不存在或不可见时不写入，避免改到看不见的状态。
    if (switchToObjectPage &&
        activateNavigationDescriptor(QStringLiteral("objects")) == nullptr)
    {
        return false;
    }
    m_objectDriverNameEdit->setText(trimmedDriverObjectName);

    // 查询进行中时保留“正在查询”状态，查询完成后由结果覆盖；否则提示点击查询按钮。
    if (m_objectInfoStatusLabel != nullptr && !m_objectInfoQuerying)
    {
        // lastResultDriverName：下方结果区当前显示的驱动名；没有结果时为空。
        const QString lastResultDriverName = m_hasDriverObjectQueryResult
            ? QString::fromStdWString(m_lastDriverObjectQueryResult.driverName).trimmed()
            : QString();
        // keepOldResult：下方仍显示另一个驱动的结果，状态栏需写明结果属于谁。
        const bool keepOldResult =
            !lastResultDriverName.isEmpty() &&
            lastResultDriverName.compare(trimmedDriverObjectName, Qt::CaseInsensitive) != 0;
        // filledStatusText：本次填入后写入状态栏的文字。
        const QString filledStatusText = keepOldResult
            ? driverText(
                "driver.object.status.target_filled_keep_result",
                QStringLiteral("状态：已填入 %1，点击查询按钮开始查询。下方仍是 %2 的结果，查询后才会更新。"))
                .arg(trimmedDriverObjectName, lastResultDriverName)
            : driverText(
                "driver.object.status.target_filled",
                QStringLiteral("状态：已填入 %1，点击查询按钮开始查询。"))
                .arg(trimmedDriverObjectName);
        m_objectInfoStatusLabel->setText(filledStatusText);
    }

    kLogEvent fillEvent;
    info << fillEvent
        << driverText(
            "driver.log.object_driver_name_filled",
            QStringLiteral("[DriverDock] 对象信息页已填入 DriverObject 名称, name="))
        << trimmedDriverObjectName.toStdString()
        << eol;
    return true;
}

void DriverDock::fillObjectDriverNameFromSelection()
{
    // 输入：无，目标由 resolveDriverTargetFromSelection 按最近一次选择推导，与完整性页“填充”按钮相同。
    // 处理：服务表取服务名推导的驱动对象名；模块表只取证据中与模块基址一致的驱动对象名；
    //       模块对应不上驱动对象时保持输入框原样，在状态栏说明原因，不按文件名猜测。
    // 返回：无；结果写入对象信息页输入框与状态栏，不发起查询。
    if (m_objectDriverNameEdit == nullptr || m_objectInfoStatusLabel == nullptr)
    {
        return;
    }

    QString driverObjectName;      // driverObjectName：推导出的驱动对象名，可能为空。
    std::uint64_t moduleBase = 0U; // moduleBase：推导出的模块基址；对象信息页只按名称查询，不使用。
    QString targetLabel;           // targetLabel：选中项的显示名，模块表时为模块名。
    if (!resolveDriverTargetFromSelection(&driverObjectName, &moduleBase, &targetLabel))
    {
        m_objectInfoStatusLabel->setText(driverText(
            "driver.object.status.select_driver",
            QStringLiteral("状态：请先在驱动服务或内核模块列表中选中一行。")));
        return;
    }

    // 只有按模块表取目标时名称才会为空：向同一行再取一次原因（证据未采集或没有一致的驱动对象）。
    if (driverObjectName.trimmed().isEmpty())
    {
        // unavailableReason：模块对应不上驱动对象的原因，由 moduleDriverObjectName 给出。
        QString unavailableReason;
        moduleDriverObjectName(selectedTableRow(m_moduleTable), &unavailableReason);
        m_objectInfoStatusLabel->setText(
            driverText(
                "driver.object.status.module_no_driver_object",
                QStringLiteral("状态：已选中模块 %1。%2输入框保持原样，可以手动输入对象名。"))
            .arg(targetLabel.trimmed(), unavailableReason));
        return;
    }

    // 按钮就在对象信息页上，不需要切页。
    prefillObjectDriverName(driverObjectName, false);
}
