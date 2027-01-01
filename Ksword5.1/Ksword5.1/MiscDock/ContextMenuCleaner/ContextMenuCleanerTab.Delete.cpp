#include "ContextMenuCleanerTab.h"

#include "ContextMenuCleanerTab.Internal.h"
#include "../../Framework/PrivilegeElevationPrompt.h"
#include "../../Internationalization/LanguageManager.h"
#include "../../UI/FlatButtonTheme.h"

#include <QAbstractButton>
#include <QDir>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QRegularExpression>
#include <QRegularExpressionMatch>
#include <QStringList>

// ============================================================
// ContextMenuCleanerTab.Delete.cpp
// 作用：
// 1) 承载七类 Shell 关联共用的“删除选中”流程；
// 2) 删除前先整份导出备份文件（与测量耗时前的自动备份调用同一个导出函数），
//    并把本次要删的目标作为额外范围写进同一份备份；
// 3) 备份文件导出失败时先说明原因，再由用户选择“不备份仍然删除”或取消（默认取消）；
// 4) URL 绑定页在此基础上始终保留“恢复上次删除”所需的注册表内备份，这份备份失败仍不删除；
// 5) 确认框与完成提示写明备份文件位置和还原方法。
// ============================================================

namespace ks::misc
{

using namespace context_menu_cleaner_detail;

namespace
{
    // backupRootName：
    // - 作用：把条目记录的真实注册表根键换成备份文件使用的根键名；
    // - 调用：deleteSelectedEntries 收集删除目标时逐条调用；
    // - 传入 rootKey：条目的 HKEY 根键；
    // - 返回：HKCU / HKLM；其它根键返回空串，导出时会被当作不支持的备份范围拒绝，随后询问用户是否不备份仍然删除。
    QString backupRootName(const HKEY rootKey)
    {
        if (rootKey == HKEY_CURRENT_USER)
        {
            return QStringLiteral("HKCU");
        }
        if (rootKey == HKEY_LOCAL_MACHINE)
        {
            return QStringLiteral("HKLM");
        }
        return QString();
    }

    // deleteBackupReceiptText：
    // - 作用：拼出“删除前备份保存在哪、怎么还原”的说明，追加到完成提示正文里；
    // - 调用：删除事务收尾时按结果调用，每段文字单独取译文，拼好后不再整体翻译；
    // - 传入 backupPath：删除前导出的备份文件绝对路径；
    //   includeUrlRestoreHint：是否补充“恢复上次删除”的说明（仅 URL 绑定页为 true）；
    // - 返回：多行说明文本；backupPath 为空时返回空串。
    QString deleteBackupReceiptText(const QString& backupPath, const bool includeUrlRestoreHint)
    {
        if (backupPath.isEmpty())
        {
            return QString();
        }

        // receiptText：返回值，依次为备份位置、还原方法、URL 绑定页的额外还原入口。
        QString receiptText = ks::i18n::sourceText(QStringLiteral("删除前的备份已保存到：\n%1"))
            .arg(QDir::toNativeSeparators(backupPath));
        receiptText += QLatin1Char('\n');
        receiptText += ks::i18n::sourceText(QStringLiteral(
            "需要还原时，点页面上方的“恢复备份”并选择这个文件；恢复会把七类设置都还原到删除前的状态。"));
        if (includeUrlRestoreHint)
        {
            receiptText += QLatin1Char('\n');
            receiptText += ks::i18n::sourceText(QStringLiteral("URL 绑定也可以用“恢复上次删除”直接还原。"));
        }
        return receiptText;
    }

    // withoutBackupReceiptText：
    // - 作用：用户选择“不备份仍然删除”后，在完成提示里说明这次没有备份文件；
    // - 调用：删除事务以“跳过备份文件”方式收尾时调用；
    // - 传入 includeUrlRestoreHint：URL 绑定页为 true，补充“恢复上次删除”仍然可用；
    // - 返回：一到两行说明文本。
    QString withoutBackupReceiptText(const bool includeUrlRestoreHint)
    {
        // receiptText：返回值，先写没有备份文件，URL 绑定页再写仍可用的还原入口。
        QString receiptText = ks::i18n::sourceText(QStringLiteral("这次删除没有备份文件，无法用“恢复备份”还原。"));
        if (includeUrlRestoreHint)
        {
            receiptText += QLatin1Char('\n');
            receiptText += ks::i18n::sourceText(QStringLiteral("URL 绑定仍可用“恢复上次删除”还原。"));
        }
        return receiptText;
    }

    // backupFailureReasonText：
    // - 作用：把导出函数返回的失败文本整理成界面说明，错误码放在末尾括号里；
    // - 调用：备份失败询问框生成“原因”一行时调用；
    // - 传入 backupError：导出函数写回的失败文本，常见形如
    //   “Registry snapshot read failed: HKLM\Software\Classes\xxx (5)”（阶段 + 根键\路径 + Win32 错误码）；
    // - 返回：识别出的注册表读取失败改写为中文说明；其它失败（如备份文件写不进去）原样返回。
    QString backupFailureReasonText(const QString& backupError)
    {
        // trimmedError：去掉首尾空白后的原始失败文本；为空时给出固定说明。
        const QString trimmedError = backupError.trimmed();
        if (trimmedError.isEmpty())
        {
            return ks::i18n::sourceText(QStringLiteral("备份没有返回具体原因。"));
        }

        // failurePattern：匹配“阶段: 根键\路径 (错误码)”的导出失败格式；阶段连同冒号一起捕获，
        // 与导出函数里的阶段文字逐字比较。
        static const QRegularExpression failurePattern(
            QStringLiteral("^(.+?:)\\s+(HKCU|HKLM|HKCR)\\\\(.*)\\s\\((\\d+)\\)$"));
        const QRegularExpressionMatch failureMatch = failurePattern.match(trimmedError);
        if (!failureMatch.hasMatch())
        {
            return trimmedError;
        }

        // stageText：失败阶段（带冒号）；locationText：完整注册表位置；codeText：Win32 错误码。
        const QString stageText = failureMatch.captured(1);
        const QString locationText = failureMatch.captured(2) + QLatin1Char('\\') + failureMatch.captured(3);
        const QString codeText = failureMatch.captured(4);
        if (stageText == QStringLiteral("Unsupported backup scope:"))
        {
            // 范围校验拒绝不是系统错误，错误码是占位值，不显示。
            return ks::i18n::sourceText(QStringLiteral("这个位置不在可备份的范围内：%1")).arg(locationText);
        }
        if (stageText == QStringLiteral("Registry snapshot read failed:")
            || stageText == QStringLiteral("Registry scope discovery failed:"))
        {
            return ks::i18n::sourceText(QStringLiteral("读不到注册表项 %1（错误 %2）")).arg(locationText, codeText);
        }
        return ks::i18n::sourceText(QStringLiteral("注册表项 %1 无法备份（错误 %2）")).arg(locationText, codeText);
    }

    // confirmDeleteWithoutBackup：
    // - 作用：备份文件导出失败后弹出共享确认框，先写原因，再让用户选“不备份仍然删除”或“取消”；
    // - 调用：删除事务收尾时发现备份文件没导出、且调用方已预留页面操作位后调用；
    // - 传入 parent：确认框父窗口（页面）；urlBinding：是否 URL 绑定页（该页仍有“恢复上次删除”）；
    //   backupError：导出函数写回的失败文本；
    // - 返回：用户点了“不备份仍然删除”返回 true；取消、关闭、按 Esc 或父窗口在模态期间销毁都返回 false。
    bool confirmDeleteWithoutBackup(QWidget* parent, const bool urlBinding, const QString& backupError)
    {
        // promptLines：正文三段——发生了什么、原因（错误码在末尾）、两个选择各自的后果。
        QStringList promptLines;
        promptLines.push_back(ks::i18n::sourceText(QStringLiteral("删除前的自动备份没有完成，注册表还没有改动。")));
        promptLines.push_back(ks::i18n::sourceText(QStringLiteral("原因：%1")).arg(backupFailureReasonText(backupError)));
        promptLines.push_back(urlBinding
            ? ks::i18n::sourceText(QStringLiteral("可以不备份文件仍然删除，之后无法用“恢复备份”还原，URL 绑定仍会先建“恢复上次删除”的备份；也可以取消，处理好原因后重试。"))
            : ks::i18n::sourceText(QStringLiteral("可以不备份仍然删除，但删除后无法恢复；也可以取消，处理好原因后重试。")));

        // promptBox：询问框；堆上创建并用 QPointer 观察，父窗口在模态期间销毁时不会悬空。
        QPointer<QMessageBox> promptBox = new QMessageBox(parent);
        promptBox->setIcon(QMessageBox::Warning);
        promptBox->setWindowTitle(ks::i18n::sourceText(QStringLiteral("删除前备份失败")));
        promptBox->setText(promptLines.join(QStringLiteral("\n\n")));
        // deleteAnywayButton：唯一会继续删除的按钮，危险语义，释义写明删除后的还原能力。
        QPushButton* deleteAnywayButton = promptBox->addButton(
            ks::i18n::sourceText(QStringLiteral("不备份仍然删除")),
            QMessageBox::DestructiveRole);
        deleteAnywayButton->setToolTip(urlBinding
            ? ks::i18n::sourceText(QStringLiteral("不备份文件直接删除选中项，之后只能用“恢复上次删除”还原"))
            : ks::i18n::sourceText(QStringLiteral("不做备份直接删除选中项，删除后无法恢复")));
        ks::ui::ApplyFlatButtonTheme(deleteAnywayButton, ks::ui::FlatButtonTone::Danger, ks::ui::FlatButtonAppearance::Solid);
        // cancelButton：默认按钮兼 Esc 按钮，误按回车不会删除。
        QPushButton* cancelButton = promptBox->addButton(QMessageBox::Cancel);
        cancelButton->setToolTip(ks::i18n::sourceText(QStringLiteral("取消删除，注册表保持不变")));
        promptBox->setDefaultButton(cancelButton);
        promptBox->setEscapeButton(cancelButton);
        promptBox->exec();
        if (promptBox.isNull())
        {
            return false;
        }

        // deleteAnyway：用户是否明确选择了不备份仍然删除。
        const bool deleteAnyway = promptBox->clickedButton() == deleteAnywayButton;
        promptBox->deleteLater();
        return deleteAnyway;
    }
}

void ContextMenuCleanerTab::deleteSelectedEntries(const MenuArea area)
{
    // alive：确认框是模态的，期间页面可能被关闭；返回后先检查它再访问成员。
    const QPointer<ContextMenuCleanerTab> alive(this);
    settleShellTransaction();
    if (!alive || shellBusy())
    {
        return;
    }
    AreaWidgets* areaWidgets = widgetsForArea(area);
    if (areaWidgets == nullptr || areaWidgets->tableBuilding)
    {
        return;
    }

    // selectedIndexes：表格里选中的行对应的 entries 下标，已去重并排除筛选隐藏的行。
    const QVector<int> selectedIndexes = selectedEntryIndexes(area);
    if (selectedIndexes.isEmpty())
    {
        QMessageBox::information(this, QStringLiteral("Shell 关联管理"), QStringLiteral("请先选择需要删除的注册表项目。"));
        return;
    }

    // targetPaths：确认框里列出的目标路径文本，与 targets 一一对应。
    QStringList targetPaths;
    // targets：确认前冻结的删除目标快照，后台事务只使用这份值，不再读表格。
    QVector<ContextMenuEntry> targets;
    // backupScopes：本次目标在备份文件里的范围，作为额外范围交给整份导出，保证目标一定写进备份。
    QVector<shell_transaction::Key> backupScopes;
    // machineScopeTargetCount：目标里位于 HKLM 的数量，大于 0 时确认框追加影响所有用户的警告。
    int machineScopeTargetCount = 0;
    for (const int entryIndex : selectedIndexes)
    {
        if (entryIndex < 0 || entryIndex >= areaWidgets->entries.size())
        {
            continue;
        }
        const ContextMenuEntry& entry = areaWidgets->entries.at(entryIndex);
        if (!entry.canDelete)
        {
            continue;
        }
        // 删除值时备份它所在的整个键，删除子树时备份子树本身。
        targets.push_back(entry);
        backupScopes.push_back(shell_transaction::Key{
            backupRootName(entry.rootKey),
            entry.viewFlag,
            entry.subKeyPath });
        if (entry.rootKey == HKEY_LOCAL_MACHINE)
        {
            ++machineScopeTargetCount;
        }
        targetPaths.push_back(registryTargetPathText(
            entry.rootLabel,
            entry.subKeyPath,
            entry.deleteKind == DeleteKind::RegistryValue,
            entry.valueName));
    }
    if (targets.isEmpty())
    {
        QMessageBox::information(
            this,
            QStringLiteral("Shell 关联管理"),
            QStringLiteral("选中项属于受保护的系统注册，当前页面不允许删除。"));
        return;
    }

    // 确认框正文：按“删什么 → 先备份 → 怎么还原 → 何时生效 → HKLM 风险 → 目标清单”排列。
    // 每段单独取译文再拼接，拼好的整段不再经过整体翻译。
    // confirmationLines：正文前四段，各占一行。
    QStringList confirmationLines;
    confirmationLines.push_back(area == MenuArea::UrlBinding
        ? ks::i18n::sourceText(QStringLiteral("将删除 %1 个 URL 绑定注册表子树。")).arg(targetPaths.size())
        : ks::i18n::sourceText(QStringLiteral("将删除 %1 个注册表子树或值。")).arg(targetPaths.size()));
    confirmationLines.push_back(ks::i18n::sourceText(QStringLiteral(
        "删除前会先把七类 Shell 关联整份备份成文件，存放在程序所在目录的 ContextMenuBackups 文件夹（该目录不能写入时改存到本机应用数据目录）；备份没有完成时会先询问，不会直接删除。")));
    confirmationLines.push_back(area == MenuArea::UrlBinding
        ? ks::i18n::sourceText(QStringLiteral("删除后可点页面上方的“恢复备份”选择这份文件还原，URL 绑定也可以用“恢复上次删除”直接还原。"))
        : ks::i18n::sourceText(QStringLiteral("删除后可点页面上方的“恢复备份”选择这份文件还原。")));
    confirmationLines.push_back(ks::i18n::sourceText(QStringLiteral("更改通常要重启 Explorer 或相关程序才会完全生效。")));

    // confirmationText：完整正文；HKLM 警告自带开头的空行，目标清单最多列 8 条。
    QString confirmationText = confirmationLines.join(QLatin1Char('\n'));
    if (machineScopeTargetCount > 0)
    {
        confirmationText += ks::i18n::sourceText(QStringLiteral("\n\n高风险警告：其中 %1 项位于 HKLM，修改会影响所有用户，错误删除可能使协议、应用入口或系统功能失效。KSword 不限制此操作，但只应在确认目标属于第三方软件时继续；恢复 HKLM 备份需要管理员权限。"))
            .arg(machineScopeTargetCount);
    }
    confirmationText += QStringLiteral("\n\n");
    confirmationText += targetPaths.mid(0, 8).join(QLatin1Char('\n'));
    if (targetPaths.size() > 8)
    {
        confirmationText += ks::i18n::sourceText(QStringLiteral("\n... 另有 %1 项"))
            .arg(targetPaths.size() - 8);
    }

    // 预留页面级操作位：确认框打开期间不允许再发起备份、恢复、测量或另一次删除。
    if (!beginShellAction())
    {
        return;
    }
    // confirmBox：删除确认框；堆上创建并用 QPointer 观察，页面在模态期间被关闭时随父控件销毁也不会悬空。
    QPointer<QMessageBox> confirmBox = new QMessageBox(this);
    confirmBox->setIcon(QMessageBox::Warning);
    confirmBox->setWindowTitle(ks::i18n::sourceText(QStringLiteral("确认删除注册表项目")));
    confirmBox->setText(confirmationText);
    // confirmDeleteButton：唯一会执行删除的按钮，文字写明“先备份再删除”。
    QPushButton* confirmDeleteButton = confirmBox->addButton(
        ks::i18n::sourceText(QStringLiteral("备份并删除")),
        QMessageBox::DestructiveRole);
    confirmDeleteButton->setToolTip(ks::i18n::sourceText(QStringLiteral("先整份备份七类设置，备份完成后删除选中项")));
    // cancelButton：默认按钮兼 Esc 按钮，误按回车不会删除。
    QPushButton* cancelButton = confirmBox->addButton(QMessageBox::Cancel);
    cancelButton->setToolTip(ks::i18n::sourceText(QStringLiteral("取消删除，注册表保持不变")));
    confirmBox->setDefaultButton(cancelButton);
    confirmBox->setEscapeButton(cancelButton);
    confirmBox->exec();
    if (!alive)
    {
        return;
    }
    if (confirmBox.isNull())
    {
        endShellAction();
        return;
    }
    // confirmed：用户是否点了“备份并删除”；关闭窗口、按 Esc 或点取消都算取消。
    const bool confirmed = confirmBox->clickedButton() == confirmDeleteButton;
    confirmBox->deleteLater();
    if (!confirmed)
    {
        endShellAction();
        return;
    }

    // 第一次提交：先导出备份文件再删除；导出失败时由收尾回调询问是否不备份仍然删除。
    runDeleteTransaction(area, targets, backupScopes, false);
}

void ContextMenuCleanerTab::runDeleteTransaction(
    const MenuArea area,
    const QVector<ContextMenuEntry>& targets,
    const QVector<shell_transaction::Key>& backupScopes,
    const bool skipFileBackup)
{
    // 后台事务：先导出备份文件（用户已选择不备份时跳过），URL 绑定页再建“恢复上次删除”备份，最后逐条删除。
    // stageText：页面进度行的阶段文字，跳过备份文件时只写“删除”。
    const QString stageText = skipFileBackup
        ? QStringLiteral("正在删除注册表项目")
        : QStringLiteral("正在备份并删除注册表项目");
    submitShellTransaction(stageText, [targets, backupScopes, area, skipFileBackup]() {
        ShellTransactionResult result;
        // 第一步：与测量耗时前的自动备份调用同一个导出函数，本次目标作为额外范围一并导出；失败即返回，注册表不动。
        if (!skipFileBackup
            && !exportContextMenuBackupToFile(&result.path, &result.error, nullptr,
                QStringLiteral("-before-delete"), backupScopes))
        {
            result.stage = ShellTransactionStage::BackupFailed;
            return result;
        }
        // 第二步：URL 绑定页始终保留注册表内的最近一次删除备份，供“恢复上次删除”使用；失败就不删除。
        if (area == MenuArea::UrlBinding && !createUrlBindingBackup(targets, &result.error))
        {
            result.stage = ShellTransactionStage::BackupFailed;
            return result;
        }

        // 第三步：备份已完成（或用户已选择不备份文件），逐条删除并记录每条的结果。
        result.stage = ShellTransactionStage::Completed;
        for (const ContextMenuEntry& entry : targets)
        {
            // errorText：单条删除失败的原因；path：该条目标的完整路径文本，用于失败清单和日志。
            QString errorText;
            const QString path = registryTargetPathText(entry.rootLabel, entry.subKeyPath,
                entry.deleteKind == DeleteKind::RegistryValue, entry.valueName);
            // ok：执行时再做一次安全校验，通过后才真正删除。
            bool ok = entry.canDelete;
            if (area == MenuArea::UrlBinding)
            {
                ok = ok && isUrlBindingDeletionAllowed(entry);
            }
            if (ok)
            {
                ok = entry.deleteKind == DeleteKind::RegistryValue
                    ? deleteRegistryValueWithView(entry.rootKey, entry.subKeyPath, entry.valueName,
                        entry.viewFlag, entry.cleanupOpenWithMru, &errorText)
                    : deleteRegistryTreeWithView(entry.rootKey, entry.subKeyPath, entry.viewFlag, &errorText);
            }
            else
            {
                errorText = QStringLiteral("执行时安全校验拒绝删除");
            }

            // 记录结果：成功计数，失败进清单；每条都写日志，便于按路径追查。
            kLogEvent event;
            if (ok)
            {
                ++result.count;
                warn << event << "[ContextMenuCleanerTab] 删除 Shell 关联注册表项目成功, path="
                    << path.toStdString() << eol;
            }
            else
            {
                result.failures.push_back(QStringLiteral("%1：%2").arg(path, errorText));
                err << event << "[ContextMenuCleanerTab] 删除 Shell 关联注册表项目失败, path="
                    << path.toStdString() << ", error=" << errorText.toStdString() << eol;
            }
        }
        result.ok = result.failures.isEmpty();
        return result;
    }, [this, area, targets, backupScopes, skipFileBackup](const ShellTransactionResult& result) {
        // pageAlive：询问框和提权提示都是模态的，期间页面可能被关闭，之后的访问先检查它。
        const QPointer<ContextMenuCleanerTab> pageAlive(this);
        // includeUrlRestoreHint：URL 绑定页额外有“恢复上次删除”，提示里一并说明。
        const bool includeUrlRestoreHint = area == MenuArea::UrlBinding;
        if (result.stage == ShellTransactionStage::BackupFailed)
        {
            // 备份文件没有导出（只会发生在第一次提交）：说明原因，让用户选择不备份仍然删除或取消。
            if (!skipFileBackup && result.path.isEmpty())
            {
                if (!beginShellAction())
                {
                    return;
                }
                // deleteAnyway：用户是否选择了“不备份仍然删除”。
                const bool deleteAnyway = confirmDeleteWithoutBackup(this, includeUrlRestoreHint, result.error);
                if (!pageAlive)
                {
                    return;
                }
                if (!deleteAnyway)
                {
                    endShellAction();
                    return;
                }
                // 第二次提交：跳过备份文件，按原来的方式删除；URL 绑定页的“恢复上次删除”备份照常建立。
                runDeleteTransaction(area, targets, backupScopes, true);
                return;
            }

            // 其余情况是 URL 绑定页的“恢复上次删除”备份没有建立：与原逻辑一致，不删除。
            QMessageBox::critical(this, ks::i18n::sourceText(QStringLiteral("URL 绑定备份失败")),
                ks::i18n::sourceText(QStringLiteral("“恢复上次删除”需要的备份没有建立，已取消删除，注册表没有改动。\n\n原因：%1"))
                    .arg(result.error));
            return;
        }
        refreshArea(area);

        // receiptText：备份位置与还原方法；用户选择不备份时改为说明没有备份文件。
        const QString receiptText = skipFileBackup
            ? withoutBackupReceiptText(includeUrlRestoreHint)
            : deleteBackupReceiptText(result.path, includeUrlRestoreHint);
        if (result.stage != ShellTransactionStage::Completed)
        {
            // stageMessage：事务没有确认完成时的说明；事务已执行过时附上备份情况。
            QString stageMessage = result.stage == ShellTransactionStage::NotAccepted
                ? ks::i18n::sourceText(QStringLiteral("事务未被接受，未执行注册表修改。"))
                : ks::i18n::sourceText(QStringLiteral("后台事务未返回可确认的完成状态；可能已部分执行。请刷新后核对实际注册表：%1"))
                    .arg(result.error);
            if (result.stage != ShellTransactionStage::NotAccepted && !receiptText.isEmpty())
            {
                stageMessage += QStringLiteral("\n\n") + receiptText;
            }
            QMessageBox::warning(this, ks::i18n::sourceText(QStringLiteral("Shell 关联管理")), stageMessage);
            return;
        }

        // 全部成功：说明删除数量与备份情况。
        if (result.failures.isEmpty())
        {
            QString summaryText = ks::i18n::sourceText(
                QStringLiteral("已删除 %1 项。建议重启 Explorer 或相关程序后确认变化。")).arg(result.count);
            summaryText += QStringLiteral("\n\n") + receiptText;
            QMessageBox::information(this, ks::i18n::sourceText(QStringLiteral("Shell 关联管理")), summaryText);
            return;
        }

        // 部分失败：先交给统一的权限提示；它没有处理时再列出失败清单与备份情况。
        const bool handled = ks::ui::promptForPrivilegeFailure(this,
            QStringLiteral("清理 Shell 关联注册表项目"), result.failures.first());
        if (!pageAlive)
        {
            return;
        }
        if (!handled)
        {
            QString failureText = ks::i18n::sourceText(QStringLiteral("成功删除 %1 项，失败 %2 项：\n\n%3"))
                .arg(QString::number(result.count),
                    QString::number(result.failures.size()),
                    result.failures.join(QLatin1Char('\n')));
            failureText += QStringLiteral("\n\n") + receiptText;
            QMessageBox::warning(this, ks::i18n::sourceText(QStringLiteral("Shell 关联管理")), failureText);
        }
    });
}

} // namespace ks::misc
