// ============================================================
// UI/PersistenceManagerPage.Actions.cpp
// 作用：持久化内容管理页的动作：选中行、选中说明与按钮状态、可用性计算、删除、退出时删除、
//       打开位置、复制、原页面、右键菜单与删除回执。
// 约定：
// - State 定义在 PersistenceManagerPageState.h；选中说明与按钮直接读写 State，其余动作只用访问器；
// - 动作一律按“全部所选”计算，不看首行；目标在请求时冻结为值；
// - 删除与登记退出时删除都先确认，确认框依次写目标、后果、能否撤销，确认按钮写动作本身；
// - 确认框用无记忆版 confirmDestructiveAction，不提供“不再弹出”，不写任何设置。
// ============================================================

#include "PersistenceManagerPage.h"
#include "PersistenceManagerPageState.h"

#include "AsyncOperation.h"
#include "MainWindowNavigation.h"
#include "PersistenceManagerText.h"
#include "VisibleTableWidget.h"
#include "../Framework.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../Internationalization/LanguageManager.h"
#include "../ksword/persist/persist_catalog.h"
#include "../ksword/persist/persist_exit_queue.h"
#include "../ksword/persist/persist_remove.h"
#include "../ksword/persist/persist_scan.h"
#include "../ksword/process/process.h"
#include "../theme.h"

#include <QAction>
#include <QClipboard>
#include <QDialog>
#include <QGuiApplication>
#include <QIcon>
#include <QItemSelectionModel>
#include <QLabel>
#include <QLatin1Char>
#include <QMenu>
#include <QModelIndex>
#include <QPoint>
#include <QPointer>
#include <QPushButton>
#include <QStringList>
#include <QTableWidgetItem>

#include <algorithm>
#include <exception>
#include <string>
#include <utility>
#include <vector>

namespace ks::ui
{
    // 列号、数据角色与共用小工具定义在 PersistenceManagerPageState.h。
    using namespace persistence_page;

    namespace
    {
        // kListedTargetLimit：确认框正文最多列出的目标数，其余写“等 %1 项”并放进详细信息。
        constexpr std::size_t kListedTargetLimit = 8;
        // kListedSkipLimit：确认框“本次不处理”最多列出的项数。
        constexpr std::size_t kListedSkipLimit = 3;
        // kListedFailureLimit：删除回执最多列出的失败项数。
        constexpr std::size_t kListedFailureLimit = 3;

        // RemoveJob：一次删除事务的值请求；worker 线程只读它。
        struct RemoveJob
        {
            std::vector<ks::persist::RemoveTarget> targets;  // targets：冻结的删除目标（MakeRemoveTarget 生成）。
            ks::persist::RemoveOptions options;              // options：删除环境（父窗口、主程序目录、权限、PID）。
        };

        // isLocatableUnit 作用：判断一种单元能否“打开所在位置”（文件、目录、注册表、服务）。
        bool isLocatableUnit(const ks::persist::UnitKind unit)
        {
            switch (unit)
            {
            case ks::persist::UnitKind::File:
            case ks::persist::UnitKind::Directory:
            case ks::persist::UnitKind::FileSet:
            case ks::persist::UnitKind::RegistryKey:
            case ks::persist::UnitKind::RegistryValue:
            case ks::persist::UnitKind::Service:
                return true;
            case ks::persist::UnitKind::Certificate:
            case ks::persist::UnitKind::EtwSession:
            case ks::persist::UnitKind::ScheduledTask:
            case ks::persist::UnitKind::FirewallRule:
            case ks::persist::UnitKind::SystemValue:
            default:
                return false;
            }
        }

        // rowExistsNow 作用：判断一行按本次检查是否确实存在（有具体位置且不是未发现/无法检查）。
        bool rowExistsNow(const ks::persist::ScanRow& row)
        {
            return !row.items.empty()
                && row.state != ks::persist::RowState::NotFound
                && row.state != ks::persist::RowState::CannotCheck;
        }

        // hideHostDialog 作用：页面放在独立管理窗里时隐藏该窗口，让主窗口里跳转到的页面不被盖住。
        // 调用方式：注册表、服务跳转请求发出后调用。传入：page 为本页。无返回值。
        // 管理窗挂在主窗口下，总在主窗口之上；关闭只隐藏，检查结果保留，从工具菜单再次打开即可回来。
        // 页面直接嵌在主窗口里时顶层窗口不是对话框，不做任何事。
        void hideHostDialog(QWidget* page)
        {
            // host：页面所在的顶层窗口，是对话框时才隐藏。
            QDialog* const host = page != nullptr ? qobject_cast<QDialog*>(page->window()) : nullptr;
            if (host != nullptr)
            {
                host->hide();
            }
        }

        // isInExitQueue 作用：判断一行是否已登记退出时删除。
        bool isInExitQueue(const ks::persist::ScanRow& row)
        {
            return ks::persist::ExitQueue::instance().contains(ks::persist::MakeRowKey(row.entryId, row.instanceKey));
        }

        // targetLine 作用：确认框目标清单的一行：“· 名称 — 位置 (动作)”；文件集附带文件数。
        // 传入：row 为目标行。传出：已翻译文字。
        QString targetLine(const ks::persist::ScanRow& row)
        {
            // location：显示位置；文件集由多个文件组成时附上文件数。
            QString location = QString::fromStdWString(row.location);
            if (row.unit == ks::persist::UnitKind::FileSet && row.items.size() > 1)
            {
                location = QStringLiteral("%1, %2").arg(location,
                    ks::i18n::sourceText(QStringLiteral("%1 个文件")).arg(static_cast<qulonglong>(row.items.size())));
            }
            return QStringLiteral("· %1 — %2 (%3)").arg(persistence_text::RowTitle(row), location,
                persistence_text::RemovalActionText(row));
        }

        // fullTargetList 作用：全部目标逐行列出，用于确认框“显示详细信息”。
        QString fullTargetList(const std::vector<ks::persist::ScanRow>& targets)
        {
            QStringList lines;
            for (const ks::persist::ScanRow& row : targets)
            {
                lines << targetLine(row);
            }
            return lines.join(QLatin1Char('\n'));
        }

        // buildTargetText 作用：确认框的目标段：目标清单（最多 8 项）+ 本次不处理的项与原因。
        // 传入：targets 为将处理的行；skipped 为所选中不处理的行；exitMode 为是否登记退出时删除。
        // 传出：已翻译的多行文字。
        QString buildTargetText(const std::vector<ks::persist::ScanRow>& targets,
            const std::vector<ks::persist::ScanRow>& skipped,
            const bool exitMode)
        {
            // lines：目标段各行。
            QStringList lines;
            lines << ks::i18n::sourceText(QStringLiteral("目标："));
            const std::size_t listed = std::min(targets.size(), kListedTargetLimit);
            for (std::size_t index = 0; index < listed; ++index)
            {
                lines << targetLine(targets[index]);
            }
            if (targets.size() > kListedTargetLimit)
            {
                lines << ks::i18n::sourceText(QStringLiteral("等 %1 项"))
                    .arg(static_cast<qulonglong>(targets.size() - kListedTargetLimit));
            }
            // 本次不处理：最多列 3 项，每项写名称与原因。
            if (!skipped.empty())
            {
                QStringList names;
                const std::size_t skipListed = std::min(skipped.size(), kListedSkipLimit);
                for (std::size_t index = 0; index < skipListed; ++index)
                {
                    const ks::persist::ScanRow& row = skipped[index];
                    const QString reason = exitMode
                        ? persistence_text::ExitSkipReasonText(row)
                        : persistence_text::SkipReasonText(row);
                    names << QStringLiteral("%1 (%2)").arg(persistence_text::RowTitle(row), reason);
                }
                if (skipped.size() > kListedSkipLimit)
                {
                    names << ks::i18n::sourceText(QStringLiteral("等 %1 项"))
                        .arg(static_cast<qulonglong>(skipped.size() - kListedSkipLimit));
                }
                lines << QString();
                lines << ks::i18n::sourceText(QStringLiteral("另有 %1 项本次不处理：%2"))
                    .arg(static_cast<qulonglong>(skipped.size())).arg(names.join(QStringLiteral(", ")));
            }
            return lines.join(QLatin1Char('\n'));
        }

        // buildRiskText 作用：确认框的后果段：能否撤销（含停止的 ETW 会话）、Windows 二次确认、唯一副本、首次使用。
        // 传入：targets 为将处理的行；exitMode 为是否登记退出时删除。传出：已翻译的多行文字。
        QString buildRiskText(const std::vector<ks::persist::ScanRow>& targets, const bool exitMode)
        {
            // 按目标汇总后果类别。
            bool hasFiles = false;        // hasFiles：含移到回收站的文件或目录。
            bool hasIrreversible = false; // hasIrreversible：含注册表、服务或证书（删除后不能撤销）。
            bool hasTrustedRoot = false;  // hasTrustedRoot：含受信任的根证书（Windows 会再确认）。
            bool hasFirstRun = false;     // hasFirstRun：含首次使用标记。
            bool hasSessions = false;     // hasSessions：含要停止的遗留 ETW 会话（停止后不能恢复）。
            bool hasCloseFirst = false;   // hasCloseFirst：含外部程序占用、需先关闭程序的行（退出时占用程序仍在运行则跳过）。
            QStringList uniqueTitles;     // uniqueTitles：唯一副本的条目名称。
            for (const ks::persist::ScanRow& row : targets)
            {
                switch (row.removal)
                {
                case ks::persist::Removal::Recycle:
                    hasFiles = true;
                    break;
                case ks::persist::Removal::DeleteKey:
                case ks::persist::Removal::DeleteValues:
                case ks::persist::Removal::DeleteStoppedService:
                case ks::persist::Removal::DeleteCertificate:
                    hasIrreversible = true;
                    break;
                case ks::persist::Removal::StopSession:
                    hasSessions = true;
                    break;
                case ks::persist::Removal::None:
                default:
                    break;
                }
                if ((row.rowFlags & ks::persist::row_flag::TrustedRootStore) != 0u)
                {
                    hasTrustedRoot = true;
                }
                const std::uint32_t flags = row.entry != nullptr ? row.entry->flags : 0u;
                if ((flags & ks::persist::flag::UniqueData) != 0u)
                {
                    uniqueTitles << persistence_text::RowTitle(row);
                }
                if ((flags & ks::persist::flag::FirstRunMarker) != 0u)
                {
                    hasFirstRun = true;
                }
                if (row.handling == ks::persist::Handling::CloseAppFirst)
                {
                    hasCloseFirst = true;
                }
            }

            // lines：后果段各行，退出时删除先写执行时机。
            QStringList lines;
            if (exitMode)
            {
                lines << ks::i18n::sourceText(QStringLiteral("退出前可在此页取消。崩溃、强制结束、注销或关机时不会执行；其他 KSword 实例仍在运行时也会跳过。下次打开此页仍会看到它们。"));
            }
            if (exitMode && hasCloseFirst)
            {
                lines << ks::i18n::sourceText(QStringLiteral("退出时若占用程序仍在运行，这些项会被跳过。"));
            }
            if (hasFiles)
            {
                // 以其他账户（如 SYSTEM）运行时文件进该账户的回收站，说明随之改写。
                lines << persistence_text::RecycleRestoreText();
            }
            if (hasIrreversible)
            {
                lines << ks::i18n::sourceText(QStringLiteral("注册表项、服务和证书删除后不能撤销。"));
            }
            if (hasSessions)
            {
                lines << ks::i18n::sourceText(QStringLiteral("停止的 ETW 会话不能恢复，需要时 KSword 会重新创建。"));
            }
            if (hasTrustedRoot)
            {
                lines << ks::i18n::sourceText(QStringLiteral("删除受信任的根证书时，Windows 会再确认一次。"));
            }
            if (!uniqueTitles.isEmpty())
            {
                lines << ks::i18n::sourceText(QStringLiteral("%1 是唯一副本，删除后无法恢复。")).arg(uniqueTitles.join(QStringLiteral(", ")));
            }
            if (hasFirstRun)
            {
                lines << ks::i18n::sourceText(QStringLiteral("与停靠布局、侧栏状态一起删除时，下次启动按首次使用处理，并显示新手引导。"));
            }
            return lines.join(QLatin1Char('\n'));
        }

        // outcomeTitle 作用：删除回执对应条目的名称（按清单 ID 查定义，找不到时用 ID）。
        QString outcomeTitle(const ks::persist::RemoveOutcome& outcome)
        {
            const ks::persist::EntryDef* entry = ks::persist::FindEntry(outcome.entryId);
            return entry != nullptr ? persistence_text::EntryTitle(*entry) : QString::fromStdString(outcome.entryId);
        }

        // removeSummaryText 作用：按删除回执生成状态行文字（全部删除数、移到回收站数、部分删除项、未删除项与原因）。
        // 调用方式：作为状态行生成函数的主体，语言切换时重新调用。传入：outcomes 为回执。传出：已翻译文字。
        // 部分删除的目标单独成段并写出已删除的位置数，不与全部删除、未删除的目标混在一起计数。
        QString removeSummaryText(const std::vector<ks::persist::RemoveOutcome>& outcomes)
        {
            // removedTargets / recycledTargets：全部删除的目标数与其中移到回收站的目标数。
            qulonglong removedTargets = 0;
            qulonglong recycledTargets = 0;
            // partials：部分删除项“名称: 已删除 X / Y 个位置 · 原因”；partialTargets：部分删除的目标数。
            QStringList partials;
            qulonglong partialTargets = 0;
            // failures：未删除项“名称: 原因”；failedTargets：一处都没删除的目标数。
            QStringList failures;
            qulonglong failedTargets = 0;
            for (const ks::persist::RemoveOutcome& outcome : outcomes)
            {
                if (outcome.status == ks::persist::RemoveStatus::Removed)
                {
                    ++removedTargets;
                    if (outcome.recycledItems > 0u)
                    {
                        ++recycledTargets;
                    }
                    continue;
                }
                if (outcome.status == ks::persist::RemoveStatus::PartlyRemoved)
                {
                    ++partialTargets;
                    if (static_cast<std::size_t>(partials.size()) < kListedFailureLimit)
                    {
                        // totalItems：这一项的位置总数（已删除 + 失败或跳过）；reason：剩余位置的首要原因。
                        const qulonglong totalItems = static_cast<qulonglong>(outcome.removedItems)
                            + static_cast<qulonglong>(outcome.failedItems);
                        const QString reason = persistence_text::FailureReasonText(outcome);
                        QString partText = ks::i18n::sourceText(QStringLiteral("已删除 %1 / %2 个位置"))
                            .arg(static_cast<qulonglong>(outcome.removedItems)).arg(totalItems);
                        if (!reason.isEmpty())
                        {
                            partText += QStringLiteral(" · ") + reason;
                        }
                        partials << QStringLiteral("%1: %2").arg(outcomeTitle(outcome), partText);
                    }
                    continue;
                }
                ++failedTargets;
                if (static_cast<std::size_t>(failures.size()) < kListedFailureLimit)
                {
                    failures << QStringLiteral("%1: %2").arg(outcomeTitle(outcome), persistence_text::FailureReasonText(outcome));
                }
            }
            // text：先写全部删除的，再写部分删除的，最后写未删除的项与原因。
            QString text = ks::i18n::sourceText(QStringLiteral("已删除 %1 项（%2 项移到回收站）")).arg(removedTargets).arg(recycledTargets);
            if (partialTargets > 0)
            {
                if (partialTargets > static_cast<qulonglong>(partials.size()))
                {
                    partials << ks::i18n::sourceText(QStringLiteral("等 %1 项"))
                        .arg(partialTargets - static_cast<qulonglong>(partials.size()));
                }
                text += QStringLiteral(" · ")
                    + ks::i18n::sourceText(QStringLiteral("部分删除 %1 项：%2")).arg(partialTargets).arg(partials.join(QStringLiteral(", ")));
            }
            if (failedTargets > 0)
            {
                if (failedTargets > static_cast<qulonglong>(failures.size()))
                {
                    failures << ks::i18n::sourceText(QStringLiteral("等 %1 项"))
                        .arg(failedTargets - static_cast<qulonglong>(failures.size()));
                }
                text += QStringLiteral(" · ")
                    + ks::i18n::sourceText(QStringLiteral("%1 项未删除：%2")).arg(failedTargets).arg(failures.join(QStringLiteral(", ")));
            }
            return text;
        }
    }

    // refreshSelection：见头文件。按全部所选计算，不看首行；禁用的按钮在悬停里写出依赖。
    void PersistenceManagerPage::refreshSelection()
    {
        const std::vector<ks::persist::ScanRow> rows = selectedRows();
        const ActionAvailability availability = computeAvailability(rows);
        const bool single = availability.selectedCount == 1;
        const ks::persist::ScanRow* first = rows.empty() ? nullptr : &rows.front();

        // 选中说明：未选、单选（四行）、多选（汇总）三种写法。
        QString whenText;   // whenText：单选时的“写入时机”行。
        QString afterText;  // afterText：单选时的“删除后”行。
        QString noteText;   // noteText：单选时的“说明”行，没有内容时隐藏。
        if (availability.selectedCount == 0)
        {
            m->selectionTitle->setText(ks::i18n::sourceText(QStringLiteral("选择内容后可删除、登记退出时删除或打开所在位置。")));
        }
        else if (single && first != nullptr)
        {
            m->selectionTitle->setText(persistence_text::RowTitle(*first) + QStringLiteral(" · ") + QString::fromStdWString(first->location));
            if (first->entry != nullptr)
            {
                whenText = ks::i18n::sourceText(QStringLiteral("写入时机：%1")).arg(persistence_text::EntryWhenText(*first->entry));
                afterText = ks::i18n::sourceText(QStringLiteral("删除后：%1")).arg(persistence_text::EntryAfterText(*first->entry));
            }
            const QString note = persistence_text::RowNoteText(*first);
            if (!note.isEmpty())
            {
                noteText = ks::i18n::sourceText(QStringLiteral("说明：%1")).arg(note);
            }
        }
        else
        {
            m->selectionTitle->setText(ks::i18n::sourceText(QStringLiteral("已选 %1 项：可删除 %2 项，退出时删除 %3 项，暂不能处理 %4 项"))
                .arg(availability.selectedCount).arg(availability.deletableCount)
                .arg(availability.exitEligibleCount).arg(availability.blockedCount));
        }
        m->selectionWhen->setText(whenText);
        m->selectionWhen->setVisible(!whenText.isEmpty());
        m->selectionAfter->setText(afterText);
        m->selectionAfter->setVisible(!afterText.isEmpty());
        m->selectionNote->setText(noteText);
        m->selectionNote->setVisible(!noteText.isEmpty());

        // 通用的禁用原因。
        const QString needSelection = ks::i18n::sourceText(QStringLiteral("选择内容后可用"));
        const QString needSingle = ks::i18n::sourceText(QStringLiteral("恰好选择一项后可用"));
        const QString removing = ks::i18n::sourceText(QStringLiteral("删除进行中，完成后自动重新检查"));

        // 删除：可用时说明动作，禁用时写出依赖；单选时直接给出该行的原因。
        m->deleteButton->setEnabled(availability.canDelete);
        QString deleteTip = ks::i18n::sourceText(QStringLiteral("删除所选中现在能处理的项，先确认再执行"));
        if (!availability.canDelete)
        {
            if (m->removeRunning)
            {
                deleteTip = removing;
            }
            else if (availability.selectedCount == 0)
            {
                deleteTip = needSelection;
            }
            else if (single && first != nullptr)
            {
                // 单选：可删除却不能立即删除时写跳过原因，其余写处理方式的说明。
                deleteTip = first->handling == ks::persist::Handling::Deletable
                    ? persistence_text::SkipReasonText(*first)
                    : persistence_text::HandlingToolTip(*first);
                if (deleteTip.isEmpty())
                {
                    deleteTip = persistence_text::SkipReasonText(*first);
                }
            }
            else
            {
                deleteTip = ks::i18n::sourceText(QStringLiteral("所选项现在都不能立即删除"));
            }
        }
        m->deleteButton->setToolTip(deleteTip);

        // 退出时删除 / 取消退出时删除：可登记行已全部在队列时按钮变成取消。
        m->exitButton->setText(availability.exitToggleCancels
            ? ks::i18n::sourceText(QStringLiteral("取消退出时删除"))
            : ks::i18n::sourceText(QStringLiteral("退出时删除")));
        m->exitButton->setEnabled(availability.canToggleExit);
        QString exitTip = availability.exitToggleCancels
            ? ks::i18n::sourceText(QStringLiteral("所选项退出时不再删除"))
            : ks::i18n::sourceText(QStringLiteral("KSword 退出后删除所选项，退出前可取消"));
        if (!availability.canToggleExit)
        {
            if (isRescueInstance())
            {
                exitTip = ks::i18n::sourceText(QStringLiteral("救援实例不能登记退出时删除"));
            }
            else if (m->removeRunning)
            {
                exitTip = removing;
            }
            else if (availability.selectedCount == 0)
            {
                exitTip = needSelection;
            }
            else if (single && first != nullptr)
            {
                exitTip = persistence_text::ExitSkipReasonText(*first);
            }
            else
            {
                exitTip = ks::i18n::sourceText(QStringLiteral("所选项都不能登记退出时删除"));
            }
        }
        m->exitButton->setToolTip(exitTip);

        // 打开所在位置：恰好一项、确实存在、单元可定位。
        m->openLocationButton->setEnabled(availability.canOpenLocation);
        QString openTip = ks::i18n::sourceText(QStringLiteral("在资源管理器或 KSword 对应页面定位此项"));
        if (!availability.canOpenLocation)
        {
            if (!single || first == nullptr)
            {
                openTip = needSingle;
            }
            else if (first->items.empty() || isMissingState(first->state))
            {
                openTip = ks::i18n::sourceText(QStringLiteral("此项目前不存在"));
            }
            else
            {
                openTip = ks::i18n::sourceText(QStringLiteral("此项没有可打开的位置"));
            }
        }
        m->openLocationButton->setToolTip(openTip);

        // 复制位置（纯图标）。
        m->copyButton->setEnabled(availability.canCopyLocation);
        m->copyButton->setToolTip(availability.canCopyLocation
            ? ks::i18n::sourceText(QStringLiteral("复制完整路径或注册表键"))
            : needSelection);

        // 到原页面处理：恰好一项且处理方式为原页面处理。
        m->ownerButton->setEnabled(availability.canOpenOwner);
        QString ownerTip = ks::i18n::sourceText(QStringLiteral("打开负责此项的页面，在那里还原或删除"));
        if (!availability.canOpenOwner)
        {
            ownerTip = single ? ks::i18n::sourceText(QStringLiteral("此项不需要到原页面处理")) : needSingle;
        }
        m->ownerButton->setToolTip(ownerTip);
    }

    // selectedRows：见头文件。按表格行序返回可见选中行的副本。
    std::vector<ks::persist::ScanRow> PersistenceManagerPage::selectedRows() const
    {
        std::vector<ks::persist::ScanRow> rows;
        if (m->table == nullptr || m->table->selectionModel() == nullptr)
        {
            return rows;
        }
        // indexes：选中行（每行取第 0 列），按表格行号排序。
        QModelIndexList indexes = m->table->selectionModel()->selectedRows(0);
        std::sort(indexes.begin(), indexes.end(), [](const QModelIndex& left, const QModelIndex& right) {
            return left.row() < right.row();
        });
        rows.reserve(static_cast<std::size_t>(indexes.size()));
        for (const QModelIndex& index : indexes)
        {
            // 隐藏行（被筛选掉）不参与动作。
            const int tableRow = index.row();
            const QTableWidgetItem* nameItem = m->table->item(tableRow, kColumnName);
            if (nameItem == nullptr || m->table->isRowHidden(tableRow))
            {
                continue;
            }
            const int dataIndex = nameItem->data(kRoleDataIndex).toInt();
            if (dataIndex >= 0 && dataIndex < static_cast<int>(m->rows.size()))
            {
                rows.push_back(m->rows[static_cast<std::size_t>(dataIndex)]);
            }
        }
        return rows;
    }

    // computeAvailability：见头文件。逐行判断后汇总，按钮、右键菜单与选中说明共用。
    PersistenceManagerPage::ActionAvailability PersistenceManagerPage::computeAvailability(
        const std::vector<ks::persist::ScanRow>& rows) const
    {
        ActionAvailability availability;
        const bool rescue = isRescueInstance();
        const bool removing = isRemoveRunning();
        availability.selectedCount = static_cast<int>(rows.size());
        for (const ks::persist::ScanRow& row : rows)
        {
            // removable / exitEligible：这一行现在能否删除、能否登记退出时删除。
            const bool removable = ks::persist::IsRemovableNow(row);
            const bool exitEligible = ks::persist::IsExitQueueEligible(row, rescue);
            // queued：这一行是否已登记退出时删除；登记后已不存在或无法读取的行同样计入，保证能取消。
            const bool queued = isInExitQueue(row);
            if (removable)
            {
                ++availability.deletableCount;
            }
            if (queued)
            {
                ++availability.queuedCount;
            }
            if (exitEligible)
            {
                ++availability.exitEligibleCount;
                if (queued)
                {
                    ++availability.exitQueuedCount;
                }
            }
            if (!removable && !exitEligible)
            {
                ++availability.blockedCount;
            }
        }
        // 删除与退出时删除：删除事务在跑时都禁用。
        availability.canDelete = availability.deletableCount > 0 && !removing;
        // 所选可登记行已全部登记（包括只选了已登记但现在不能登记的行）时，按钮变成取消。
        availability.exitToggleCancels = availability.queuedCount > 0
            && availability.exitQueuedCount == availability.exitEligibleCount;
        availability.canToggleExit = (availability.exitEligibleCount > 0 || availability.exitToggleCancels)
            && !rescue && !removing;
        // 打开位置与原页面：恰好一项。
        if (rows.size() == 1)
        {
            const ks::persist::ScanRow& row = rows.front();
            availability.canOpenLocation = isLocatableUnit(row.unit) && rowExistsNow(row);
            availability.canOpenOwner = row.handling == ks::persist::Handling::OwnerPage
                && !row.ownerKey.empty()
                && static_cast<bool>(ownerNavigator());
        }
        availability.canCopyLocation = !rows.empty();
        return availability;
    }

    // deleteSelected：见头文件。
    void PersistenceManagerPage::deleteSelected()
    {
        if (isRemoveRunning())
        {
            return;
        }
        // 冻结选择：现在能删的进目标，其余列入“本次不处理”。
        const std::vector<ks::persist::ScanRow> rows = selectedRows();
        std::vector<ks::persist::ScanRow> targets;
        std::vector<ks::persist::ScanRow> skipped;
        for (const ks::persist::ScanRow& row : rows)
        {
            if (ks::persist::IsRemovableNow(row))
            {
                targets.push_back(row);
            }
            else
            {
                skipped.push_back(row);
            }
        }
        if (targets.empty())
        {
            return;
        }

        // 确认框：目标、后果、能否撤销；确认按钮写“删除 N 项”，默认按钮与 Esc 落在取消。
        const qulonglong targetCount = static_cast<qulonglong>(targets.size());
        DestructiveConfirmRequest request;
        request.windowTitle = ks::i18n::sourceText(QStringLiteral("删除持久化内容"));
        request.headline = ks::i18n::sourceText(QStringLiteral("即将删除 %1 项 KSword 写下的内容。")).arg(targetCount);
        request.actionTitle = ks::i18n::sourceText(QStringLiteral("删除 %1 项")).arg(targetCount);
        request.targetDescription = buildTargetText(targets, skipped, false);
        request.riskDescription = buildRiskText(targets, false);
        if (targets.size() > kListedTargetLimit)
        {
            request.detailedText = fullTargetList(targets);
        }
        const QPointer<PersistenceManagerPage> guard(this);
        const bool confirmed = confirmDestructiveAction(this, request);
        if (guard.isNull() || !confirmed || isRemoveRunning())
        {
            return;
        }

        // job：值请求；父窗口句柄让 Shell 的彻底删除警告有归属。
        RemoveJob job;
        job.targets.reserve(targets.size());
        for (const ks::persist::ScanRow& row : targets)
        {
            job.targets.push_back(ks::persist::MakeRemoveTarget(row));
        }
        job.options.owner = reinterpret_cast<HWND>(window()->winId());
        job.options.exeDir = exeDirectory();
        job.options.elevated = isElevated();
        job.options.exitPhase = false;
        job.options.selfPid = static_cast<std::uint32_t>(::GetCurrentProcessId());
        job.options.deadlineTick = 0;

        // removeEvent：本次删除的日志事件；提交、完成与失败三条日志共用它，按事件可追踪整次删除。
        kLogEvent removeEvent;

        // worker：后台删除（Remove 自备 COM 套间，从不抛异常）；apply 汇总回执并重新检查。
        const auto worker = [](const RemoveJob& value) {
            return ks::persist::Remove(value.targets, value.options);
        };
        const auto apply = [this, removeEvent](const std::vector<ks::persist::RemoveOutcome>& outcomes, std::uint64_t) -> bool {
            applyRemoveOutcomes(outcomes, removeEvent);
            return true;
        };
        const auto failure = [this, removeEvent](std::exception_ptr error) {
            // detail：异常说明；未知异常写“未知错误”。
            const QString detail = exceptionText(error);
            warn << removeEvent << QStringLiteral("[PersistenceManager] 删除未完成, detail=%1").arg(detail) << eol;
            setRemoveRunning(false);
            setStatusProducer([detail]() {
                const QString reason = detail.isEmpty() ? ks::i18n::sourceText(QStringLiteral("未知错误")) : detail;
                return ks::i18n::sourceText(QStringLiteral("删除未完成：%1")).arg(reason);
            });
            refresh();
        };

        setRemoveRunning(true);
        const std::uint64_t ticket = removeOperation()->submitTransaction<RemoveJob, std::vector<ks::persist::RemoveOutcome>>(
            std::move(job), worker, apply, failure);
        if (ticket == 0)
        {
            setRemoveRunning(false);
            setStatusProducer([]() { return ks::i18n::sourceText(QStringLiteral("删除未开始，请稍后重试")); });
            warn << removeEvent << QStringLiteral("[PersistenceManager] 删除未被接受, targets=%1").arg(targetCount) << eol;
            return;
        }
        setStatusProducer([]() { return ks::i18n::sourceText(QStringLiteral("删除进行中，完成后自动重新检查")); });
        info << removeEvent << QStringLiteral("[PersistenceManager] 删除已提交, targets=%1").arg(targetCount) << eol;
    }

    // toggleExitDeletion：见头文件。
    void PersistenceManagerPage::toggleExitDeletion()
    {
        if (isRemoveRunning())
        {
            return;
        }
        // 冻结选择：可登记的进目标，其余列入“本次不处理”；已登记的行身份另记，取消时不论现在能否登记都一并取消。
        const bool rescue = isRescueInstance();
        const std::vector<ks::persist::ScanRow> rows = selectedRows();
        std::vector<ks::persist::ScanRow> targets;
        std::vector<ks::persist::ScanRow> skipped;
        std::vector<std::wstring> queuedKeys;  // queuedKeys：所选行里已登记退出时删除的行身份（含已不存在的行）。
        for (const ks::persist::ScanRow& row : rows)
        {
            if (isInExitQueue(row))
            {
                queuedKeys.push_back(ks::persist::MakeRowKey(row.entryId, row.instanceKey));
            }
            if (ks::persist::IsExitQueueEligible(row, rescue))
            {
                targets.push_back(row);
            }
            else
            {
                skipped.push_back(row);
            }
        }

        // 可登记行已全部在队列中（含只选了已登记但现在不能登记的行）：取消登记，不需要确认（只是不再删除）。
        const bool allQueued = !queuedKeys.empty()
            && std::all_of(targets.begin(), targets.end(), [](const ks::persist::ScanRow& row) {
                return isInExitQueue(row);
            });
        kLogEvent exitQueueEvent;
        if (allQueued)
        {
            for (const std::wstring& key : queuedKeys)
            {
                ks::persist::ExitQueue::instance().remove(key);
            }
            const qulonglong canceledCount = static_cast<qulonglong>(queuedKeys.size());
            setStatusProducer([canceledCount]() {
                return ks::i18n::sourceText(QStringLiteral("已取消 %1 项的退出时删除")).arg(canceledCount);
            });
            info << exitQueueEvent << QStringLiteral("[PersistenceManager] 已取消退出时删除, count=%1").arg(canceledCount) << eol;
            refreshExitQueueMarks();
            refreshSummary();
            refreshSelection();
            return;
        }
        if (targets.empty())
        {
            return;
        }

        // 登记前确认：写清执行时机、崩溃不执行与能否撤销。
        const qulonglong targetCount = static_cast<qulonglong>(targets.size());
        DestructiveConfirmRequest request;
        request.windowTitle = ks::i18n::sourceText(QStringLiteral("退出时删除"));
        request.headline = ks::i18n::sourceText(QStringLiteral("KSword 退出时删除 %1 项。")).arg(targetCount);
        request.actionTitle = ks::i18n::sourceText(QStringLiteral("退出时删除"));
        request.targetDescription = buildTargetText(targets, skipped, true);
        request.riskDescription = buildRiskText(targets, true);
        if (targets.size() > kListedTargetLimit)
        {
            request.detailedText = fullTargetList(targets);
        }
        const QPointer<PersistenceManagerPage> guard(this);
        const bool confirmed = confirmDestructiveAction(this, request);
        if (guard.isNull() || !confirmed)
        {
            return;
        }

        // 登记：只做内存操作；同一行身份重复登记时替换为最新目标。
        for (const ks::persist::ScanRow& row : targets)
        {
            ks::persist::ExitQueue::instance().add(ks::persist::MakeRemoveTarget(row));
        }
        setStatusProducer([targetCount]() {
            return ks::i18n::sourceText(QStringLiteral("已登记 %1 项，KSword 退出时删除")).arg(targetCount);
        });
        info << exitQueueEvent << QStringLiteral("[PersistenceManager] 已登记退出时删除, count=%1").arg(targetCount) << eol;
        refreshExitQueueMarks();
        refreshSummary();
        refreshSelection();
    }

    // openSelectedLocation：见头文件。注册表与服务跳到 KSword 自己的页面，不启动 regedit。
    void PersistenceManagerPage::openSelectedLocation()
    {
        const std::vector<ks::persist::ScanRow> rows = selectedRows();
        if (rows.size() != 1 || !isLocatableUnit(rows.front().unit) || !rowExistsNow(rows.front()))
        {
            return;
        }
        const ks::persist::ScanRow& row = rows.front();
        // target：第一个具体位置（文件集取第一个文件，多个注册表键取第一个键）。
        const QString target = QString::fromStdWString(row.items.front());
        switch (row.unit)
        {
        case ks::persist::UnitKind::File:
        case ks::persist::UnitKind::Directory:
        case ks::persist::UnitKind::FileSet:
        {
            // error：资源管理器打开失败时的原始说明（英文、含接口名），只写日志，不进状态行。
            std::string error;
            if (!ks::process::OpenFolderByPath(target.toUtf8().toStdString(), &error))
            {
                kLogEvent openLocationEvent;
                warn << openLocationEvent
                    << QStringLiteral("[PersistenceManager] 打开所在位置失败, detail=%1").arg(QString::fromStdString(error))
                    << eol;
                // 状态行先写发生了什么，再写用户能做什么。
                setStatusProducer([]() {
                    return ks::i18n::sourceText(QStringLiteral("无法打开所在位置，可复制位置后手动打开"));
                });
            }
            break;
        }
        case ks::persist::UnitKind::RegistryKey:
        case ks::persist::UnitKind::RegistryValue:
            if (!RequestFocusRegistryPath(target))
            {
                setStatusProducer([]() { return ks::i18n::sourceText(QStringLiteral("无法跳转到对应页面")); });
                break;
            }
            // 跳转请求已发出：隐藏管理窗，避免它盖住主窗口里的注册表页。
            hideHostDialog(this);
            break;
        case ks::persist::UnitKind::Service:
            if (!RequestFocusServiceByName(target))
            {
                setStatusProducer([]() { return ks::i18n::sourceText(QStringLiteral("无法跳转到对应页面")); });
                break;
            }
            // 跳转请求已发出：隐藏管理窗，避免它盖住主窗口里的服务页。
            hideHostDialog(this);
            break;
        case ks::persist::UnitKind::Certificate:
        case ks::persist::UnitKind::EtwSession:
        case ks::persist::UnitKind::ScheduledTask:
        case ks::persist::UnitKind::FirewallRule:
        case ks::persist::UnitKind::SystemValue:
        default:
            break;
        }
    }

    // copySelectedLocations：见头文件。一行由多处组成时逐处复制。
    void PersistenceManagerPage::copySelectedLocations()
    {
        const std::vector<ks::persist::ScanRow> rows = selectedRows();
        if (rows.empty())
        {
            return;
        }
        // lines：每个位置一行。
        QStringList lines;
        for (const ks::persist::ScanRow& row : rows)
        {
            // 有具体位置时复制具体位置（文件集只有一个文件时显示位置是模式，复制仍给真实路径）；未发现时复制模板位置。
            if (!row.items.empty())
            {
                for (const std::wstring& item : row.items)
                {
                    lines << QString::fromStdWString(item);
                }
            }
            else
            {
                lines << QString::fromStdWString(row.location);
            }
        }
        QClipboard* clipboard = QGuiApplication::clipboard();
        if (clipboard == nullptr)
        {
            return;
        }
        clipboard->setText(lines.join(QLatin1Char('\n')));
        const qulonglong copiedCount = static_cast<qulonglong>(lines.size());
        setStatusProducer([copiedCount]() {
            return ks::i18n::sourceText(QStringLiteral("已复制 %1 个位置")).arg(copiedCount);
        });
    }

    // openSelectedOwner：见头文件。
    void PersistenceManagerPage::openSelectedOwner()
    {
        const std::vector<ks::persist::ScanRow> rows = selectedRows();
        if (rows.size() != 1)
        {
            return;
        }
        const ks::persist::ScanRow& row = rows.front();
        const PersistenceOwnerNavigator& navigator = ownerNavigator();
        if (row.handling != ks::persist::Handling::OwnerPage || row.ownerKey.empty() || !navigator)
        {
            return;
        }
        // ownerKey：先复制成值再调用，导航期间页面可能被隐藏。
        const QString ownerKey = QString::fromStdString(row.ownerKey);
        navigator(ownerKey);
    }

    // showContextMenu：见头文件。菜单内容与底栏相同，显式不透明样式；不绑定 Delete 键。
    void PersistenceManagerPage::showContextMenu(const QPoint& position)
    {
        const std::vector<ks::persist::ScanRow> rows = selectedRows();
        QWidget* viewport = listViewport();
        if (rows.empty() || viewport == nullptr)
        {
            return;
        }
        const ActionAvailability availability = computeAvailability(rows);

        QMenu menu(this);
        // 显式填充菜单背景与各状态文字色，避免浅色模式继承透明样式出现黑底黑字。
        menu.setStyleSheet(KswordTheme::ContextMenuStyle());
        QAction* deleteAction = menu.addAction(QIcon(QStringLiteral(":/Icon/log_clear.svg")),
            ks::i18n::sourceText(QStringLiteral("删除")));
        deleteAction->setEnabled(availability.canDelete);
        QAction* exitAction = menu.addAction(QIcon(QStringLiteral(":/Icon/persist_on_exit.svg")),
            availability.exitToggleCancels
                ? ks::i18n::sourceText(QStringLiteral("取消退出时删除"))
                : ks::i18n::sourceText(QStringLiteral("退出时删除")));
        exitAction->setEnabled(availability.canToggleExit);
        menu.addSeparator();
        QAction* openAction = menu.addAction(QIcon(QStringLiteral(":/Icon/process_open_folder.svg")),
            ks::i18n::sourceText(QStringLiteral("打开所在位置")));
        openAction->setEnabled(availability.canOpenLocation);
        QAction* copyAction = menu.addAction(QIcon(QStringLiteral(":/Icon/handle_copy.svg")),
            ks::i18n::sourceText(QStringLiteral("复制位置")));
        copyAction->setEnabled(availability.canCopyLocation);
        QAction* ownerAction = menu.addAction(ks::i18n::sourceText(QStringLiteral("到原页面处理")));
        ownerAction->setEnabled(availability.canOpenOwner);

        // 菜单是嵌套事件循环：关闭后先确认页面仍在，再执行所选动作。
        const QPointer<PersistenceManagerPage> guard(this);
        QAction* chosen = menu.exec(viewport->mapToGlobal(position));
        if (guard.isNull() || chosen == nullptr)
        {
            return;
        }
        if (chosen == deleteAction)
        {
            deleteSelected();
        }
        else if (chosen == exitAction)
        {
            toggleExitDeletion();
        }
        else if (chosen == openAction)
        {
            openSelectedLocation();
        }
        else if (chosen == copyAction)
        {
            copySelectedLocations();
        }
        else if (chosen == ownerAction)
        {
            openSelectedOwner();
        }
    }

    // applyRemoveOutcomes：见头文件。已删除的行从退出队列移除，然后自动重新检查；完成日志沿用提交时的事件。
    void PersistenceManagerPage::applyRemoveOutcomes(const std::vector<ks::persist::RemoveOutcome>& outcomes,
        const kLogEvent& removeEvent)
    {
        // removedCount / failedCount：日志用的汇总数。
        qulonglong removedCount = 0;
        qulonglong failedCount = 0;
        for (const ks::persist::RemoveOutcome& outcome : outcomes)
        {
            if (outcome.status == ks::persist::RemoveStatus::Removed)
            {
                ++removedCount;
                ks::persist::ExitQueue::instance().remove(ks::persist::MakeRowKey(outcome.entryId, outcome.instanceKey));
            }
            else
            {
                ++failedCount;
            }
        }
        setRemoveRunning(false);
        // 状态行：回执按值保存在生成函数里，语言切换时重新生成。
        setStatusProducer([outcomes]() { return removeSummaryText(outcomes); });

        info << removeEvent
            << QStringLiteral("[PersistenceManager] 删除完成, removed=%1, notRemoved=%2").arg(removedCount).arg(failedCount)
            << eol;
        refresh();
    }
}
