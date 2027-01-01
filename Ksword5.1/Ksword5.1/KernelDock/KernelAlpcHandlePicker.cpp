#include "../Framework.h"
#include "KernelAlpcHandlePicker.h"
#include "KernelAlpcQueryRequest.h"

// ============================================================
// KernelAlpcHandlePicker.cpp
// 作用：
// 1) 实现 ALPC 查询的句柄值下拉：选定进程后在线程池里列出它的 ALPC 端口句柄；
// 2) 句柄来源与句柄页相同：系统对象类型表给类型编号配名称，系统句柄快照按 PID 与类型筛选；
// 3) 结果经 AsyncUiDispatcher 回到界面线程；同时只有一个在途列举，连续输入 PID 先合并再列举。
// 说明：这里只负责“输入方式”，不改 ALPC 查询本身；手动输入的句柄值照旧生效。
// ============================================================

#include "../句柄/HandleObjectTypeWorker.h"
#include "../ksword/file/file_handle_tools.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncUiDispatcher.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QComboBox>
#include <QCompleter>
#include <QHBoxLayout>
#include <QIcon>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QStandardItem>
#include <QStandardItemModel>
#include <QThreadPool>
#include <QTimer>
#include <QVariant>

#include <algorithm>
#include <string>
#include <unordered_map>
#include <utility>

namespace ksword::kernel_ipc
{
    namespace
    {
        // kHandleValueRole：句柄行保存句柄值的数据角色；说明行不带这个数据，因此不可能被当成句柄。
        constexpr int kHandleValueRole = Qt::UserRole;

        // kListDebounceMs：目标 PID 变化后等待的毫秒数；连续输入 PID 时只在停下来后列举一次。
        constexpr int kListDebounceMs = 350;

        // kNameResolveBudget：每次列举最多解析的端口对象名个数，只用在目标进程的 ALPC Port 句柄上。
        constexpr int kNameResolveBudget = 512;

        // noProcessHintText：尚未选定进程时下拉里显示的提示；返回当前语言的文字。
        QString noProcessHintText()
        {
            return ks::i18n::sourceText(QStringLiteral("先选择进程，这里会列出它的 ALPC 端口句柄"));
        }

        // listingText：
        // - 作用：生成“正在列出”的说明行文字；
        // - 入参 processId：正在列举的进程 PID；
        // - 返回：当前语言的文字。
        QString listingText(const std::uint32_t processId)
        {
            return ks::i18n::sourceText(QStringLiteral("正在列出 PID %1 的 ALPC 端口句柄…")).arg(processId);
        }

        // hexAddressText：把地址或掩码格式化为 0x 开头的大写十六进制（只把数字部分转大写）。
        QString hexAddressText(const std::uint64_t value)
        {
            return QStringLiteral("0x") + QString::number(static_cast<qulonglong>(value), 16).toUpper();
        }
    }

    AlpcHandlePicker::AlpcHandlePicker(QWidget* parent)
        : QWidget(parent)
        , m_dispatcher(std::make_shared<ks::ui::AsyncUiDispatcher>(this))
    {
        setObjectName(QStringLiteral("kernel_alpc_handle_picker"));
        // rowLayout：下拉框占满剩余宽度，重新列出按钮固定在右侧；四边留白由所在工具行负责。
        auto* rowLayout = new QHBoxLayout(this);
        rowLayout->setContentsMargins(0, 0, 0, 0);

        // 可编辑下拉框：与共享进程选择器同一组设置；回车不把输入插入列表，手输内容只作为句柄值。
        m_combo = new QComboBox(this);
        m_combo->setEditable(true);
        m_combo->setInsertPolicy(QComboBox::NoInsert);
        m_combo->setMaxVisibleItems(24);
        m_combo->setMinimumWidth(0);
        m_combo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        m_combo->setMinimumContentsLength(16);
        if (QLineEdit* const lineEdit = m_combo->lineEdit())
        {
            lineEdit->setClearButtonEnabled(true);
            lineEdit->setPlaceholderText(ks::i18n::sourceText(QStringLiteral("选择 ALPC 端口句柄或输入十六进制值")));
        }
        // 补全：输入句柄值或端口名片段即可在候选里筛选，与进程选择器的补全方式一致。
        if (QCompleter* const completer = m_combo->completer())
        {
            completer->setCaseSensitivity(Qt::CaseInsensitive);
            completer->setFilterMode(Qt::MatchContains);
            completer->setCompletionMode(QCompleter::PopupCompletion);
        }
        ks::ui::StylePrimaryCombo(m_combo);

        // 重新列出按钮：纯图标动作，统一紧凑尺寸；释义随状态在 updateRefreshButton 里更新。
        m_refreshButton = new QPushButton(QIcon(QStringLiteral(":/Icon/handle_refresh.svg")), QString(), this);
        KswordTheme::ApplyCompactIconButtonMetrics(m_refreshButton);
        ks::ui::ApplyFlatButtonTheme(m_refreshButton, ks::ui::FlatButtonTone::Neutral,
            ks::ui::FlatButtonAppearance::Solid);

        rowLayout->addWidget(m_combo, 1);
        rowLayout->addWidget(m_refreshButton);
        ks::ui::NormalizeToolbarRow(rowLayout);

        // 合并计时器：单次触发，PID 每变化一次就重新计时，停下来后才启动列举。
        m_debounceTimer = new QTimer(this);
        m_debounceTimer->setSingleShot(true);
        m_debounceTimer->setInterval(kListDebounceMs);
        connect(m_debounceTimer, &QTimer::timeout, this, [this]() {
            startListingIfIdle();
        });
        connect(m_refreshButton, &QPushButton::clicked, this, [this]() {
            reloadCurrentProcess();
        });

        // 初始状态：还没有目标进程，只显示提示行。
        showStatusOnly(noProcessHintText());
        updateRefreshButton();
    }

    AlpcHandlePicker::~AlpcHandlePicker()
    {
        // 第一时间关闭回投门禁，线程池里的列举稍后完成也不会再访问本控件。
        m_dispatcher->close();
    }

    QComboBox* AlpcHandlePicker::comboBox() const
    {
        return m_combo;
    }

    QString AlpcHandlePicker::handleText() const
    {
        // 选中了句柄行：交出该行的十六进制句柄值，原解析规则可以直接使用。
        const int chosenIndex = chosenEntryIndex();
        if (chosenIndex >= 0)
        {
            return formatHandleValue(m_combo->itemData(chosenIndex, kHandleValueRole).toULongLong());
        }
        // 其它情况按手动输入处理，交出输入框原文。
        return m_combo != nullptr ? m_combo->currentText().trimmed() : QString();
    }

    void AlpcHandlePicker::setHandleValue(const std::uint64_t handleValue)
    {
        if (m_combo == nullptr)
        {
            return;
        }
        if (handleValue == 0ULL)
        {
            m_combo->setCurrentIndex(-1);
            m_combo->setEditText(QString());
            return;
        }

        // 列表里已有该句柄：选中那一行，输入框显示句柄值和端口名。
        for (int index = 0; index < m_combo->count(); ++index)
        {
            const QVariant itemValue = m_combo->itemData(index, kHandleValueRole); // itemValue：该行句柄值，说明行为空。
            if (itemValue.isValid() && itemValue.toULongLong() == handleValue)
            {
                m_combo->setCurrentIndex(index);
                m_combo->setEditText(m_combo->itemText(index));
                return;
            }
        }

        // 列表还没列出或没有该句柄：只写十六进制值；列表稍后列出时会保留这段文字。
        m_combo->setCurrentIndex(-1);
        m_combo->setEditText(formatHandleValue(handleValue));
    }

    void AlpcHandlePicker::setTargetProcess(const std::uint32_t processId)
    {
        if (m_combo == nullptr || processId == m_targetProcessId)
        {
            return;
        }

        // 上一进程列表里选中的句柄对新进程没有意义，先清掉；手动输入的句柄值保留。
        if (chosenEntryIndex() >= 0)
        {
            m_combo->setCurrentIndex(-1);
            m_combo->setEditText(QString());
        }
        m_targetProcessId = processId;
        m_debounceTimer->stop();

        // PID 为 0：只显示提示；否则先显示“正在列出”，停止输入后再启动列举。
        if (processId == 0U)
        {
            showStatusOnly(noProcessHintText());
        }
        else
        {
            showStatusOnly(listingText(processId));
            m_debounceTimer->start();
        }
        updateRefreshButton();
    }

    AlpcHandlePicker::ListResult AlpcHandlePicker::collectAlpcHandles(const std::uint32_t processId)
    {
        ListResult result;
        result.processId = processId;

        // 第 1 步：读取系统对象类型表，按类型编号给句柄配名称（句柄页同一来源）；
        // 读不到时句柄快照会自己逐类型解析名称，这里不中断。
        std::vector<HandleObjectTypeEntry> typeRows;          // typeRows：对象类型表的行。
        QString typeErrorText;                                // typeErrorText：类型表读取失败说明，仅用于日志。
        std::unordered_map<std::uint16_t, std::string> typeNameMap; // typeNameMap：类型编号 → 类型名。
        if (runHandleObjectTypeSnapshotTask(typeRows, typeErrorText))
        {
            typeNameMap = buildTypeNameMapFromObjectTypeRows(typeRows);
        }
        else
        {
            kLogEvent typeEvent;
            warn << typeEvent
                << "[KernelAlpcHandlePicker] 对象类型表读取失败，改由句柄快照解析类型名: "
                << typeErrorText.toStdString()
                << eol;
        }

        // 第 2 步：系统句柄快照。只为目标进程的 ALPC Port 句柄解析对象名，不查对象计数，
        // 避免为全系统句柄逐个复制句柄。
        ks::file::HandleSnapshotOptions options{};
        options.hasPidFilter = true;
        options.pidFilter = processId;
        options.typeFilterText = L"ALPC Port";
        options.resolveObjectName = true;
        options.nameResolveBudget = kNameResolveBudget;
        options.basicInfoQueryBudget = 0;
        options.enumMode = ks::file::HandleEnumMode::DuplicateHandle;
        options.typeNameMapFromObjectTab = std::move(typeNameMap);
        const ks::file::HandleSnapshotResult snapshot = ks::file::BuildHandleSnapshot(options);
        result.snapshotOk = snapshot.totalHandleCount > 0U;
        result.diagnosticText = QString::fromStdWString(snapshot.diagnosticText).trimmed();

        // 第 3 步：快照包含全系统句柄，只保留目标进程里类型属于 ALPC 端口的句柄。
        for (const ks::file::HandleSnapshotRow& row : snapshot.rows)
        {
            if (row.processId != processId)
            {
                continue;
            }
            ++result.processHandleCount;
            const QString typeName = QString::fromStdWString(row.typeName); // typeName：该句柄的对象类型名。
            if (!IsAlpcPortTypeName(typeName))
            {
                // 类型名没解析出来时快照写成 Type#编号，单独计数，提示列表可能不全。
                if (typeName.startsWith(QStringLiteral("Type#")))
                {
                    ++result.unresolvedTypeCount;
                }
                continue;
            }

            Entry entry;
            entry.handleValue = row.handleValue;
            entry.objectAddress = row.objectAddress;
            entry.grantedAccess = row.grantedAccess;
            entry.objectName = QString::fromStdWString(row.objectName);
            entry.nameAvailable = row.objectNameAvailable;
            entry.nameFailed = row.objectNameFailed;
            result.entries.push_back(std::move(entry));
        }

        // 按句柄值升序，与句柄页同一进程内的顺序一致。
        std::sort(result.entries.begin(), result.entries.end(), [](const Entry& left, const Entry& right) {
            return left.handleValue < right.handleValue;
        });
        return result;
    }

    void AlpcHandlePicker::startListingIfIdle()
    {
        // 没有目标或已有在途列举：在途列举结束时会按最新目标决定是否再列一次。
        if (m_targetProcessId == 0U || m_listing)
        {
            updateRefreshButton();
            return;
        }
        m_listing = true;
        const std::uint32_t processId = m_targetProcessId; // processId：本次列举冻结的目标 PID。
        updateRefreshButton();

        // 工作线程只做系统读取、只持有共享门禁；回到界面线程时门禁保证本控件仍在。
        const std::shared_ptr<ks::ui::AsyncUiDispatcher> dispatcher = m_dispatcher;
        QThreadPool::globalInstance()->start([this, dispatcher, processId]()
        {
            ListResult result = collectAlpcHandles(processId);
            dispatcher->post([this, result = std::move(result)]() mutable
            {
                handleListingFinished(std::move(result));
            });
        });
    }

    void AlpcHandlePicker::reloadCurrentProcess()
    {
        if (m_targetProcessId == 0U || m_listing)
        {
            return;
        }
        // 立即为当前进程重新列举；输入框文字保留，选中的句柄先换成十六进制值。
        m_debounceTimer->stop();
        showStatusOnly(listingText(m_targetProcessId));
        startListingIfIdle();
    }

    void AlpcHandlePicker::handleListingFinished(ListResult result)
    {
        m_listing = false;
        if (result.processId != m_targetProcessId)
        {
            // 列举期间目标已换：丢弃旧结果；合并计时器没在等待时立即为新目标列举。
            if (!m_debounceTimer->isActive())
            {
                startListingIfIdle();
            }
            updateRefreshButton();
            return;
        }

        // 日志：count 为 ALPC 端口句柄数，total 为该进程在快照里的句柄总数。
        kLogEvent listEvent;
        info << listEvent
            << "[KernelAlpcHandlePicker] ALPC 端口句柄已列出, pid="
            << result.processId
            << ", count="
            << result.entries.size()
            << ", total="
            << result.processHandleCount
            << eol;
        applyListResult(result);
        updateRefreshButton();
    }

    void AlpcHandlePicker::applyListResult(const ListResult& result)
    {
        if (m_combo == nullptr)
        {
            return;
        }

        // 下拉弹层展开时重建内容会让弹层抓着输入却显示失效内容；推迟到弹层收起后再写入。
        {
            const QPointer<AlpcHandlePicker> guardedSelf(this);
            const auto pendingResult = std::make_shared<ListResult>(result); // pendingResult：推迟写入时由回调持有的结果副本。
            if (ks::ui::DeferUiCommitIfComboBoxPopupOpen(
                    this,
                    QStringLiteral("kernel-alpc-handle-picker-apply"),
                    [guardedSelf, pendingResult]()
                    {
                        // 推迟期间目标可能已换，只写入仍属于当前目标的结果。
                        if (!guardedSelf.isNull() && pendingResult->processId == guardedSelf->m_targetProcessId)
                        {
                            guardedSelf->applyListResult(*pendingResult);
                        }
                    }))
            {
                return;
            }
        }

        // 重建前记住输入：选中的句柄按句柄值找回；手写的十六进制值在输入框没有焦点时，
        // 列表里有同值的行就直接选中，让输入框显示端口名。
        const int previousChosenIndex = chosenEntryIndex();                 // previousChosenIndex：重建前选中的句柄行。
        const bool hadChosenEntry = previousChosenIndex >= 0;               // hadChosenEntry：重建前是否选中了句柄行。
        const std::uint64_t previousChosenHandle = hadChosenEntry
            ? m_combo->itemData(previousChosenIndex, kHandleValueRole).toULongLong()
            : 0ULL;                                                         // previousChosenHandle：重建前选中行的句柄值。
        const QString previousText = m_combo->currentText();               // previousText：重建前输入框原文。
        QString typedText = previousText.trimmed();                         // typedText：去掉 0x 前缀后的手写文字。
        if (typedText.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
        {
            typedText = typedText.mid(2);
        }
        bool typedHandleOk = false;                                         // typedHandleOk：手写文字能否解析成十六进制句柄值。
        const std::uint64_t typedHandle = hadChosenEntry ? 0ULL : typedText.toULongLong(&typedHandleOk, 16);
        const bool lineEditFocused = m_combo->lineEdit() != nullptr && m_combo->lineEdit()->hasFocus(); // lineEditFocused：用户是否正在输入。
        const int previousCursorPosition = m_combo->lineEdit() != nullptr
            ? m_combo->lineEdit()->cursorPosition()
            : 0;                                                            // previousCursorPosition：重建前的光标位置，恢复原文时放回原处。

        {
            const QSignalBlocker comboBlocker(m_combo);
            const QSignalBlocker lineEditBlocker(m_combo->lineEdit());
            m_combo->clear();
            int restoredIndex = -1; // restoredIndex：重建后要选中的句柄行，-1 表示只恢复输入文字。
            for (const Entry& entry : result.entries)
            {
                const QString displayText = QStringLiteral("%1  %2")
                    .arg(formatHandleValue(entry.handleValue), entryNameText(entry));
                m_combo->addItem(displayText, QVariant::fromValue(static_cast<qulonglong>(entry.handleValue)));
                const int itemIndex = m_combo->count() - 1;
                m_combo->setItemData(
                    itemIndex,
                    ks::i18n::sourceText(QStringLiteral("句柄值 %1，对象地址 %2，访问掩码 %3"))
                        .arg(formatHandleValue(entry.handleValue))
                        .arg(entry.objectAddress != 0ULL
                            ? hexAddressText(entry.objectAddress)
                            : ks::i18n::sourceText(QStringLiteral("未查到")))
                        .arg(hexAddressText(entry.grantedAccess)),
                    Qt::ToolTipRole);
                if (hadChosenEntry && entry.handleValue == previousChosenHandle)
                {
                    restoredIndex = itemIndex;
                }
                else if (!hadChosenEntry && typedHandleOk && typedHandle != 0ULL
                    && !lineEditFocused && entry.handleValue == typedHandle)
                {
                    restoredIndex = itemIndex;
                }
            }

            // 说明行：列不出、没有句柄或类型读不全时写明原因；说明行不可选。
            QString summaryText; // summaryText：下拉框悬停释义，与说明行一致或给出句柄个数。
            if (result.entries.empty())
            {
                if (!result.snapshotOk)
                {
                    summaryText = result.diagnosticText.isEmpty()
                        ? ks::i18n::sourceText(QStringLiteral("读取系统句柄表失败，点右侧按钮重试"))
                        : ks::i18n::sourceText(QStringLiteral("读取系统句柄表失败，点右侧按钮重试（%1）"))
                            .arg(result.diagnosticText);
                }
                else if (result.processHandleCount == 0U)
                {
                    summaryText = ks::i18n::sourceText(QStringLiteral("系统句柄表里没有 PID %1 的句柄，进程可能已退出，重新选择进程后再试"))
                        .arg(result.processId);
                }
                else if (result.unresolvedTypeCount > 0U)
                {
                    summaryText = ks::i18n::sourceText(QStringLiteral("PID %1 没有列出 ALPC 端口句柄，有 %2 个句柄读不出类型，可以直接输入句柄值"))
                        .arg(result.processId)
                        .arg(static_cast<qulonglong>(result.unresolvedTypeCount));
                }
                else
                {
                    summaryText = ks::i18n::sourceText(QStringLiteral("PID %1 没有 ALPC 端口句柄（共 %2 个句柄）"))
                        .arg(result.processId)
                        .arg(static_cast<qulonglong>(result.processHandleCount));
                }
                addStatusItem(summaryText);
            }
            else
            {
                summaryText = ks::i18n::sourceText(QStringLiteral("PID %1 共 %2 个 ALPC 端口句柄，选中后填入句柄值，也可以直接输入十六进制值"))
                    .arg(result.processId)
                    .arg(static_cast<qulonglong>(result.entries.size()));
                if (result.unresolvedTypeCount > 0U)
                {
                    addStatusItem(ks::i18n::sourceText(QStringLiteral("另有 %1 个句柄读不出类型，可能漏掉 ALPC 端口句柄"))
                        .arg(static_cast<qulonglong>(result.unresolvedTypeCount)));
                }
            }

            // 恢复输入：找回的句柄行直接选中；选中的句柄已不在列表时改写成它的十六进制值，仍可手动查询。
            m_combo->setCurrentIndex(restoredIndex);
            if (restoredIndex < 0 && m_combo->lineEdit() != nullptr)
            {
                // restoredText：写回输入框的文字；恢复手写原文时光标放回原处，正在输入的用户不会被打断。
                const QString restoredText = hadChosenEntry ? formatHandleValue(previousChosenHandle) : previousText;
                m_combo->lineEdit()->setText(restoredText);
                if (!hadChosenEntry)
                {
                    m_combo->lineEdit()->setCursorPosition(
                        std::min(previousCursorPosition, static_cast<int>(restoredText.size())));
                }
            }
            m_combo->setToolTip(summaryText);
        }
    }

    void AlpcHandlePicker::showStatusOnly(const QString& statusText)
    {
        if (m_combo == nullptr)
        {
            return;
        }
        // keptText：清空列表后要留在输入框里的文字；选中的句柄行先换成十六进制值，输入仍可直接查询。
        const int chosenIndex = chosenEntryIndex();
        const QString keptText = chosenIndex >= 0
            ? formatHandleValue(m_combo->itemData(chosenIndex, kHandleValueRole).toULongLong())
            : m_combo->currentText();
        // 弹层展开时先收起，避免弹层抓着输入却显示已清空的列表。
        m_combo->hidePopup();
        {
            const QSignalBlocker comboBlocker(m_combo);
            const QSignalBlocker lineEditBlocker(m_combo->lineEdit());
            m_combo->clear();
            addStatusItem(statusText);
            m_combo->setCurrentIndex(-1);
            if (m_combo->lineEdit() != nullptr)
            {
                m_combo->lineEdit()->setText(keptText);
            }
        }
        m_combo->setToolTip(statusText);
    }

    void AlpcHandlePicker::addStatusItem(const QString& statusText)
    {
        // 说明行不带句柄值数据，并在模型里设为不可用：能看到原因，但选不中。
        m_combo->addItem(statusText);
        const int itemIndex = m_combo->count() - 1;
        m_combo->setItemData(itemIndex, statusText, Qt::ToolTipRole);
        if (auto* const itemModel = qobject_cast<QStandardItemModel*>(m_combo->model()))
        {
            if (QStandardItem* const item = itemModel->item(itemIndex))
            {
                item->setEnabled(false);
            }
        }
    }

    int AlpcHandlePicker::chosenEntryIndex() const
    {
        if (m_combo == nullptr)
        {
            return -1;
        }
        const QString inputText = m_combo->currentText().trimmed(); // inputText：输入框当前文字。
        if (inputText.isEmpty())
        {
            return -1;
        }
        // 先看当前行（从列表里选中的常见情形），再逐行比对文字（补全弹层选中时当前行可能没有跟上）。
        const int currentIndex = m_combo->currentIndex();
        if (currentIndex >= 0
            && m_combo->itemData(currentIndex, kHandleValueRole).isValid()
            && m_combo->itemText(currentIndex).trimmed() == inputText)
        {
            return currentIndex;
        }
        for (int index = 0; index < m_combo->count(); ++index)
        {
            if (m_combo->itemData(index, kHandleValueRole).isValid()
                && m_combo->itemText(index).trimmed() == inputText)
            {
                return index;
            }
        }
        return -1;
    }

    void AlpcHandlePicker::updateRefreshButton()
    {
        if (m_refreshButton == nullptr)
        {
            return;
        }
        // 只有选定了进程且没有在途列举时才能重新列出；释义说明当前为什么不可用。
        m_refreshButton->setEnabled(m_targetProcessId != 0U && !m_listing);
        if (m_targetProcessId == 0U)
        {
            m_refreshButton->setToolTip(ks::i18n::sourceText(QStringLiteral("先选择进程，再重新列出它的 ALPC 端口句柄")));
        }
        else if (m_listing)
        {
            m_refreshButton->setToolTip(ks::i18n::sourceText(QStringLiteral("正在列出 ALPC 端口句柄，完成后可以再次重新列出")));
        }
        else
        {
            m_refreshButton->setToolTip(ks::i18n::sourceText(QStringLiteral("重新列出该进程的 ALPC 端口句柄")));
        }
    }

    QString AlpcHandlePicker::formatHandleValue(const std::uint64_t handleValue)
    {
        return QStringLiteral("0x") + QString::number(static_cast<qulonglong>(handleValue), 16).toUpper();
    }

    QString AlpcHandlePicker::entryNameText(const Entry& entry)
    {
        // 名称文字沿用句柄页的说法：查到空名称为“无名称”，查询失败为“未查到”，超出解析个数为“未查询”。
        if (entry.nameAvailable)
        {
            return entry.objectName.trimmed().isEmpty()
                ? ks::i18n::sourceText(QStringLiteral("无名称"))
                : entry.objectName;
        }
        if (entry.nameFailed)
        {
            return ks::i18n::sourceText(QStringLiteral("未查到"));
        }
        return ks::i18n::sourceText(QStringLiteral("未查询"));
    }
}
