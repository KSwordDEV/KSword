#include "../Framework.h"
#include "ProcessSelector.h"
#include "AsyncUiDispatcher.h"
#include "FlatButtonTheme.h"
#include "PrimaryPageStyle.h"
#include "TableInteractionSupport.h"
#include "ToolbarMetrics.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

// ============================================================
// ProcessSelector.cpp
// 作用：
// 1) 实现全程序共用的进程选择器（下拉候选 + 刷新）；原为监控页的 MonitorProcessSelector；
// 2) 进程枚举在线程池里完成，结果经 AsyncUiDispatcher 回到界面线程；
// 3) 候选格式、图标与搜索方式和 WinAPI 页的进程选择器保持一致。
// ============================================================

#include <QComboBox>
#include <QCompleter>
#include <QHBoxLayout>
#include <QIcon>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QShowEvent>
#include <QSignalBlocker>
#include <QThreadPool>

#include <algorithm>
#include <utility>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <TlHelp32.h>

namespace ks::ui
{
    namespace
    {
        // kCandidatePidRole/kCandidateNameRole/kCandidatePathRole：候选行数据角色，与 WinAPI 页取值一致。
        constexpr int kCandidatePidRole = Qt::UserRole;
        constexpr int kCandidateNameRole = Qt::UserRole + 1;
        constexpr int kCandidatePathRole = Qt::UserRole + 2;
        // kCandidateCreationTimeRole：候选行的进程创建时间（FILETIME，100ns），用于锁定进程实例。
        constexpr int kCandidateCreationTimeRole = Qt::UserRole + 3;

        // processPlaceholderIcon：候选行统一使用的进程图标；返回静态缓存的图标引用。
        const QIcon& processPlaceholderIcon()
        {
            static const QIcon icon(QStringLiteral(":/Icon/process_main.svg"));
            return icon;
        }

        // candidateDisplayText：生成候选行文字（进程名  [PID n]  路径），名称、PID、路径片段都能被补全命中。
        // 输入：进程名、PID、映像路径；返回：单行显示文字。
        QString candidateDisplayText(const QString& name, const std::uint32_t pid, const QString& imagePath)
        {
            if (imagePath.trimmed().isEmpty())
            {
                return QStringLiteral("%1  [PID %2]").arg(name).arg(pid);
            }
            return QStringLiteral("%1  [PID %2]  %3").arg(name).arg(pid).arg(imagePath);
        }
    }

    ProcessSelector::ProcessSelector(QWidget* parent)
        : QWidget(parent)
        , m_dispatcher(std::make_shared<ks::ui::AsyncUiDispatcher>(this))
    {
        setObjectName(QStringLiteral("monitor_process_selector"));
        // rowLayout：下拉框占满剩余宽度，刷新按钮固定在右侧；四边留白由所在工具带负责。
        auto* rowLayout = new QHBoxLayout(this);
        rowLayout->setContentsMargins(0, 0, 0, 0);

        // 可编辑候选框：与 WinAPI 页同一组设置，输入名称/PID/路径片段即可在下拉候选里筛选。
        m_combo = new QComboBox(this);
        m_combo->setEditable(true);
        m_combo->setInsertPolicy(QComboBox::NoInsert);
        m_combo->setMaxVisibleItems(24);
        m_combo->setMinimumWidth(0);
        m_combo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        m_combo->setMinimumContentsLength(18);
        if (m_combo->lineEdit() != nullptr)
        {
            m_combo->lineEdit()->setClearButtonEnabled(true);
        }
        if (m_combo->completer() != nullptr)
        {
            m_combo->completer()->setCaseSensitivity(Qt::CaseInsensitive);
            m_combo->completer()->setFilterMode(Qt::MatchContains);
            m_combo->completer()->setCompletionMode(QCompleter::PopupCompletion);
        }
        ks::ui::StylePrimaryCombo(m_combo);

        // 刷新按钮：纯图标动作，统一紧凑尺寸并带释义。
        m_refreshButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_refresh.svg")), QString(), this);
        m_refreshButton->setToolTip(ks::i18n::sourceText(QStringLiteral("刷新进程候选列表")));
        KswordTheme::ApplyCompactIconButtonMetrics(m_refreshButton);
        ks::ui::ApplyFlatButtonTheme(m_refreshButton, ks::ui::FlatButtonTone::Neutral,
            ks::ui::FlatButtonAppearance::Solid);

        rowLayout->addWidget(m_combo, 1);
        rowLayout->addWidget(m_refreshButton);
        ks::ui::NormalizeToolbarRow(rowLayout);

        connect(m_refreshButton, &QPushButton::clicked, this, [this]() {
            refreshCandidates();
        });
    }

    ProcessSelector::~ProcessSelector()
    {
        // 第一时间关闭回投门禁，工作线程稍后完成也不会再访问本控件。
        m_dispatcher->close();
    }

    QComboBox* ProcessSelector::comboBox() const
    {
        return m_combo;
    }

    QString ProcessSelector::inputText() const
    {
        return m_combo != nullptr ? m_combo->currentText().trimmed() : QString();
    }

    std::uint32_t ProcessSelector::chosenCandidatePid() const
    {
        if (m_combo == nullptr)
        {
            return 0U;
        }
        // 只有输入框文字仍等于当前候选行时才算“选中了候选”；用户改过文字就按文字解释。
        const int index = m_combo->currentIndex();
        if (index < 0)
        {
            return 0U;
        }
        const QString itemText = m_combo->itemText(index).trimmed();
        if (itemText.compare(inputText(), Qt::CaseInsensitive) != 0)
        {
            return 0U;
        }
        return m_combo->itemData(index, kCandidatePidRole).toUInt();
    }

    std::uint32_t ProcessSelector::uniquePidForName() const
    {
        const QString input = inputText();
        if (m_combo == nullptr || input.isEmpty())
        {
            return 0U;
        }
        // matchedPid/matchCount：同名进程不止一个时不猜，返回 0 让调用页提示用户选择具体候选。
        std::uint32_t matchedPid = 0U;
        int matchCount = 0;
        for (int index = 0; index < m_combo->count(); ++index)
        {
            const QString name = m_combo->itemData(index, kCandidateNameRole).toString().trimmed();
            if (name.compare(input, Qt::CaseInsensitive) == 0)
            {
                matchedPid = m_combo->itemData(index, kCandidatePidRole).toUInt();
                ++matchCount;
            }
        }
        return matchCount == 1 ? matchedPid : 0U;
    }

    std::uint32_t ProcessSelector::resolvedSinglePid() const
    {
        // 1) 选中了候选行：直接用该行 PID。
        const std::uint32_t candidatePid = chosenCandidatePid();
        if (candidatePid != 0U)
        {
            return candidatePid;
        }

        // 2) 输入纯十进制数字：按 PID 解释；含空格、逗号等多个 PID 的写法不在这里处理。
        const QString input = inputText();
        bool numberOk = false;
        const uint typedPid = input.toUInt(&numberOk, 10);
        if (numberOk)
        {
            return static_cast<std::uint32_t>(typedPid);
        }

        // 3) 输入进程名：只有唯一一个同名候选时才采用，同名多个时返回 0 让调用页提示选择。
        return uniquePidForName();
    }

    QString ProcessSelector::chosenCandidateName() const
    {
        // 与 chosenCandidatePid 同一判定：只有输入框文字仍等于当前候选行时才算选中了候选。
        if (m_combo == nullptr || chosenCandidatePid() == 0U)
        {
            return QString();
        }
        return m_combo->itemData(m_combo->currentIndex(), kCandidateNameRole).toString().trimmed();
    }

    QString ProcessSelector::chosenCandidateImagePath() const
    {
        // 路径来自后台快照时的逐个查询，查询失败的候选这里为空，调用页需要提示用户。
        if (m_combo == nullptr || chosenCandidatePid() == 0U)
        {
            return QString();
        }
        return m_combo->itemData(m_combo->currentIndex(), kCandidatePathRole).toString().trimmed();
    }

    std::uint64_t ProcessSelector::chosenCandidateCreationTime() const
    {
        // 与 chosenCandidatePid 同一判定：只有输入框文字仍等于当前候选行时才返回快照里的创建时间。
        if (m_combo == nullptr || chosenCandidatePid() == 0U)
        {
            return 0ULL;
        }
        return m_combo->itemData(m_combo->currentIndex(), kCandidateCreationTimeRole).toULongLong();
    }

    std::uint64_t ProcessSelector::resolvedSingleCreationTime() const
    {
        // 选中候选行时直接用快照值，避免与快照之后 PID 被复用的新进程混淆。
        const std::uint64_t snapshotTime = chosenCandidateCreationTime();
        if (snapshotTime != 0ULL)
        {
            return snapshotTime;
        }
        // pid：用户手输数字或按名称唯一匹配得到的 PID；无法确定时没有可查询的对象。
        const std::uint32_t pid = resolvedSinglePid();
        if (pid == 0U)
        {
            return 0ULL;
        }
        // liveTime：现场读取当前占用该 PID 的进程实例创建时间；无权或已退出时保持 0。
        std::uint64_t liveTime = 0ULL;
        if (!ks::process::QueryProcessCreationTimeByPid(pid, &liveTime))
        {
            return 0ULL;
        }
        return liveTime;
    }

    void ProcessSelector::setPidText(const std::uint32_t pid)
    {
        if (m_combo == nullptr)
        {
            return;
        }
        if (pid == 0U)
        {
            m_combo->setCurrentIndex(-1);
            m_combo->setEditText(QString());
            return;
        }

        // 候选已载入且包含该 PID：选中那一行，输入框显示完整候选文字。
        for (int index = 0; index < m_combo->count(); ++index)
        {
            if (m_combo->itemData(index, kCandidatePidRole).toUInt() == pid)
            {
                m_combo->setCurrentIndex(index);
                return;
            }
        }

        // 候选还没载入或该 PID 不在候选里：只写数字；稍后候选刷新时 applyCandidates 会保留这段文字。
        m_combo->setCurrentIndex(-1);
        m_combo->setEditText(QString::number(pid));
    }

    void ProcessSelector::refreshCandidates()
    {
        if (m_refreshing)
        {
            return;
        }
        m_refreshing = true;
        m_refreshButton->setEnabled(false);

        // 工作线程只做系统枚举、只持有共享门禁；回到界面线程时门禁保证本控件仍在。
        const std::shared_ptr<ks::ui::AsyncUiDispatcher> dispatcher = m_dispatcher;
        QThreadPool::globalInstance()->start([this, dispatcher]()
        {
            std::vector<Candidate> candidates = collectCandidates();
            dispatcher->post([this, candidates = std::move(candidates)]() mutable
            {
                m_refreshing = false;
                m_refreshButton->setEnabled(true);
                applyCandidates(std::move(candidates));
            });
        });
    }

    void ProcessSelector::showEvent(QShowEvent* event)
    {
        QWidget::showEvent(event);
        if (!m_initialRefreshDone)
        {
            m_initialRefreshDone = true;
            refreshCandidates();
        }
    }

    std::vector<ProcessSelector::Candidate> ProcessSelector::collectCandidates()
    {
        std::vector<Candidate> candidates;
        // Toolhelp 快照只取名称与 PID，路径逐个查询；全部在工作线程完成。
        HANDLE snapshotHandle = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snapshotHandle == INVALID_HANDLE_VALUE)
        {
            return candidates;
        }
        PROCESSENTRY32W processEntry{};
        processEntry.dwSize = sizeof(processEntry);
        if (::Process32FirstW(snapshotHandle, &processEntry) == FALSE)
        {
            ::CloseHandle(snapshotHandle);
            return candidates;
        }
        do
        {
            Candidate candidate;
            candidate.pid = static_cast<std::uint32_t>(processEntry.th32ProcessID);
            candidate.name = QString::fromWCharArray(processEntry.szExeFile);
            candidate.imagePath = QString::fromStdString(ks::process::QueryProcessPathByPid(candidate.pid));
            // 创建时间同在工作线程读取；受保护进程读不到时保持 0，调用页据此提示。
            ks::process::QueryProcessCreationTimeByPid(candidate.pid, &candidate.creationTime100ns);
            candidates.push_back(std::move(candidate));
        } while (::Process32NextW(snapshotHandle, &processEntry) != FALSE);
        ::CloseHandle(snapshotHandle);

        // 按 PID 升序，与 WinAPI 页候选顺序一致。
        std::sort(candidates.begin(), candidates.end(), [](const Candidate& left, const Candidate& right) {
            return left.pid < right.pid;
        });
        return candidates;
    }

    void ProcessSelector::applyCandidates(std::vector<Candidate> candidates)
    {
        // pendingCandidates：本次快照移入共享存储，推迟落地时由回调持有，不再复制一份。
        const auto pendingCandidates = std::make_shared<std::vector<Candidate>>(std::move(candidates));
        // 下拉弹层展开时重建内容会让弹层抓着输入却显示失效内容；推迟到弹层收起后再落地。
        {
            const QPointer<ProcessSelector> guardedSelf(this);
            if (ks::ui::DeferUiCommitIfComboBoxPopupOpen(
                    this,
                    QStringLiteral("monitor-process-selector-apply"),
                    [guardedSelf, pendingCandidates]()
                    {
                        if (!guardedSelf.isNull())
                        {
                            guardedSelf->applyCandidates(std::move(*pendingCandidates));
                        }
                    }))
            {
                return;
            }
        }
        // rows：本次要写入下拉框的候选快照。
        const std::vector<Candidate>& rows = *pendingCandidates;

        // 快照失败时保留原有候选，不把可用列表清空。
        if (rows.empty())
        {
            kLogEvent emptyEvent;
            warn << emptyEvent
                << "[ProcessSelector] 进程快照为空，保留原有候选。"
                << eol;
            return;
        }

        // previousPid/previousText：刷新前用户已选中的候选或已输入的文字，刷新后原样恢复。
        const std::uint32_t previousPid = chosenCandidatePid();
        const QString previousText = m_combo->currentText();
        {
            const QSignalBlocker comboBlocker(m_combo);
            const QSignalBlocker lineEditBlocker(m_combo->lineEdit());
            m_combo->clear();
            int restoredIndex = -1;
            for (const Candidate& candidate : rows)
            {
                const QString displayText = candidateDisplayText(candidate.name, candidate.pid, candidate.imagePath);
                m_combo->addItem(processPlaceholderIcon(), displayText, QVariant::fromValue(static_cast<quint32>(candidate.pid)));
                const int itemIndex = m_combo->count() - 1;
                m_combo->setItemData(itemIndex, candidate.name, kCandidateNameRole);
                m_combo->setItemData(itemIndex, candidate.imagePath, kCandidatePathRole);
                m_combo->setItemData(itemIndex,
                    QVariant::fromValue(static_cast<qulonglong>(candidate.creationTime100ns)),
                    kCandidateCreationTimeRole);
                m_combo->setItemData(itemIndex, displayText, Qt::ToolTipRole);
                if (previousPid != 0U && candidate.pid == previousPid)
                {
                    restoredIndex = itemIndex;
                }
            }
            m_combo->setCurrentIndex(restoredIndex);
            if (restoredIndex < 0 && m_combo->lineEdit() != nullptr)
            {
                m_combo->lineEdit()->setText(previousText);
            }
        }

        kLogEvent refreshedEvent;
        info << refreshedEvent
            << "[ProcessSelector] 进程候选已刷新, count="
            << rows.size()
            << eol;
    }
}
