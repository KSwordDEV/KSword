#include "../Framework.h"
#include "MonitorProcessSelector.h"
#include "../UI/AsyncUiDispatcher.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/ToolbarMetrics.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

// ============================================================
// MonitorProcessSelector.cpp
// 作用：
// 1) 实现监控页通用的目标进程选择器（下拉候选 + 刷新）；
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

namespace ks::monitor
{
    namespace
    {
        // kCandidatePidRole/kCandidateNameRole/kCandidatePathRole：候选行数据角色，与 WinAPI 页取值一致。
        constexpr int kCandidatePidRole = Qt::UserRole;
        constexpr int kCandidateNameRole = Qt::UserRole + 1;
        constexpr int kCandidatePathRole = Qt::UserRole + 2;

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

    MonitorProcessSelector::MonitorProcessSelector(QWidget* parent)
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

    MonitorProcessSelector::~MonitorProcessSelector()
    {
        // 第一时间关闭回投门禁，工作线程稍后完成也不会再访问本控件。
        m_dispatcher->close();
    }

    QComboBox* MonitorProcessSelector::comboBox() const
    {
        return m_combo;
    }

    QString MonitorProcessSelector::inputText() const
    {
        return m_combo != nullptr ? m_combo->currentText().trimmed() : QString();
    }

    std::uint32_t MonitorProcessSelector::chosenCandidatePid() const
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

    std::uint32_t MonitorProcessSelector::uniquePidForName() const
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

    void MonitorProcessSelector::refreshCandidates()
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

    void MonitorProcessSelector::showEvent(QShowEvent* event)
    {
        QWidget::showEvent(event);
        if (!m_initialRefreshDone)
        {
            m_initialRefreshDone = true;
            refreshCandidates();
        }
    }

    std::vector<MonitorProcessSelector::Candidate> MonitorProcessSelector::collectCandidates()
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
            candidates.push_back(std::move(candidate));
        } while (::Process32NextW(snapshotHandle, &processEntry) != FALSE);
        ::CloseHandle(snapshotHandle);

        // 按 PID 升序，与 WinAPI 页候选顺序一致。
        std::sort(candidates.begin(), candidates.end(), [](const Candidate& left, const Candidate& right) {
            return left.pid < right.pid;
        });
        return candidates;
    }

    void MonitorProcessSelector::applyCandidates(std::vector<Candidate> candidates)
    {
        // pendingCandidates：本次快照移入共享存储，推迟落地时由回调持有，不再复制一份。
        const auto pendingCandidates = std::make_shared<std::vector<Candidate>>(std::move(candidates));
        // 下拉弹层展开时重建内容会让弹层抓着输入却显示失效内容；推迟到弹层收起后再落地。
        {
            const QPointer<MonitorProcessSelector> guardedSelf(this);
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
                << "[MonitorProcessSelector] 进程快照为空，保留原有候选。"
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
            << "[MonitorProcessSelector] 进程候选已刷新, count="
            << rows.size()
            << eol;
    }
}
