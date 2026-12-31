#include "../Framework.h"
#include "BehaviorAnalysisStartPanel.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QComboBox>
#include <QCompleter>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSignalBlocker>
#include <QUuid>
#include <algorithm>
#include <vector>

// evntrace/evntcons/tdh：枚举系统中已注册的 ETW 提供程序（与监控页 ETW 采集的枚举方式相同）。
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>

#pragma comment(lib, "Tdh.lib")

// ============================================================
// BehaviorAnalysisStartPanel.Etw.cpp
// 作用：开始面板“仅 ETW（单个提供程序）”方式的参数页——可搜索的提供程序下拉框、刷新按钮与读取提示，
//      以及把选择写进草稿。提交后由总览的 startEtwOnlyCapture 走原有单源 ETW 会话（不注入目标）。
// 调用方式：构造函数调用 createEtwProviderPage；首次切到该方式时 restoreDraft 调用 refreshEtwProviders；
//          draft() 调用 captureEtwProvider。
// ============================================================

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;

    constexpr int kProviderNameRole = Qt::UserRole + 1; // 下拉项里保存提供程序名称的数据角色（GUID 放在 Qt::UserRole）。

    // 一个已注册的 ETW 提供程序。
    struct EtwProviderItem
    {
        QString name; // 提供程序名称。
        QString guid; // 提供程序 GUID（带大括号）。
    };

    // 提供程序枚举结果：列表与 TDH 返回码（非零表示读取失败）。
    struct EtwProviderList
    {
        std::vector<EtwProviderItem> items; // 按名称排序的提供程序。
        quint32 status = 0; // TdhEnumerateProviders 的返回码。
    };

    // 在工作线程调用：用 TdhEnumerateProviders 枚举全部提供程序；不访问任何控件。
    // 入参 canceled：取消查询；返回列表与返回码。
    EtwProviderList EnumerateEtwProviders(const std::function<bool()>& canceled)
    {
        EtwProviderList result; // 枚举结果。
        ULONG bufferSize = 0; // 系统要求的缓冲区大小。
        ULONG status = ::TdhEnumerateProviders(nullptr, &bufferSize);
        if (status != ERROR_INSUFFICIENT_BUFFER || bufferSize == 0)
        {
            result.status = status;
            return result;
        }
        std::vector<unsigned char> buffer(bufferSize, 0); // PROVIDER_ENUMERATION_INFO 的存储。
        auto* info = reinterpret_cast<PROVIDER_ENUMERATION_INFO*>(buffer.data());
        status = ::TdhEnumerateProviders(info, &bufferSize);
        if (status != ERROR_SUCCESS)
        {
            result.status = status;
            return result;
        }
        result.items.reserve(info->NumberOfProviders);
        // 逐项读取名称与 GUID；名称偏移相对缓冲区起点。
        for (ULONG index = 0; index < info->NumberOfProviders; ++index)
        {
            if (canceled && canceled())
            {
                break;
            }
            const TRACE_PROVIDER_INFO& item = info->TraceProviderInfoArray[index];
            const auto* name = reinterpret_cast<const wchar_t*>(buffer.data() + item.ProviderNameOffset); // 提供程序名称。
            EtwProviderItem entry; // 一个提供程序。
            entry.name = name != nullptr ? QString::fromWCharArray(name) : QString();
            entry.guid = QUuid(item.ProviderGuid).toString(QUuid::WithBraces).toUpper();
            result.items.push_back(entry);
        }
        std::sort(result.items.begin(), result.items.end(), [](const EtwProviderItem& left, const EtwProviderItem& right)
        {
            return left.name.compare(right.name, Qt::CaseInsensitive) < 0;
        });
        return result;
    }
}

// 创建“仅 ETW”参数页：提供程序行（可搜索下拉 + 刷新）与读取提示；目标进程沿用上方共享的进程选择器。
// 入参 parent：模式页堆叠；返回参数页控件。
QWidget* BehaviorAnalysisStartPanel::createEtwProviderPage(QWidget* parent)
{
    auto* page = new QWidget(parent); // “仅 ETW”参数页。
    auto* form = new QFormLayout(page); // 窄窗换行，字段不传播硬最小宽度。
    form->setContentsMargins(0, 0, 0, 0);
    form->setRowWrapPolicy(QFormLayout::WrapAllRows);
    form->setFormAlignment(Qt::AlignTop);
    auto* row = new QWidget(page); // 下拉框与刷新按钮同行。
    auto* rowLayout = new QHBoxLayout(row);
    rowLayout->setContentsMargins(0, 0, 0, 0);
    m_etwProvider = new QComboBox(row);
    m_etwProvider->setObjectName(QStringLiteral("behavior_analysis_start_etw_provider"));
    m_etwProvider->setEditable(true); // 可输入名称或 GUID 搜索，也可直接粘贴 GUID。
    m_etwProvider->setInsertPolicy(QComboBox::NoInsert);
    m_etwProvider->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
    m_etwProvider->setMinimumContentsLength(24);
    auto* completer = new QCompleter(m_etwProvider->model(), m_etwProvider); // 包含匹配，名称或 GUID 任意部分都能搜到。
    completer->setFilterMode(Qt::MatchContains);
    completer->setCaseSensitivity(Qt::CaseInsensitive);
    completer->setCompletionMode(QCompleter::PopupCompletion);
    m_etwProvider->setCompleter(completer);
    m_etwProviderRefresh = new QPushButton(row);
    m_etwProviderRefresh->setObjectName(QStringLiteral("behavior_analysis_start_etw_refresh"));
    ks::ui::SetThemeButtonIcon(m_etwProviderRefresh, QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
    KswordTheme::ApplyStandardIconButtonMetrics(m_etwProviderRefresh);
    rowLayout->addWidget(m_etwProvider, 1);
    rowLayout->addWidget(m_etwProviderRefresh);
    ks::ui::NormalizeToolbarRow(rowLayout);
    form->addRow(QStringLiteral("提供程序"), row);
    ks::i18n::LanguageManager::instance().bindText(form->labelForField(row), {}, QStringLiteral("提供程序"));
    m_etwProviderHint = new QLabel(page); // 列表读取状态或失败原因。
    m_etwProviderHint->setWordWrap(true);
    m_etwProviderHint->setTextFormat(Qt::PlainText);
    ks::ui::StyleParameterSecondaryText(m_etwProviderHint);
    form->addRow(m_etwProviderHint);
    m_etwProviderOperation = new ks::ui::AsyncOperation(this);
    connect(m_etwProviderRefresh, &QPushButton::clicked, this, [this]() { refreshEtwProviders(); });
    connect(m_etwProvider, &QComboBox::currentTextChanged, this, [this](const QString&)
    {
        m_localProblem.clear(); // 改了选择后清掉上次点击的缺项提示。
        updateFooter();
    });
    return page;
}

// 后台读取提供程序列表并填入下拉框；读取期间刷新按钮禁用，完成后恢复之前的选择或手输内容。
void BehaviorAnalysisStartPanel::refreshEtwProviders()
{
    if (!m_etwProviderOperation)
    {
        return;
    }
    m_etwProvidersRequested = true;
    m_etwProviderRefresh->setEnabled(false);
    m_etwProviderHint->setText(sourceText(QStringLiteral("正在读取系统中的 ETW 提供程序…")));
    m_etwProviderOperation->submit<int, EtwProviderList>(0,
        [](const int&, const ks::ui::AsyncOperationToken& token)
        {
            return EnumerateEtwProviders([&token]() { return token.isCanceled(); });
        },
        [this](const EtwProviderList& list, quint64)
        {
            // 重建列表时保留用户之前选中的 GUID；没有对应项时保留手输文字。
            const int previousRow = m_etwProvider->currentIndex(); // 之前选中的行。
            const QString typed = m_etwProvider->currentText(); // 之前的输入或选中文字。
            const QString previousGuid = previousRow >= 0 && typed == m_etwProvider->itemText(previousRow)
                ? m_etwProvider->itemData(previousRow).toString() : QString(); // 之前选中的 GUID。
            const QSignalBlocker blocker(m_etwProvider); // 重建期间不触发缺项提示刷新。
            m_etwProvider->clear();
            int restored = -1; // 重建后要选中的行。
            for (const auto& item : list.items)
            {
                const auto label = item.name.isEmpty() ? item.guid : QStringLiteral("%1  %2").arg(item.name, item.guid); // 名称 + GUID。
                m_etwProvider->addItem(label, item.guid);
                m_etwProvider->setItemData(m_etwProvider->count() - 1, item.name, kProviderNameRole);
                if (!previousGuid.isEmpty() && item.guid == previousGuid)
                {
                    restored = m_etwProvider->count() - 1;
                }
            }
            m_etwProvider->setCurrentIndex(restored);
            if (restored < 0)
            {
                m_etwProvider->setEditText(typed);
            }
            m_etwProviderRefresh->setEnabled(true);
            m_etwProviderHint->setText(list.status != ERROR_SUCCESS || list.items.empty()
                ? sourceText(QStringLiteral("读不到提供程序列表，可以直接输入提供程序 GUID。（Win32 %1）")).arg(list.status)
                : sourceText(QStringLiteral("共 %1 个提供程序，可输入名称或 GUID 搜索。")).arg(static_cast<qulonglong>(list.items.size())));
            return true;
        },
        [this](std::exception_ptr)
        {
            m_etwProviderRefresh->setEnabled(true);
            m_etwProviderHint->setText(sourceText(QStringLiteral("读取提供程序列表失败，可以直接输入提供程序 GUID，或点刷新重试。")));
        });
}

// 把下拉框当前选择写进草稿：选中项取它的 GUID 和名称；手输时接受 GUID，或与某一项名称完全相同的文字。
void BehaviorAnalysisStartPanel::captureEtwProvider(AnalysisStartDraft& target) const
{
    target.etwProvider.clear();
    target.etwProviderName.clear();
    if (!m_etwProvider)
    {
        return;
    }
    const int row = m_etwProvider->currentIndex(); // 当前选中的行。
    const QString text = m_etwProvider->currentText().trimmed(); // 输入框文字。
    if (row >= 0 && text == m_etwProvider->itemText(row).trimmed())
    {
        target.etwProvider = m_etwProvider->itemData(row).toString();
        target.etwProviderName = m_etwProvider->itemData(row, kProviderNameRole).toString();
        return;
    }
    const QUuid typed(text); // 直接输入或粘贴的 GUID（带不带大括号都可以）。
    if (!typed.isNull())
    {
        target.etwProvider = typed.toString(QUuid::WithBraces).toUpper();
        return;
    }
    // 按名称完全匹配（不区分大小写），名称在列表里出现一次即可确定 GUID。
    for (int index = 0; index < m_etwProvider->count(); ++index)
    {
        const auto name = m_etwProvider->itemData(index, kProviderNameRole).toString(); // 该项的提供程序名称。
        if (!name.isEmpty() && name.compare(text, Qt::CaseInsensitive) == 0)
        {
            target.etwProvider = m_etwProvider->itemData(index).toString();
            target.etwProviderName = name;
            return;
        }
    }
}
}
