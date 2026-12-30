#include "FeatureNavigator.h"

// ============================================================
// FeatureNavigatorPersistence.cpp
// 作用：功能目录侧栏状态的读写，从 FeatureNavigator.cpp 拆出以控制文件长度（逻辑与旧版一致）。
// - 设置键：默认 QSettings（组织 Ksword / 应用 Ksword5.1）的 Navigator/state、pinned、width、collapsedSections；
// - 状态取值：expanded（固定展开）/ rail（图标栏）/ hidden（整列隐藏）；
// - 没有保存时：首次使用固定展开，老用户收起为图标栏；
// - 救援实例（m_persistenceEnabled 为 false）只读不写。
// 约束：键名与取值不得改动（持久化内容管理器与首次启动判定都依赖它们）；不写 ADS 布局文件。
// ============================================================

#include "FeatureNavigatorContent.h"

#include <QSettings>
#include <QString>
#include <QStringList>
#include <QVariant>

#include <algorithm>

namespace ks::ui
{
    namespace
    {
        // stateSettingKey 作用：返回侧栏呈现状态（expanded/rail/hidden）的设置键；无入参。
        QString stateSettingKey()
        {
            return QStringLiteral("Navigator/state");
        }

        // pinnedSettingKey 作用：返回“是否固定”偏好的设置键；无入参。
        QString pinnedSettingKey()
        {
            return QStringLiteral("Navigator/pinned");
        }

        // widthSettingKey 作用：返回固定面板宽度（不含 6px 手柄带）的设置键；无入参。
        QString widthSettingKey()
        {
            return QStringLiteral("Navigator/width");
        }

        // sectionsSettingKey 作用：返回已折叠分区列表（group_N / glossary / all_pages）的设置键；无入参。
        QString sectionsSettingKey()
        {
            return QStringLiteral("Navigator/collapsedSections");
        }

        // expandedStateValue 作用：返回“固定展开”状态写入设置时的取值；无入参。
        QString expandedStateValue()
        {
            return QStringLiteral("expanded");
        }

        // railStateValue 作用：返回“图标栏”状态写入设置时的取值；无入参。
        QString railStateValue()
        {
            return QStringLiteral("rail");
        }

        // hiddenStateValue 作用：返回“整列隐藏”状态写入设置时的取值；无入参。
        QString hiddenStateValue()
        {
            return QStringLiteral("hidden");
        }
    }

    bool FeatureNavigator::restoreSavedState(const bool firstRun)
    {
        // ---- 读取已保存状态；没有时：首次使用固定展开，老用户收起为图标栏 ----
        QSettings settings;
        const QString state = settings.value(stateSettingKey()).toString(); // state：已保存的呈现状态，空表示从未保存。
        // firstRunDefaults：没有侧栏设置且没有布局文件，即真正的首次使用。
        const bool firstRunDefaults = state.isEmpty() && firstRun;
        if (state.isEmpty())
        {
            m_hidden = false;
            m_pinned = firstRun;
            m_collapsed = !firstRun;
        }
        else
        {
            m_hidden = state == hiddenStateValue();
            m_pinned = settings.value(pinnedSettingKey(), state == expandedStateValue()).toBool();
            m_collapsed = state != expandedStateValue();
        }

        // ---- 宽度与分区折叠 ----
        m_panelWidth = std::clamp(settings.value(widthSettingKey(), navmetrics::kDefaultPanelWidth).toInt(),
            navmetrics::kMinimumPanelWidth, navmetrics::kMaximumPanelWidth);
        if (settings.contains(sectionsSettingKey()) && m_content)
        {
            m_content->setCollapsedSectionKeys(settings.value(sectionsSettingKey()).toStringList());
        }

        // ---- 新用户：首帧画出后若窗口放不下固定面板，改以浮层展开一次（固定偏好保留） ----
        // 构造期窗口尚不可见：applyDisplay 是瞬时路径，从不播放动画。
        m_firstRunRevealPending = firstRunDefaults;
        m_firstRunRevealRetries = 0;
        applyDisplay();
        emit shownChanged(!m_hidden);
        return firstRunDefaults;
    }

    void FeatureNavigator::saveState() const
    {
        // 救援实例只借用界面，不覆盖主实例的偏好。
        if (!m_persistenceEnabled)
        {
            return;
        }

        // ---- 呈现状态：整列隐藏 > 固定展开 > 图标栏（逻辑状态，动画开始时即已更新） ----
        QSettings settings;
        QString state = railStateValue(); // state：本次写入的呈现状态取值。
        if (m_hidden)
        {
            state = hiddenStateValue();
        }
        else if (m_pinned && !m_collapsed)
        {
            state = expandedStateValue();
        }

        // ---- 四个键一并写入 ----
        settings.setValue(stateSettingKey(), state);
        settings.setValue(pinnedSettingKey(), m_pinned);
        settings.setValue(widthSettingKey(), m_panelWidth);
        if (m_content)
        {
            settings.setValue(sectionsSettingKey(), m_content->collapsedSectionKeys());
        }
    }
}
