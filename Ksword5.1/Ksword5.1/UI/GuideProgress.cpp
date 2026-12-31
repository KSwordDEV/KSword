#include "./GuideProgress.h"

#include <QApplication>
#include <QSet>
#include <QSettings>
#include <QVariant>
#include <QWidget>

namespace
{
    // sessionShownTours：
    // - 作用：保存本次运行内已经展示过的引导标识；
    // - 生命周期：函数内静态对象，进程退出时释放；只在 GUI 线程访问，无需加锁；
    // - 传出：集合引用，调用方直接查询或插入。
    QSet<QString>& sessionShownTours()
    {
        static QSet<QString> shownTours; // 已展示引导标识集合，防止同一次运行重复弹出。
        return shownTours;
    }

    // isValidTourId：
    // - 作用：校验引导标识可以安全拼进 QSettings 键；
    // - 传入 tourId：调用方给出的标识；
    // - 传出：非空且不含 '/'、'\\' 时返回 true（斜杠会让 QSettings 产生意外的子分组）。
    bool isValidTourId(const QString& tourId)
    {
        return !tourId.isEmpty()
            && !tourId.contains(QLatin1Char('/'))
            && !tourId.contains(QLatin1Char('\\'));
    }

    // versionKey / outcomeKey / eligibleKey：
    // - 作用：生成该引导的三个持久化键；
    // - 传入 tourId：已校验的引导标识；
    // - 传出："Guides/<tourId>/version"、"Guides/<tourId>/outcome" 与 "Guides/<tourId>/eligible"。
    QString versionKey(const QString& tourId)
    {
        return QStringLiteral("Guides/%1/version").arg(tourId);
    }

    QString outcomeKey(const QString& tourId)
    {
        return QStringLiteral("Guides/%1/outcome").arg(tourId);
    }

    QString eligibleKey(const QString& tourId)
    {
        return QStringLiteral("Guides/%1/eligible").arg(tourId);
    }

    // settingsStatusText：
    // - 作用：把 QSettings 状态转成技术性错误码文本，供调用方写日志；
    // - 传入 status：QSettings::status() 的返回值；
    // - 传出：形如 "QSettings::AccessError" 的固定文本（不在界面直接展示）。
    QString settingsStatusText(const QSettings::Status status)
    {
        switch (status)
        {
        case QSettings::AccessError:
            return QStringLiteral("QSettings::AccessError");
        case QSettings::FormatError:
            return QStringLiteral("QSettings::FormatError");
        default:
            return QStringLiteral("QSettings::NoError");
        }
    }
}

namespace ks::ui
{
    int GuideProgress::storedVersion(const QString& tourId)
    {
        // 标识无效时视为从未记录，调用方仍可正常判定自动弹出。
        if (!isValidTourId(tourId))
        {
            return 0;
        }

        // 读取整数版本；值被手工改坏（非数字）时按 0 处理，宁可再展示一次也不崩溃。
        QSettings settings;
        bool converted = false; // 值能否转换为整数。
        const int version = settings.value(versionKey(tourId), 0).toInt(&converted);
        return converted ? qMax(0, version) : 0;
    }

    QString GuideProgress::storedOutcome(const QString& tourId)
    {
        // 只返回原始记录值；调用方按 "completed"/"skipped" 比较。
        if (!isValidTourId(tourId))
        {
            return QString();
        }
        QSettings settings;
        return settings.value(outcomeKey(tourId)).toString();
    }

    bool GuideProgress::wasShownThisSession(const QString& tourId)
    {
        return sessionShownTours().contains(tourId);
    }

    void GuideProgress::markShownThisSession(const QString& tourId)
    {
        // 空标识不登记，避免所有匿名引导互相屏蔽。
        if (!tourId.isEmpty())
        {
            sessionShownTours().insert(tourId);
        }
    }

    bool GuideProgress::shouldAutoStart(const QString& tourId, const int currentVersion)
    {
        // 参数无效、本次运行已展示过，都不再自动弹出。
        if (!isValidTourId(tourId) || currentVersion <= 0 || wasShownThisSession(tourId))
        {
            return false;
        }

        // 已记录版本落后于当前步骤版本时才需要展示（首次运行记录为 0）。
        return storedVersion(tourId) < currentVersion;
    }

    bool GuideProgress::markAutoStartEligible(const QString& tourId, const int currentVersion)
    {
        // 参数无效或已看过当前版本：不需要登记，避免以后步骤升级时给看过的人再弹一次。
        if (!isValidTourId(tourId) || currentVersion <= 0 || storedVersion(tourId) >= currentVersion)
        {
            return false;
        }

        // 写入并同步；失败时调用方本次运行仍按内存判定放行，只是重启后不再保留。
        QSettings settings;
        settings.setValue(eligibleKey(tourId), true);
        settings.sync();
        return settings.status() == QSettings::NoError;
    }

    bool GuideProgress::isAutoStartEligible(const QString& tourId)
    {
        // 标识无效视为未登记；值按 QVariant::toBool 解释（空串、"0"、"false" 为未登记）。
        if (!isValidTourId(tourId))
        {
            return false;
        }
        QSettings settings;
        return settings.value(eligibleKey(tourId), false).toBool();
    }

    bool GuideProgress::record(const QString& tourId, const int version, const SpotlightOutcome outcome,
        QString* errorTextOut)
    {
        // 先清空错误输出，保证成功路径不残留旧文本。
        if (errorTextOut != nullptr)
        {
            errorTextOut->clear();
        }

        // 中止的引导没有给用户留下“已看过”的结论，不写入持久化。
        if (outcome == SpotlightOutcome::Aborted)
        {
            return true;
        }

        // 参数无效时无法写入；仍登记会话标记，避免本次运行反复弹出。
        markShownThisSession(tourId);
        if (!isValidTourId(tourId) || version <= 0)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("GuideProgress::InvalidArgument");
            }
            return false;
        }

        // 跳过与完成写入同一组键：版本号决定是否再弹出，结束方式只供统计与排查。
        // 看过即清除自动弹出资格：以后步骤升级也只从菜单重看，不再自动弹出。
        QSettings settings;
        settings.setValue(versionKey(tourId), version);
        settings.setValue(outcomeKey(tourId),
            outcome == SpotlightOutcome::Completed ? QStringLiteral("completed") : QStringLiteral("skipped"));
        settings.remove(eligibleKey(tourId));
        settings.sync();

        // 同步后检查状态：注册表不可写时返回 false，由引导在气泡内提示一行状态。
        if (settings.status() != QSettings::NoError)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = settingsStatusText(settings.status());
            }
            return false;
        }
        return true;
    }

    bool IsGuideAutoStartSafe(const QWidget* host)
    {
        // 没有宿主或应用对象时不可能安全弹出。
        if (host == nullptr || qApp == nullptr)
        {
            return false;
        }

        // 宿主必须真正可见、所在窗口未最小化且处于前台激活状态。
        const QWidget* window = host->window(); // 宿主所在顶层窗口。
        if (!host->isVisible() || window == nullptr || window->isMinimized() || !window->isActiveWindow())
        {
            return false;
        }

        // 有其他模态对话框（如崩溃转储提示、提权确认）或弹出菜单时不打断用户。
        // 宿主自己就是当前模态对话框时（如用 exec() 打开的属性对话框在显示自己的逐页引导）不算打断。
        const QWidget* const modal = QApplication::activeModalWidget(); // 当前最上层的模态窗口。
        if ((modal != nullptr && modal != window) || QApplication::activePopupWidget() != nullptr)
        {
            return false;
        }

        // SOS 救援桌面会话只保留救援所需界面，不弹引导。
        return !qApp->property("ksword_rescue_desktop").toBool();
    }
}
