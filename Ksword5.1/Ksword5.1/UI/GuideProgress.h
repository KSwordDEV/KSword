#pragma once

// GuideProgress：新手引导（聚光灯导览）的进度持久化与自动弹出判定。
// - 持久化位置：默认 QSettings()（HKCU\Software\Ksword\Ksword5.1），
//   键为 "Guides/<tourId>/version"（整数）与 "Guides/<tourId>/outcome"（completed|skipped）；
//   另有 "Guides/<tourId>/eligible"（布尔）：只给真正首次使用的新用户登记的自动弹出资格，
//   引导走完或跳过时清除，首次使用期间重启后仍保留；
// - 跳过与完成都会写入，保证“跳过”可靠生效，不会每次启动都重复弹出；
// - 本次运行内另有会话标记：即使注册表写入失败，同一次运行也不会再次自动弹出。
// 本头文件不依赖 Q_OBJECT，可被 MainWindow 等任意调用方直接包含。

#include <QString>

class QWidget;

namespace ks::ui
{
    // SpotlightOutcome：一次引导的结束方式。
    // - Completed：用户走完最后一步；
    // - Skipped：用户点“跳过”或按 Esc；
    // - Aborted：没有任何可展示的步骤，或宿主窗口中途隐藏/调用方主动中止；不写入持久化。
    enum class SpotlightOutcome
    {
        Completed,
        Skipped,
        Aborted
    };

    // GuideProgress：只含静态函数的工具类，所有函数只能在 GUI 线程调用。
    class GuideProgress final
    {
    public:
        // storedVersion：
        // - 作用：读取某个引导已记录的版本号；
        // - 调用：GuideProgress::storedVersion(QStringLiteral("firstRun"))；
        // - 传入 tourId：引导标识（非空，不含斜杠）；
        // - 传出：已记录的版本号；从未记录、标识无效或值损坏时返回 0。
        static int storedVersion(const QString& tourId);

        // storedOutcome：
        // - 作用：读取某个引导上次的结束方式；
        // - 传入 tourId：引导标识；
        // - 传出："completed"、"skipped" 或空字符串（从未记录/标识无效）。
        static QString storedOutcome(const QString& tourId);

        // wasShownThisSession：
        // - 作用：判断本次运行内该引导是否已经展示过（含写入失败的情况）；
        // - 传入 tourId：引导标识；
        // - 传出：true 表示本次运行不应再自动弹出。
        static bool wasShownThisSession(const QString& tourId);

        // markShownThisSession：
        // - 作用：登记本次运行内已展示该引导；SpotlightTour::start 成功后自动调用；
        // - 传入 tourId：引导标识；无返回值。
        static void markShownThisSession(const QString& tourId);

        // shouldAutoStart：
        // - 作用：判断是否需要自动弹出该引导（首次运行或步骤版本已升级）；
        // - 调用：if (GuideProgress::shouldAutoStart(id, kTourVersion)) { ... }；
        // - 传入 tourId：引导标识；currentVersion：当前步骤版本（必须大于 0）；
        // - 传出：本次运行未展示过且已记录版本小于 currentVersion 时返回 true。
        // - 注意：只回答“该不该”，不回答“现在能不能”；时机请另用 IsGuideAutoStartSafe。
        static bool shouldAutoStart(const QString& tourId, int currentVersion);

        // markAutoStartEligible：
        // - 作用：登记该引导允许自动弹出；只给真正首次使用的新用户登记，老用户只从菜单重看；
        //   登记写入设置，首次使用期间重启（如以管理员身份重启）后仍有效，走完或跳过时由 record 清除；
        // - 调用：GuideProgress::markAutoStartEligible(id, kTourVersion)；
        // - 传入 tourId：引导标识；currentVersion：当前步骤版本（必须大于 0）；
        // - 传出：写入并同步成功返回 true；已看过当前版本（不需要登记）、参数无效或注册表不可写返回 false。
        static bool markAutoStartEligible(const QString& tourId, int currentVersion);

        // isAutoStartEligible：
        // - 作用：读取该引导是否登记过自动弹出资格；
        // - 传入 tourId：引导标识；
        // - 传出：设置里有登记返回 true；从未登记、已清除或标识无效返回 false。
        static bool isAutoStartEligible(const QString& tourId);

        // record：
        // - 作用：记录一次引导结束，跳过与完成都写入同一组键，并清除自动弹出资格；
        // - 调用：GuideProgress::record(id, kTourVersion, SpotlightOutcome::Skipped, &errorText)；
        // - 传入 tourId：引导标识；version：当前步骤版本（必须大于 0）；
        //   outcome：结束方式；errorTextOut：可选，失败时写入技术性错误码文本（不用于界面展示）；
        // - 传出：写入并同步成功返回 true；Aborted 不需要保存，直接返回 true 且不写入；
        //   参数无效或注册表不可写返回 false。无论成败都会先登记会话标记。
        static bool record(const QString& tourId, int version, SpotlightOutcome outcome,
            QString* errorTextOut = nullptr);
    };

    // IsGuideAutoStartSafe：
    // - 作用：判断“此刻”自动弹出引导是否安全，避免与崩溃转储提示、提权确认、弹出菜单等冲突；
    // - 调用：在宿主窗口 Show / WindowActivate 之后检查；返回 false 时等下一次激活再试；
    // - 传入 host：引导要覆盖的宿主控件（通常是主窗口）；
    // - 传出：宿主可见、未最小化、所在窗口处于激活状态，且没有其他活动模态窗口（宿主窗口自己是模态时不算）、
    //   没有活动弹出菜单、也不处于 SOS 救援桌面会话时返回 true。
    bool IsGuideAutoStartSafe(const QWidget* host);
}
