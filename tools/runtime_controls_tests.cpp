#include "../Ksword5.1/Ksword5.1/Framework/BackgroundTaskRegistry.h"
#include "../Ksword5.1/Ksword5.1/UI/ShortcutRegistry.h"
#include "../Ksword5.1/Ksword5.1/UI/AsyncOperation.h"
#include "../Ksword5.1/Ksword5.1/Internationalization/LanguageManager.h"
#include "../shared/rescue/RescueDesktopHost.h"
#include "../shared/rescue/SosHotkeyLauncher.h"
#include <QCoreApplication>
#include <QEventLoop>
#include <QElapsedTimer>
#include <QThread>
#include <QKeyEvent>
#include <QSettings>
#include <QDir>
#include <QFile>
#include <QTimer>
#include <cstdio>
#include <thread>

class RuntimeTestApplication final : public QCoreApplication
{
public:
    using QCoreApplication::QCoreApplication;
    bool notify(QObject* receiver, QEvent* event) override
    {
        const ks::ui::TaskCpuScope measurement(ks::ui::BackgroundTaskRegistry::cpuTokenForEvent(receiver, event));
        return QCoreApplication::notify(receiver, event);
    }
};

// Translation is an adapter here; registry, Qt timers, ownership and persistence
// are the actual production implementations. No windows or global keys are used.
namespace ks::i18n
{
    struct LanguageManager::State {};
    LanguageManager::LanguageManager() : QObject(nullptr) {}
    LanguageManager::~LanguageManager() = default;
    LanguageManager& LanguageManager::instance() { static LanguageManager value; return value; }
    QString LanguageManager::text(const QString& key, const QString& fallback) const { return fallback.isEmpty() ? key : fallback; }
    QString LanguageManager::sourceText(const QString& value) const { return value; }
    QString LanguageManager::displayText(const QString& value) const { return value; }
    bool LanguageManager::eventFilter(QObject* object, QEvent* event) { return QObject::eventFilter(object, event); }
}

namespace
{
    int checks = 0, failures = 0;
    void check(bool value, const char* label)
    {
        ++checks;
        if (!value) { ++failures; std::printf("FAIL %s\n", label); }
    }
    void pump(int milliseconds)
    {
        QEventLoop loop;
        QTimer::singleShot(milliseconds, &loop, &QEventLoop::quit);
        loop.exec();
    }
    void shortcutTests(const QString& path)
    {
        using ks::ui::ShortcutRegistry;
        ShortcutRegistry registry(nullptr, path);
        check(registry.define({"one", "One", "application", {}, QKeySequence("Ctrl+A"), {}}), "define command");
        check(registry.define({"two", "Two", "application", {}, QKeySequence("Ctrl+B"), {}}), "define second command");
        check(!registry.define({"one", "Wrong", "other", {}, QKeySequence("Ctrl+A"), {}}), "reject id reused for another context");
        QObject owner;
        QKeySequence applied;
        check(registry.attach("one", &owner, [&](const QKeySequence& keys, QString*) { applied = keys; return true; }), "attach target");
        check(applied == QKeySequence("Ctrl+A"), "initial binding applied");
        QObject hint;
        registry.setShortcutHint("one", &hint, QStringLiteral("Command description"));
        check(hint.property("toolTip").toString().contains(QKeySequence("Ctrl+A").toString(QKeySequence::NativeText)), "tooltip initially uses actual binding");
        QString error;
        check(!registry.rebind("one", QKeySequence("Ctrl+B"), &error) && !error.isEmpty(), "reject overlap with another command");
        check(applied == QKeySequence("Ctrl+A"), "conflict leaves physical target unchanged");
        check(registry.rebind("one", QKeySequence("Ctrl+Shift+A"), &error), "rebind and persist");
        check(applied == QKeySequence("Ctrl+Shift+A"), "target receives new binding");
        check(hint.property("toolTip").toString().endsWith(QKeySequence("Ctrl+Shift+A").toString(QKeySequence::NativeText)), "tooltip follows successful rebind");
        check(!registry.rebind("one", QKeySequence("A, B"), &error), "single chord command rejects sequence");
        ShortcutRegistry loaded(nullptr, path);
        check(loaded.define({"one", "One", "application", {}, QKeySequence("Ctrl+A"), {}}), "define in fresh registry");
        check(loaded.binding("one") == applied, "persisted binding reloaded before target creation");
        check(registry.rebind("one", {}, &error) && applied.isEmpty(), "clear binding disables only that command");
        check(hint.property("toolTip").toString() == QStringLiteral("Command description"), "clearing removes the stale shortcut hint");
        check(registry.binding("two") == QKeySequence("Ctrl+B"), "clearing preserves unrelated binding");
        ShortcutRegistry disabled(nullptr, path);
        disabled.define({"one", "One", "application", {}, QKeySequence("Ctrl+A"), {}});
        check(disabled.binding("one").isEmpty(), "empty binding survives restart");
        check(registry.restoreDefault("one", &error), "restore default binding");
        check(applied == QKeySequence("Ctrl+A"), "default applied to existing target");
        check(!QSettings(path, QSettings::IniFormat).contains("shortcuts/one"), "default restoration removes override");
        ShortcutRegistry::Command fixed{"fixed", "Fixed", "system", "Fixed recovery", QKeySequence("Ctrl+Alt+F10"), {}};
        fixed.editable = false;
        registry.define(fixed);
        check(!registry.rebind("fixed", {}, &error), "fixed recovery cannot be unbound");
        QObject badOwner;
        registry.define({"bad", "Bad", "other", {}, QKeySequence("Ctrl+D"), {}});
        QKeySequence first, second;
        registry.attach("bad", &owner, [&](const QKeySequence& keys, QString*) { first = keys; return true; });
        registry.attach("bad", &badOwner, [&](const QKeySequence& keys, QString*) {
            if (keys == QKeySequence("Ctrl+E")) return false;
            second = keys; return true;
        });
        check(!registry.rebind("bad", QKeySequence("Ctrl+E"), &error), "setter failure is reported");
        check(first == QKeySequence("Ctrl+D") && second == first, "partial setter application rolls back all targets");
        check(registry.binding("bad") == first, "failed edit preserves registry state");
        auto* transient = new QObject;
        registry.attach("two", transient, [](const QKeySequence&, QString*) { return true; });
        delete transient;
        check(registry.rebind("two", QKeySequence("Ctrl+Z"), &error), "destroyed target is never called");
        registry.define({"refresh", "Refresh", "page", {}, QKeySequence(Qt::Key_F5), {}});
        QKeyEvent f5(QEvent::KeyPress, Qt::Key_F5, Qt::NoModifier);
        check(registry.matches("refresh", &f5), "event adapter uses current binding");
        registry.rebind("refresh", QKeySequence(Qt::Key_F6), &error);
        check(!registry.matches("refresh", &f5), "old binding stops matching immediately");
        registry.define({"reentrant", "Reentrant", "page", {}, QKeySequence("Ctrl+R"), {}});
        registry.attach("reentrant", &owner, [&](const QKeySequence& keys, QString*) {
            if (keys == QKeySequence("Ctrl+T"))
                for (int i = 0; i < 100; ++i) registry.define({QString::number(i), "Lazy", "page", {}, {}, {}});
            return true;
        });
        check(registry.rebind("reentrant", QKeySequence("Ctrl+T"), &error), "target may cause registry rehash safely");
    }

    // seedShortcut 作用：在测试设置文件里预置一条“旧版本保存的”快捷键覆盖值。
    // 入参 path：测试设置文件；id：动作 ID；keys：PortableText 形式的按键，传 nullptr 表示删除该覆盖值。
    void seedShortcut(const QString& path, const char* id, const char* keys)
    {
        QSettings seed(path, QSettings::IniFormat);            // seed：直接写设置文件，模拟升级前留下的配置。
        const QString key = QStringLiteral("shortcuts/") + QString::fromLatin1(id);
        if (keys == nullptr)
        {
            seed.remove(key);
        }
        else
        {
            seed.setValue(key, QString::fromLatin1(keys));
        }
        seed.sync();
    }

    // commandOf 作用：从登记表快照里取出指定动作；找不到时返回空动作（id 为空）。
    ks::ui::ShortcutRegistry::Command commandOf(const ks::ui::ShortcutRegistry& registry, const QString& id)
    {
        for (const auto& command : registry.snapshot())
        {
            if (command.id == id)
            {
                return command;
            }
        }
        return {};
    }

    // shortcutConflictTests 作用：验证新默认键与旧版本保存的自定义绑定冲突时的裁决：
    // 自定义绑定优先、与登记先后无关、暂停的默认键不写设置、占用解除后自动恢复、固定手势不让位、默认键之间不裁决。
    // 入参 path：与 shortcutTests 共用的测试设置文件（本函数的动作 ID 都以 conflict. 开头，互不干扰）。
    void shortcutConflictTests(const QString& path)
    {
        using ks::ui::ShortcutRegistry;
        using State = ShortcutRegistry::ConflictState;
        QString error;   // error：改绑失败时的提示文字。
        const QKeySequence ctrlI("Ctrl+I");   // ctrlI：旧版本里用户给“结束进程”设的键，也是新版本“展开详情”的默认键。

        // 场景一：用户自定义的动作先登记，新版本的默认键后登记（进程列表 Ctrl+I 的真实顺序）。
        seedShortcut(path, "conflict.terminate", "Ctrl+I");
        ShortcutRegistry upgraded(nullptr, path);
        check(upgraded.define({"conflict.terminate", "Terminate", "process", {}, QKeySequence("Alt+E"), {}}), "conflict: define customised command");
        check(upgraded.define({"conflict.toggle", "Toggle", "process", {}, ctrlI, {}}), "conflict: define new default after it");
        check(upgraded.binding("conflict.terminate") == ctrlI, "conflict: saved custom binding keeps its key");
        check(upgraded.binding("conflict.toggle").isEmpty(), "conflict: clashing new default is disabled");
        const ShortcutRegistry::Command toggle = commandOf(upgraded, "conflict.toggle");
        check(toggle.conflictState == State::DefaultSuspended && toggle.blockedBinding == ctrlI
            && toggle.conflictIds == QStringList{QStringLiteral("conflict.terminate")}, "conflict: suspended default records key and owner");
        check(!QSettings(path, QSettings::IniFormat).contains("shortcuts/conflict.toggle"), "conflict: suspended default is not persisted");
        QObject toggleOwner;
        QKeySequence toggleApplied = ctrlI;   // toggleApplied：后创建的真实目标收到的绑定。
        upgraded.attach("conflict.toggle", &toggleOwner, [&](const QKeySequence& keys, QString*) { toggleApplied = keys; return true; });
        check(toggleApplied.isEmpty(), "conflict: target created later receives the empty binding");
        QKeyEvent ctrlIEvent(QEvent::KeyPress, Qt::Key_I, Qt::ControlModifier);
        check(!upgraded.matches("conflict.toggle", &ctrlIEvent) && upgraded.matches("conflict.terminate", &ctrlIEvent),
            "conflict: only the saved binding answers the key");
        check(!upgraded.restoreDefault("conflict.toggle", &error) && !error.isEmpty(), "conflict: default cannot be restored while occupied");

        // 场景二：登记顺序反过来（默认键先登记且已有目标），结果必须与场景一相同。
        ShortcutRegistry reversed(nullptr, path);
        check(reversed.define({"conflict.toggle", "Toggle", "process", {}, ctrlI, {}}), "conflict: define default first");
        QObject reversedOwner;
        QKeySequence reversedApplied;   // reversedApplied：默认键先登记时其目标当前持有的绑定。
        reversed.attach("conflict.toggle", &reversedOwner, [&](const QKeySequence& keys, QString*) { reversedApplied = keys; return true; });
        check(reversedApplied == ctrlI, "conflict: default applied before the customised command exists");
        check(reversed.define({"conflict.terminate", "Terminate", "process", {}, QKeySequence("Alt+E"), {}}), "conflict: define customised command second");
        check(reversed.binding("conflict.terminate") == ctrlI && reversed.binding("conflict.toggle").isEmpty(),
            "conflict: result does not depend on definition order");
        check(reversedApplied.isEmpty(), "conflict: existing target of the yielding default is cleared");

        // 场景三：占用者改回自己的默认键后，暂停的默认键自动恢复，仍然不写设置。
        check(reversed.rebind("conflict.terminate", QKeySequence("Alt+E"), &error), "conflict: owner moves to another key");
        check(reversed.binding("conflict.toggle") == ctrlI && reversedApplied == ctrlI, "conflict: suspended default resumes once free");
        check(commandOf(reversed, "conflict.toggle").conflictState == State::None, "conflict: resumed default clears the marker");
        check(!QSettings(path, QSettings::IniFormat).contains("shortcuts/conflict.toggle"), "conflict: resumed default still has no override");

        // 场景四：用户为暂停的动作另选按键，保存后冲突标记清除。
        check(upgraded.rebind("conflict.toggle", QKeySequence("Ctrl+K"), &error), "conflict: suspended command accepts another key");
        check(toggleApplied == QKeySequence("Ctrl+K") && commandOf(upgraded, "conflict.toggle").conflictState == State::None,
            "conflict: choosing another key clears the marker");
        check(QSettings(path, QSettings::IniFormat).value("shortcuts/conflict.toggle").toString() == QStringLiteral("Ctrl+K"),
            "conflict: the chosen key is persisted");

        // 场景五：用户明确清除暂停的动作，空绑定被保存，冲突标记清除。
        seedShortcut(path, "conflict.terminate", "Ctrl+I");
        seedShortcut(path, "conflict.toggle", nullptr);
        ShortcutRegistry cleared(nullptr, path);
        cleared.define({"conflict.terminate", "Terminate", "process", {}, QKeySequence("Alt+E"), {}});
        cleared.define({"conflict.toggle", "Toggle", "process", {}, ctrlI, {}});
        check(cleared.rebind("conflict.toggle", {}, &error), "conflict: suspended command can be cleared explicitly");
        const QSettings afterClear(path, QSettings::IniFormat);   // afterClear：清除后重新读取的设置。
        check(afterClear.contains("shortcuts/conflict.toggle") && afterClear.value("shortcuts/conflict.toggle").toString().isEmpty()
            && commandOf(cleared, "conflict.toggle").conflictState == State::None, "conflict: explicit clear is saved and replaces the marker");

        // 场景六：两个已保存的自定义绑定冲突，已生效的一方保留，另一方等待且设置值保留，占用解除后恢复。
        seedShortcut(path, "conflict.first", "Ctrl+J");
        seedShortcut(path, "conflict.second", "Ctrl+J");
        ShortcutRegistry saved(nullptr, path);
        saved.define({"conflict.first", "First", "page", {}, QKeySequence("Ctrl+1"), {}});
        saved.define({"conflict.second", "Second", "page", {}, QKeySequence("Ctrl+2"), {}});
        const ShortcutRegistry::Command second = commandOf(saved, "conflict.second");
        check(saved.binding("conflict.first") == QKeySequence("Ctrl+J") && second.binding.isEmpty()
            && second.conflictState == State::SavedBindingRejected && second.blockedBinding == QKeySequence("Ctrl+J"),
            "conflict: later saved binding waits behind the active one");
        check(QSettings(path, QSettings::IniFormat).value("shortcuts/conflict.second").toString() == QStringLiteral("Ctrl+J"),
            "conflict: waiting saved binding stays in settings");
        check(saved.rebind("conflict.first", QKeySequence("Ctrl+3"), &error) && saved.binding("conflict.second") == QKeySequence("Ctrl+J"),
            "conflict: waiting saved binding resumes after the owner moves");

        // 场景七：固定手势后登记，与它冲突的自定义绑定让位（目标同步清空），固定手势保留。
        seedShortcut(path, "conflict.custom", "Ctrl+Alt+F11");
        ShortcutRegistry recovery(nullptr, path);
        recovery.define({"conflict.custom", "Custom", "page", {}, QKeySequence("Ctrl+4"), {}});
        QObject customOwner;
        QKeySequence customApplied;   // customApplied：自定义绑定目标当前持有的绑定。
        recovery.attach("conflict.custom", &customOwner, [&](const QKeySequence& keys, QString*) { customApplied = keys; return true; });
        ShortcutRegistry::Command fixed{"conflict.fixed", "Fixed", "system", "Fixed recovery", QKeySequence("Ctrl+Alt+F11"), {}};
        fixed.editable = false;
        check(recovery.define(fixed), "conflict: define fixed gesture after a saved binding");
        check(recovery.binding("conflict.fixed") == QKeySequence("Ctrl+Alt+F11") && recovery.binding("conflict.custom").isEmpty()
            && customApplied.isEmpty(), "conflict: fixed gesture wins over the saved binding");
        check(commandOf(recovery, "conflict.custom").conflictState == State::SavedBindingRejected, "conflict: saved binding behind a fixed gesture is marked");

        // 场景八：两个默认键相同的动作不裁决，保持以往行为（由目录设计和 Qt 作用域区分）。
        ShortcutRegistry overlapping(nullptr, path);
        overlapping.define({"conflict.d1", "D1", "process", {}, QKeySequence("Ctrl+U"), {}});
        overlapping.define({"conflict.d2", "D2", "process", {}, QKeySequence("Ctrl+U"), {}});
        check(overlapping.binding("conflict.d1") == QKeySequence("Ctrl+U") && overlapping.binding("conflict.d2") == QKeySequence("Ctrl+U")
            && commandOf(overlapping, "conflict.d2").conflictState == State::None, "conflict: overlapping defaults are left unchanged");
    }
    void taskTests(const QString& path)
    {
        using ks::ui::BackgroundTaskRegistry;
        BackgroundTaskRegistry registry(nullptr, path);
        QTimer timer;
        timer.setInterval(5);
        BackgroundTaskRegistry::Policy policy;
        policy.minimumIntervalMs = 1;
        policy.maximumIntervalMs = 200;
        bool eligible = true, inFlight = false;
        policy.eligible = [&]() { return eligible; };
        policy.inFlight = [&]() { return inFlight; };
        check(registry.addTimer("sample", "Sample", "Test", &timer, policy), "register existing timer");
        check(!timer.isActive(), "registration never starts business task");
        check(registry.addTimer("sample", "Sample", "Test", &timer, policy), "idempotent registration");
        QTimer duplicate;
        check(!registry.addTimer("sample", "Duplicate", "Test", &duplicate, policy), "reject duplicate singleton task");
        int duplicateDispatches = 0;
        QObject::connect(&duplicate, &QTimer::timeout, [&]() { ++duplicateDispatches; });
        duplicate.start(1); pump(15);
        check(duplicateDispatches == 0 && !duplicate.isActive(), "rejected duplicate cannot create a second polling loop");
        timer.start(); pump(35);
        auto before = registry.snapshot().front().dispatches;
        check(before > 0, "observe real timer dispatches");
        QString error;
        check(registry.setPaused("sample", true, &error), "pause existing task");
        pump(25);
        check(registry.snapshot().front().dispatches == before && !timer.isActive(), "paused task produces no callbacks");
        timer.start(); pump(25);
        check(registry.snapshot().front().dispatches == before && !timer.isActive(), "owner restart cannot bypass explicit pause");
        check(registry.setInterval("sample", 15, &error) && !timer.isActive(), "interval edit does not unpause");
        check(registry.setPaused("sample", false, &error), "resume task");
        pump(35);
        check(registry.snapshot().front().dispatches > before, "resumed task dispatches");
        inFlight = true;
        check(registry.snapshot().front().inFlight, "in-flight state comes from business owner");
        check(!registry.setInterval("sample", 0, &error) && timer.interval() == 15, "reject busy-loop interval without mutation");
        check(!registry.setInterval("sample", 201, &error), "enforce maximum interval");
        registry.setPaused("sample", true);
        eligible = false;
        registry.setPaused("sample", false);
        check(!timer.isActive(), "resume respects owner eligibility");
        BackgroundTaskRegistry fresh(nullptr, path);
        QTimer reloaded; reloaded.setInterval(5);
        fresh.addTimer("sample", "Sample", "Test", &reloaded, policy);
        check(reloaded.interval() == 15 && !reloaded.isActive(), "persisted interval restored without starting task");
        check(registry.restoreDefault("sample", &error) && timer.interval() == 5, "restore timer default");
        check(!QSettings(path, QSettings::IniFormat).contains("polling/sample"), "default timer removes persisted override");
        policy.canPause = false; policy.canChangeInterval = false; policy.restriction = "Critical drain";
        duplicate.setInterval(10);
        check(registry.addTimer("protected", "Protected", "Test", &duplicate, policy), "register protected task");
        check(!registry.setPaused("protected", true, &error) && !error.isEmpty(), "protected task refuses pause with reason");
        check(!registry.setInterval("protected", 50, &error), "protected task refuses interval change");
        QTimer once; once.setSingleShot(true);
        check(!registry.addTimer("once", "Once", "Test", &once, policy), "one-shot work is not misclassified as persistent polling");
        auto* temporary = new QTimer;
        temporary->setInterval(10);
        policy.allowMultipleInstances = true;
        check(registry.addTimer("temporary", "Temporary", "Test", temporary, policy), "temporary instance is registered");
        const int count = registry.snapshot().size();
        delete temporary;
        check(registry.snapshot().size() == count - 1, "owner destruction removes its task");
        check(!registry.setPaused("missing", true, &error), "stale task identity is rejected");
        auto* nativeOwner = new QObject;
        bool nativeRunning = true, nativePaused = false;
        check(registry.addExternal("native", "Native", "Test", nativeOwner,
            {[&]() { return nativeRunning; }, [&]() { return nativePaused; },
             [&](bool paused) { nativePaused = paused; return true; }}, "Native lifecycle"), "register native event task");
        check(registry.setPaused("native", true, &error) && nativePaused, "native pause delegates to business flow");
        check(registry.isPaused("native"), "native paused state is read back");
        check(registry.setPaused("native", false, &error) && !nativePaused, "native resume uses same flow");
        nativeRunning = false;
        check(!registry.setPaused("native", true, &error), "inactive native task cannot be started by Pause");
        check(!registry.setInterval("native", 100, &error), "event task does not invent a polling interval");
        const int nativeCount = registry.snapshot().size();
        delete nativeOwner;
        check(registry.snapshot().size() == nativeCount - 1, "native task is removed with its owner");
    }

    thread_local std::uint64_t cpuClock = 0;
    thread_local bool cpuClockValid = true;
    std::atomic_int cpuClockReads{0};
    ks::ui::TaskCpuReading testCpuClock() { ++cpuClockReads; return {cpuClock, cpuClockValid}; }

    void cpuAccountingTests()
    {
        using namespace ks::ui;
        auto session = std::make_shared<TaskCpuSession>(&testCpuClock);
        auto parent = std::make_shared<TaskCpuCounter>(session);
        auto child = std::make_shared<TaskCpuCounter>(session);
        cpuClock = 0;
        {
            TaskCpuScope first(parent);
            cpuClock += 10;
            { TaskCpuScope second(child); cpuClock += 20; }
            { TaskCpuScope unrelated; cpuClock += 100; check(!TaskCpuScope::capture(), "nested unrelated event clears attribution"); }
            cpuClock += 30;
        }
        check(parent->snapshot().time100ns[0] == 40 && child->snapshot().time100ns[0] == 20, "nested CPU is exclusive and unrelated work excluded");
        check(!TaskCpuScope::hasCurrent(), "scope restores thread attribution");
        {
            TaskCpuScope scope(parent);
            auto worker = TaskCpuScope::wrap(TaskCpuPhase::Worker, [] { cpuClock += 50; });
            std::thread(std::move(worker)).join();
        }
        check(parent->snapshot().time100ns[1] == 50 && parent->snapshot().samples[1] == 1, "worker token attributes work on another thread");
        cpuClockValid = false;
        { TaskCpuScope failed(child); }
        cpuClockValid = true;
        check(child->snapshot().unavailable[0] == 1 && child->snapshot().samples[0] == 1, "failed CPU query is not a zero sample");
        const auto before = parent->snapshot();
        {
            TaskCpuScope pending(parent);
            cpuClock += 50;
            session->stop();
            cpuClock += 50;
        }
        check(parent->snapshot().time100ns == before.time100ns && parent->inFlight == 0, "stop freezes statistics and retires in-flight scope");
        const int reads = cpuClockReads;
        { TaskCpuScope stopped(parent); }
        { TaskCpuScope empty; }
        check(cpuClockReads == reads, "disabled analysis reads no clocks");
    }

    void nativeCpuTests()
    {
        using namespace ks::ui;
        auto& registry = BackgroundTaskRegistry::instance();
        QTimer timer;
        timer.setInterval(10);
        BackgroundTaskRegistry::Policy policy;
        policy.minimumIntervalMs = 1;
        check(registry.addTimer("cpu.native_test", "CPU test", "Test", &timer, policy), "register CPU test timer");
        QObject nativeOwner;
        registry.addExternal("cpu.native_external", "External", "Test", &nativeOwner, {[] { return true; }, {}, {}}, {});
        registry.startCpuAnalysis();
        auto token = registry.cpuToken("cpu.native_test");
        check(token && !registry.cpuToken("cpu.native_external"), "unadapted native sessions have no fabricated CPU counter");
        {
            TaskCpuScope busy(token, TaskCpuPhase::Worker);
            QElapsedTimer clock; clock.start();
            volatile std::uint64_t accumulator = 1;
            while (clock.elapsed() < 120) for (int i = 0; i < 10000; ++i) accumulator = accumulator * 3 + 1;
        }
        const auto busyCpu = token->snapshot().time100ns[1];
        { TaskCpuScope wait(token, TaskCpuPhase::Worker); QThread::msleep(60); }
        const auto sleepingCpu = token->snapshot().time100ns[1] - busyCpu;
        check(busyCpu > 0 && busyCpu > sleepingCpu, "real Windows thread CPU distinguishes computation from sleep");
        timer.start(); pump(35); timer.stop();
        check(token->snapshot().samples[0] > 0, "actual registered Qt timer dispatch is measured through notify");
        QObject owner;
        AsyncOperation operation(&owner);
        bool applied = false;
        {
            TaskCpuScope dispatch(token);
            operation.submit<int, int>(42, [](int value, const AsyncOperationToken&) { return value; },
                [&](int value, std::uint64_t) { applied = value == 42; return true; }, [](std::exception_ptr) {});
        }
        QElapsedTimer deadline; deadline.start();
        while (!applied && deadline.elapsed() < 2000) pump(5);
        check(applied && token->snapshot().samples[1] >= 3 && token->snapshot().samples[2] > 0,
            "shared async worker and UI commit retain the requesting task identity");
        const auto summary = registry.cpuAnalysis();
        check(summary.active && summary.processAvailable && summary.processCpuMs > 0 && summary.processCpuPercent >= 0,
            "process CPU summary uses real process times and elapsed interval");
        registry.stopCpuAnalysis();
        const auto stopped = registry.cpuAnalysis();
        pump(5);
        check(!registry.cpuAnalysisEnabled() && !stopped.active && registry.cpuAnalysis().seconds == stopped.seconds,
            "stopped process summary is frozen");
        registry.startCpuAnalysis();
        check(registry.cpuToken("cpu.native_test") != token && registry.cpuToken("cpu.native_test")->snapshot().samples[0] == 0,
            "restart creates a clean measurement epoch");
        const auto old = token->snapshot();
        { TaskCpuScope stale(token); }
        check(token->snapshot().samples == old.samples, "late old worker cannot pollute a restarted measurement");
        registry.stopCpuAnalysis();
    }

    void rescueLaunchFeedbackTests()
    {
        std::atomic<DWORD> error{0};
        std::atomic_int started{0}, finished{0};
        SosHotkeyLauncher launcher(QCoreApplication::applicationFilePath(),
            [&](DWORD code) { error.store(code); }, [&](bool active) { if (active) ++started; else ++finished; });
        check(launcher.start(false), "menu dispatcher can start without installing a keyboard hook");
        launcher.requestLaunch();
        QElapsedTimer deadline; deadline.start();
        while (!error.load() && deadline.elapsed() < 5000) QThread::msleep(5);
        check(started.load() == 1 && finished.load() == 1, "real child process completion releases the pending state");
        check(error.load() == ERROR_NOT_READY, "child startup failure is delivered to the caller");
        error.store(0);
        launcher.requestLaunch(); deadline.restart();
        while (!error.load() && deadline.elapsed() < 5000) QThread::msleep(5);
        check(started.load() == 2 && error.load() == ERROR_NOT_READY, "failed launch can be retried immediately");
        launcher.stop();
    }
}
int main(int argc, char** argv)
{
    RuntimeTestApplication app(argc, argv);
    // 真实子进程验证自启动参数：监护入口只携带标记，客户端路径由进程自身确定。
    const QStringList arguments = app.arguments();
    const QString hostArgument = QString::fromWCharArray(ks::rescue::kHostArgument);
    if (arguments.contains(hostArgument))
    {
        return arguments.size() == 2 && arguments[1] == hostArgument
            ? ERROR_NOT_READY : ERROR_INVALID_PARAMETER;
    }
    const QDir directory(QCoreApplication::applicationDirPath());
    const QString shortcuts = directory.filePath("RuntimeControlTests.shortcuts.ini");
    const QString polling = directory.filePath("RuntimeControlTests.polling.ini");
    if (QFile::exists(shortcuts) || QFile::exists(polling))
    {
        std::printf("Test settings already exist in the fixed output directory; refusing to overwrite.\n");
        return 2;
    }
    check(directory.exists(), "fixed test output directory");
    shortcutTests(shortcuts);
    shortcutConflictTests(shortcuts);
    taskTests(polling);
    cpuAccountingTests();
    nativeCpuTests();
    rescueLaunchFeedbackTests();
    check(QFile::remove(shortcuts), "remove owned shortcut test settings");
    check(QFile::remove(polling), "remove owned polling test settings");
    std::printf("RUNTIME_CONTROL_TESTS=%s checks=%d failures=%d\n", failures ? "FAIL" : "PASS", checks, failures);
    return failures ? 1 : 0;
}
