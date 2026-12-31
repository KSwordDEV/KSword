#include "BehaviorAnalysisLogicHost.h"
#include "BehaviorAnalysisWorkspace.h"
#include "../ArkDriverClient/ArkDriverClient.h"
#include "../Framework/BackgroundTaskRegistry.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncCleanupRegistry.h"
#include "../UI/McpLocalBridge.h"
#include "../UI/RetainedCleanupJob.h"
#include "../UI/StandardWidgetTheme.h"
#include "../UI/StructuredFieldView.h"

#include <QApplication>
#include <QComboBox>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSaveFile>
#include <QStringList>
#include <QTimer>
#include <QWinEventNotifier>
#include <Windows.h>
#include <shellapi.h>
#include <cstdio>
#include <cwchar>
#include <cstring>
#include <cmath>
#include <utility>

namespace ks::behavior_analysis
{
    namespace
    {
        constexpr auto kLogicSwitch = L"--behavior-analysis-logic-mcp";

        struct EventHandle
        {
            HANDLE value = nullptr;
            ~EventHandle() { if (value) ::CloseHandle(value); }
        };

        int Reject(const QString& reason)
        {
            // 启动早期也使用原文翻译入口；Qt尚未创建时保留中文源文，不读取启动偏好。
            const auto message = ks::i18n::sourceText(QStringLiteral("BehaviorAnalysis Qt 逻辑入口：%1"))
                .arg(ks::i18n::sourceText(reason)).toUtf8();
            std::fprintf(stderr, "%s\n", message.constData());
            return ERROR_INVALID_PARAMETER;
        }

        // 只写本次固定Release目录的小型宿主回执；此文档不表示项目加载或业务验收通过。
        bool SaveHost(const QString& path, const QJsonObject& document)
        {
            QSaveFile output(path);
            const QByteArray bytes = QJsonDocument(document).toJson(QJsonDocument::Indented);
            return output.open(QIODevice::WriteOnly) && output.write(bytes) == bytes.size() && output.commit();
        }

        // 直接分页读取真实共享字段视图的唯一规范文档，不解析标签/复制状态，也不发起业务查询。
        QJsonObject ReadFieldDocument(QObject* object, const QJsonObject& options)
        {
            const auto invalid = [](const QString& code) {
                return QJsonObject{{QStringLiteral("status"), QStringLiteral("error")},
                    {QStringLiteral("data"), QJsonObject{}},
                    {QStringLiteral("error"), QJsonObject{{QStringLiteral("code"), code}}}};
            };
            auto* fields = qobject_cast<ks::ui::StructuredFieldView*>(object);
            if (!fields) return invalid(QStringLiteral("unsupported_control"));
            for (const auto& key : options.keys())
                if (key != QStringLiteral("offset") && key != QStringLiteral("length") && key != QStringLiteral("revision"))
                    return invalid(QStringLiteral("invalid_params"));
            const auto number = [&](const QString& key, int fallback, int maximum) -> int {
                const auto value = options.value(key);
                if (value.isUndefined()) return fallback;
                const double result = value.toDouble(-1);
                return value.isDouble() && std::isfinite(result) && result >= 0 && result <= maximum &&
                    std::floor(result) == result ? static_cast<int>(result) : -1;
            };
            const int offset = number(QStringLiteral("offset"), 0, 16 * 1024 * 1024);
            const int length = number(QStringLiteral("length"), 16384, 65536);
            if (offset < 0 || length <= 0) return invalid(QStringLiteral("invalid_params"));
            const QString revision = QString::number(fields->documentRevision());
            if (options.contains(QStringLiteral("revision")) &&
                (!options.value(QStringLiteral("revision")).isString() ||
                    options.value(QStringLiteral("revision")).toString() != revision))
                return invalid(QStringLiteral("stale_revision"));
            const QString text = fields->plainText(); // 规范文档当前语言投影；隐藏卡片不影响完整正文。
            if (offset > text.size()) return invalid(QStringLiteral("invalid_params"));
            const QString slice = text.mid(offset, length);
            const qsizetype next = offset + slice.size();
            return QJsonObject{{QStringLiteral("status"), QStringLiteral("ok")},
                {QStringLiteral("data"), QJsonObject{
                    {QStringLiteral("adapter"), QStringLiteral("structured_field_document")},
                    {QStringLiteral("source"), QStringLiteral("production_field_document")},
                    {QStringLiteral("revision"), revision}, {QStringLiteral("offset"), offset},
                    {QStringLiteral("total_length"), static_cast<qint64>(text.size())},
                    {QStringLiteral("next_offset"), static_cast<qint64>(next)},
                    {QStringLiteral("has_more"), next < text.size()}, {QStringLiteral("text"), slice}}}};
        }

        // 普通snapshot只列前64项；显式分页读取原起点选择器的已加载模型及其真实强身份。
        QJsonObject ReadProcessCandidates(QObject* object, const QJsonObject& options)
        {
            const auto invalid = [](const QString& code) {
                return QJsonObject{{QStringLiteral("status"), QStringLiteral("error")},
                    {QStringLiteral("data"), QJsonObject{}},
                    {QStringLiteral("error"), QJsonObject{{QStringLiteral("code"), code}}}};
            };
            const auto* combo = qobject_cast<QComboBox*>(object);
            if (!combo || combo->objectName() != QStringLiteral("behavior_analysis_start_process"))
                return invalid(QStringLiteral("unsupported_control"));
            for (const auto& key : options.keys())
                if (key != QStringLiteral("offset") && key != QStringLiteral("count") &&
                    key != QStringLiteral("pid") && key != QStringLiteral("creation_filetime"))
                    return invalid(QStringLiteral("invalid_params"));
            const auto number = [&](const QString& key, int fallback, int maximum) -> int {
                const auto value = options.value(key);
                if (value.isUndefined()) return fallback;
                const double result = value.toDouble(-1);
                return value.isDouble() && std::isfinite(result) && result >= 0 && result <= maximum &&
                    std::floor(result) == result ? static_cast<int>(result) : -1;
            };
            const int offset = number(QStringLiteral("offset"), 0, 1000000);
            const int limit = number(QStringLiteral("count"), 64, 128);
            quint32 filterPid = 0;
            if (options.contains(QStringLiteral("pid")))
            {
                const auto value = options.value(QStringLiteral("pid"));
                const double pid = value.toDouble(-1);
                if (!value.isDouble() || !std::isfinite(pid) || std::floor(pid) != pid || pid <= 0 || pid > MAXDWORD)
                    return invalid(QStringLiteral("invalid_params"));
                filterPid = static_cast<quint32>(pid);
            }
            std::optional<quint64> filterCreation;
            if (options.contains(QStringLiteral("creation_filetime")))
            {
                const auto value = options.value(QStringLiteral("creation_filetime"));
                const QString text = value.toString();
                bool parsed = false;
                const auto creation = text.toULongLong(&parsed);
                if (!filterPid || !value.isString() || !parsed || !creation ||
                    !QRegularExpression(QStringLiteral("^[0-9]{1,20}$")).match(text).hasMatch())
                    return invalid(QStringLiteral("invalid_params"));
                filterCreation = creation;
            }
            const int count = combo->count();
            if (offset < 0 || offset > count || limit <= 0) return invalid(QStringLiteral("invalid_params"));
            QJsonArray rows;
            const auto row = [combo](int index) {
                return QJsonObject{{QStringLiteral("index"), index},
                    {QStringLiteral("text"), combo->itemText(index)},
                    {QStringLiteral("pid"), static_cast<qint64>(combo->itemData(index).toUInt())},
                    {QStringLiteral("creationFileTime"), QString::number(combo->itemData(index, Qt::UserRole + 3).toULongLong())}};
            };
            int next = offset;
            for (; next < count && rows.size() < limit; ++next)
            {
                if (filterPid && combo->itemData(next).toUInt() != filterPid) continue;
                if (filterCreation && combo->itemData(next, Qt::UserRole + 3).toULongLong() != *filterCreation) continue;
                rows.append(row(next));
            }
            const int selected = combo->currentIndex();
            const QJsonValue selection = selected >= 0 && combo->currentText() == combo->itemText(selected)
                ? QJsonValue(row(selected)) : QJsonValue(QJsonValue::Null);
            return QJsonObject{{QStringLiteral("status"), QStringLiteral("ok")},
                {QStringLiteral("data"), QJsonObject{
                    {QStringLiteral("adapter"), QStringLiteral("behavior_analysis_process_candidates")},
                    {QStringLiteral("source"), QStringLiteral("production_process_candidate_model")},
                    {QStringLiteral("offset"), offset}, {QStringLiteral("item_count"), count},
                    {QStringLiteral("next_offset"), next}, {QStringLiteral("has_more"), next < count},
                    {QStringLiteral("current_selection"), selection}, {QStringLiteral("rows"), rows}}}};
        }
    }

    std::optional<int> RunBehaviorAnalysisLogicHostIfRequested(int& argc, char** argv)
    {
        bool requested = false;
        for (int index = 1; index < argc; ++index)
            requested = requested || (argv[index] && ::_stricmp(argv[index], "--behavior-analysis-logic-mcp") == 0);
        if (!requested) return std::nullopt;
        ksword::ark::DriverClient::disableR0ForProcess();
        int wideCount = 0;
        LPWSTR* wide = ::CommandLineToArgvW(::GetCommandLineW(), &wideCount);
        if (!wide) return Reject(QStringLiteral("无法解析请求的 Qt 逻辑命令行。"));
        QStringList arguments;
        for (int index = 1; index < wideCount; ++index)
        {
            arguments.append(QString::fromWCharArray(wide[index]));
        }
        ::LocalFree(wide);

        // 所有拒绝也留在此分支；不能因参数错误回退到可能自动加载驱动的正常主程序。
        QString project, plugins, runName, stopEvent;
        bool seenSwitch = false;
        for (int index = 0; index < arguments.size(); ++index)
        {
            const QString key = arguments.at(index);
            if (key.compare(QString::fromWCharArray(kLogicSwitch), Qt::CaseInsensitive) == 0)
            {
                if (seenSwitch) return Reject(QStringLiteral("重复指定 Qt 逻辑入口开关。"));
                seenSwitch = true;
                continue;
            }
            QString* destination = key == QStringLiteral("--logic-project") ? &project :
                key == QStringLiteral("--logic-qt-plugins") ? &plugins :
                key == QStringLiteral("--logic-run-name") ? &runName :
                key == QStringLiteral("--logic-stop-event") ? &stopEvent : nullptr;
            if (!destination || !destination->isEmpty() || ++index >= arguments.size())
                return Reject(QStringLiteral("Qt 逻辑入口参数未知、重复或不完整。"));
            *destination = arguments.at(index);
        }
        const QRegularExpression validRun(QStringLiteral("^[A-Za-z0-9][A-Za-z0-9_-]{0,47}$"));
        const QRegularExpression validEvent(QStringLiteral("^Local\\\\KSwordBehaviorAnalysisQtLogic-[a-f0-9]{32}$"));
        if (!validRun.match(runName).hasMatch() || !validEvent.match(stopEvent).hasMatch())
            return Reject(QStringLiteral("Qt 逻辑入口需要有效运行名称和本次已创建的停止事件。"));
        const QFileInfo manifest(project), pluginDirectory(plugins);
        if (!manifest.isAbsolute() || !manifest.isFile() ||
            manifest.fileName().compare(QStringLiteral("project.ksaproj"), Qt::CaseInsensitive) != 0)
            return Reject(QStringLiteral("逻辑项目必须是现有 project.ksaproj 的绝对路径。"));
        if (!pluginDirectory.isAbsolute() || !pluginDirectory.isDir() ||
            !QFileInfo::exists(QDir(plugins).filePath(QStringLiteral("qoffscreen.dll"))))
            return Reject(QStringLiteral("需要包含 qoffscreen.dll 的现有 Qt 平台插件目录。"));
        EventHandle event{::OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE,
            reinterpret_cast<LPCWSTR>(stopEvent.utf16()))};
        if (!event.value) return Reject(QStringLiteral("无法打开调用方的本次停止事件。"));

        // 双重限定平台；不创建MainWindow、splash、启动偏好、提权代理、SCM或输入桌面切换。
        qputenv("QT_QPA_PLATFORM", QByteArrayLiteral("offscreen"));
        qputenv("QT_QPA_PLATFORM_PLUGIN_PATH", pluginDirectory.canonicalFilePath().toUtf8());
        QApplication application(argc, argv);
        application.setQuitOnLastWindowClosed(false);
        application.setProperty("ksword_behavior_analysis_r3_logic_only", true);
        if (QGuiApplication::platformName() != QStringLiteral("offscreen"))
            return Reject(QStringLiteral("未能选择 Qt offscreen 平台。"));
        ks::ui::InstallStandardWidgetTheme(&application);
        QString languageIssue;
        (void)ks::i18n::LanguageManager::instance().initialize(QStringLiteral("zh-CN"), &languageIssue);

        const QDir release(QCoreApplication::applicationDirPath());
        const QString relative = QStringLiteral("BehaviorAnalysisQtLogicValidation/") + runName;
        if (!release.mkpath(relative)) return Reject(QStringLiteral("无法创建固定 Release 验收目录。"));
        const QString recordPath = release.filePath(relative + QStringLiteral("/host.json"));
        if (QFileInfo::exists(recordPath)) return Reject(QStringLiteral("宿主记录已存在，请使用新的运行名称。"));
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!::GetProcessTimes(::GetCurrentProcess(), &created, &exited, &kernel, &user))
            return Reject(QStringLiteral("无法读取宿主进程的创建身份。"));
        const quint64 creation = (static_cast<quint64>(created.dwHighDateTime) << 32) | created.dwLowDateTime;

        BehaviorAnalysisWorkspace workspace(nullptr); // 正式页面、模型、信号槽、异步采集owner及归档均为生产实现。
        workspace.setObjectName(QStringLiteral("behavior_analysis_logic_workspace"));
        workspace.setAttribute(Qt::WA_DontShowOnScreen);
        workspace.resize(1280, 900);
        ks::ui::McpLocalBridge bridge(&workspace, []() {
            return QJsonArray{QJsonObject{{QStringLiteral("id"), QStringLiteral("behavior-analysis")},
                {QStringLiteral("title"), ks::i18n::sourceText(QStringLiteral("行为分析"))}, {QStringLiteral("initialized"), true}}};
        }, [&workspace](const QString& id) -> QWidget* {
            return id == QStringLiteral("behavior-analysis") ? &workspace : nullptr;
        });
        bridge.registerReadAdapter(ks::ui::StructuredFieldView::staticMetaObject.className(), ReadFieldDocument);
        bridge.registerReadAdapter(QComboBox::staticMetaObject.className(), ReadProcessCandidates);
        if (!bridge.start()) return Reject(QStringLiteral("无法启动现有本地 MCP 桥。"));
        QJsonObject record{{QStringLiteral("schema"), QStringLiteral("ksword-behavior-analysis-qt-logic-host-v1")},
            {QStringLiteral("pid"), static_cast<qint64>(::GetCurrentProcessId())},
            {QStringLiteral("creationFileTime"), QString::number(creation)},
            {QStringLiteral("executable"), QCoreApplication::applicationFilePath()},
            {QStringLiteral("project"), manifest.canonicalFilePath()},
            {QStringLiteral("runName"), runName}, {QStringLiteral("stopEvent"), stopEvent},
            {QStringLiteral("endpoint"), bridge.endpoint()},
            {QStringLiteral("platform"), QGuiApplication::platformName()},
            {QStringLiteral("platformPlugins"), pluginDirectory.canonicalFilePath()},
            {QStringLiteral("r0IoDisabled"), ksword::ark::DriverClient::r0DisabledForProcess()},
            {QStringLiteral("networkActionsDisabled"), IsBehaviorAnalysisR3LogicMode()},
            {QStringLiteral("visualValidation"), false}, {QStringLiteral("mainWindowConstructed"), false},
            {QStringLiteral("state"), QStringLiteral("ready")},
            {QStringLiteral("cleanupPending"), static_cast<qint64>(ks::ui::AsyncCleanupRegistry::global().pending())},
            {QStringLiteral("stopRequested"), false}, {QStringLiteral("eventLoopReturned"), false},
            {QStringLiteral("returnCode"), QJsonValue(QJsonValue::Null)},
            {QStringLiteral("cleanupComplete"), QJsonValue(QJsonValue::Null)}};
        if (!SaveHost(recordPath, record)) return Reject(QStringLiteral("无法保存初始宿主记录。"));

        QTimer shutdownPoll;
        shutdownPoll.setInterval(100);
        ks::ui::BackgroundTaskRegistry::Policy shutdownPolicy;
        shutdownPolicy.canPause = false;
        shutdownPolicy.canChangeInterval = false;
        shutdownPolicy.minimumIntervalMs = 100;
        shutdownPolicy.maximumIntervalMs = 100;
        if (!ks::ui::BackgroundTaskRegistry::instance().addTimer(
            QStringLiteral("monitor.behavior_analysis.logic_shutdown"), ks::i18n::sourceText(QStringLiteral("行为分析")),
            ks::i18n::sourceText(QStringLiteral("监控")), &shutdownPoll, std::move(shutdownPolicy)))
            return Reject(QStringLiteral("无法登记逻辑宿主的退出检查任务。"));
        bool stopping = false;
        bool recordFailed = false;
        QWinEventNotifier notifier(event.value);
        QObject::connect(&notifier, &QWinEventNotifier::activated, &application, [&](HANDLE) {
            ::ResetEvent(event.value);
            if (stopping)
            {
                ks::ui::RetryRetainedCleanupJobs(); // 第二次显式停止才重试原失败责任；不自动重复副作用。
                return;
            }
            stopping = true;
            record.insert(QStringLiteral("stopRequested"), true);
            record.insert(QStringLiteral("state"), QStringLiteral("stopping"));
            workspace.setEnabled(false); // 读桥保留，停止后不再接纳新的控件动作。
            ks::ui::AsyncCleanupRegistry::global().beginShutdown(); // 原owner STOP/清退与事务租约。
            record.insert(QStringLiteral("cleanupPending"), static_cast<qint64>(ks::ui::AsyncCleanupRegistry::global().pending()));
            recordFailed = !SaveHost(recordPath, record) || recordFailed;
            shutdownPoll.start();
        });
        QObject::connect(&shutdownPoll, &QTimer::timeout, &application, [&]() {
            const auto pending = ks::ui::AsyncCleanupRegistry::global().pending();
            const auto value = static_cast<qint64>(pending);
            const QString state = pending ? QStringLiteral("cleanup-pending") : QStringLiteral("exited");
            if (record.value(QStringLiteral("cleanupPending")).toInteger() != value ||
                record.value(QStringLiteral("state")).toString() != state)
            {
                record.insert(QStringLiteral("cleanupPending"), value);
                record.insert(QStringLiteral("state"), state);
                recordFailed = !SaveHost(recordPath, record) || recordFailed;
            }
            if (!pending)
            {
                shutdownPoll.stop();
                notifier.setEnabled(false);
                bridge.close();
                application.exit(recordFailed ? ERROR_WRITE_FAULT : ERROR_SUCCESS);
            }
        });
        workspace.show(); // offscreen+DontShowOnScreen只建立真实Qt逻辑visible，不创建输入桌面可见窗口。
        workspace.openProject(manifest.canonicalFilePath()); // 与正常文件选择器后的同一异步入口。
        const int result = application.exec();
        bridge.close();
        const auto remaining = ks::ui::AsyncCleanupRegistry::global().pending();
        record.insert(QStringLiteral("eventLoopReturned"), true);
        record.insert(QStringLiteral("returnCode"), result);
        record.insert(QStringLiteral("stopRequested"), stopping);
        record.insert(QStringLiteral("cleanupPending"), static_cast<qint64>(remaining));
        record.insert(QStringLiteral("cleanupComplete"), stopping
            ? QJsonValue(remaining == 0) : QJsonValue(QJsonValue::Null));
        record.insert(QStringLiteral("state"), stopping && !remaining
            ? QStringLiteral("eventloop-returned-after-cleanup") : QStringLiteral("eventloop-returned"));
        // 这是普通事件循环返回事实；原Popen等待者另记实际OS退出，异常/外部结束不能被此处追认。
        if (!SaveHost(recordPath, record)) return ERROR_WRITE_FAULT;
        return result;
    }
}
