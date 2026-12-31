#include "pch.h"
#include "MonitorAgent.h"
#include "core/MonitorDiagnostics.h"
#include "ApiMonitorDefinitionIdentity.h"
#include "core/MonitorCoverage.h"
#include "core/MonitorPipe.h"
#include "hook/HookEngine.h"
#include "hook/HookTargets.h"
#include "hook/ClipboardGuardCommon.h"
#include "hook/ClipboardGuardWin32u.h"
#include "../shared/evidence/BehaviorAnalysisEtwProvider.h"

#include <evntprov.h>

namespace apimon
{
    namespace
    {
        std::atomic_bool g_stopRequested{ false };     // g_stopRequested：全局停止标志。
        std::atomic_bool g_eventsPaused{ false };
        std::atomic<std::shared_ptr<const ks::winapi_monitor::MonitorThreadScope>> g_threadScope;
        struct ThreadScopeReader {
            HANDLE handle = nullptr;
            const ks::winapi_monitor::MonitorThreadScopeMapping* view = nullptr;
            std::uint64_t creation = 0, generation = 0;
            std::wstring session;
            ~ThreadScopeReader() { if (view) ::UnmapViewOfFile(view); if (handle) ::CloseHandle(handle); }
            bool Read(ks::winapi_monitor::MonitorThreadScopeSnapshot& value) const {
                return view && ks::winapi_monitor::ReadMonitorThreadScope(view, value) &&
                    ks::winapi_monitor::ValidMonitorThreadScope(value, ::GetCurrentProcessId(), creation, session);
            }
        };
        std::atomic<std::shared_ptr<const ThreadScopeReader>> g_scopeMapping;
        std::uint64_t g_scopeMappingGeneration = 0; // 仅worker更新；TLS缓存不保留退休映射。
        // 单独栈帧只在revision变化时分配固定列表；普通hook命中缓存不触发33KB栈探测。
        __declspec(noinline) bool ReadThreadScopeDecision(const ThreadScopeReader& reader, DWORD tid,
            std::uint64_t creation, std::uint64_t& revision, bool& allowed) {
            ks::winapi_monitor::MonitorThreadScopeSnapshot value;
            if (!reader.Read(value)) return false;
            const auto contains = [&](const auto& entries, DWORD count) {
                for (DWORD i = 0; i < count; ++i)
                    if (entries[i].tid == tid && entries[i].creation == creation) return true;
                return false;
            };
            revision = value.revision;
            allowed = !contains(value.excluded, value.excludedCount) &&
                (value.wholeProcess || contains(value.included, value.includedCount));
            return true;
        }
        bool OpenThreadScopeMapping(const MonitorConfig& config, std::wstring& error) {
            if (config.threadScopeMappingName.empty()) { g_scopeMapping.store(nullptr); return true; }
            auto reader = std::make_shared<ThreadScopeReader>();
            reader->generation = ++g_scopeMappingGeneration;
            reader->creation = config.threadScope->processCreation;
            reader->session = config.threadScopeMappingSession;
            reader->handle = ::OpenFileMappingW(FILE_MAP_READ, FALSE, config.threadScopeMappingName.c_str());
            DWORD code = reader->handle ? ERROR_SUCCESS : ::GetLastError();
            if (reader->handle) {
                reader->view = static_cast<const ks::winapi_monitor::MonitorThreadScopeMapping*>(
                    ::MapViewOfFile(reader->handle, FILE_MAP_READ, 0, 0, sizeof(ks::winapi_monitor::MonitorThreadScopeMapping)));
                if (!reader->view) code = ::GetLastError();
            }
            ks::winapi_monitor::MonitorThreadScopeSnapshot value;
            if (!code && !reader->Read(value)) code = ERROR_INVALID_DATA;
            g_scopeMapping.store(std::move(reader)); // 打开失败也保留拒绝状态，不能退回全进程/旧INI范围。
            if (code) { error = L"Open Agent thread scope mapping failed. error=" + std::to_wstring(code); return false; }
            return true;
        }
        std::uint64_t g_scopeAcknowledged = 0; // 仅既有Agent worker写；认证原管道回报应用修订。
        std::atomic_bool g_processDetachRequested{ false }; // g_processDetachRequested：DLL 正在卸载，worker 不得重新开启会话。
        std::atomic<const MonitorConfig*> g_activeConfig{ new MonitorConfig{} };                // g_activeConfig：当前已加载的会话配置。
        enum class CooperativeState { Initializing, Unselected, AwaitingEnable, Enabled, Rejected };
        std::atomic<CooperativeState> g_cooperativeState{ CooperativeState::Initializing };
        // The application startup point belongs to the first cooperative attempt in this process.
        std::atomic<DWORD> g_cooperativeStartupResult{ ERROR_IO_PENDING };
        constexpr DWORD kCooperativeStartupMaxWaitMs = 120000;
        constexpr DWORD kCooperativeStartupPollMs = 10;
        constexpr DWORD kSessionIdlePollMs = 100;       // kSessionIdlePollMs：等待下一次 UI 会话配置时的低频轮询间隔。
        constexpr DWORD kSessionActivePollMs = 250;     // kSessionActivePollMs：已安装 Hook 后检查停止标记的轮询间隔。

        void AcknowledgeThreadScope()
        {
            if (const auto reader = g_scopeMapping.load()) {
                ks::winapi_monitor::MonitorThreadScopeSnapshot value;
                if (!reader->Read(value)) return;
                ks::winapi_monitor::MonitorThreadScope scope;
                scope.revision = value.revision; scope.processCreation = value.processCreation;
                scope.wholeProcess = value.wholeProcess != 0;
                for (DWORD i = 0; i < value.includedCount; ++i)
                    scope.included.emplace_back(value.included[i].tid, value.included[i].creation);
                for (DWORD i = 0; i < value.excludedCount; ++i)
                    scope.excluded.emplace_back(value.excluded[i].tid, value.excluded[i].creation);
                const auto prior = g_threadScope.load();
                if (!prior || prior->revision != scope.revision)
                    g_threadScope.store(std::make_shared<const ks::winapi_monitor::MonitorThreadScope>(std::move(scope)));
            }
            const auto applied = g_threadScope.load();
            if (applied && applied->revision != g_scopeAcknowledged &&
                SendMonitorEventRaw(ks::winapi_monitor::EventCategory::Internal, L"Agent", L"ThreadScopeApplied", 0,
                    L"Agent thread sending scope applied.", ks::winapi_monitor::EventResultKind::StatusCode,
                    ks::winapi_monitor::EventKind::ApiCall, applied->revision, 0,
                    g_scopeMapping.load() ? ks::winapi_monitor::kThreadScopeMappingVersion : 0))
                g_scopeAcknowledged = applied->revision;
        }

        namespace Etw = ks::behavior_analysis::etw;

        // 已连接的监控会话均发布生命周期；显式附加与合作启动使用相同提供程序。
        class SessionEtw final
        {
        public:
            SessionEtw() noexcept
            {
                if (::EventRegister(&Etw::kProviderGuid, nullptr, nullptr, &registration_) != ERROR_SUCCESS)
                {
                    registration_ = 0;
                }
            }

            ~SessionEtw()
            {
                if (registration_)
                {
                    ::EventUnregister(registration_);
                }
            }

            SessionEtw(const SessionEtw&) = delete;
            SessionEtw& operator=(const SessionEtw&) = delete;

            // 发布实际发生的状态转换，正文为空。ETW 上下文独立于管道确认及完整覆盖。
            void Write(Etw::AgentEvent kind) const noexcept
            {
                if (registration_)
                {
                    const EVENT_DESCRIPTOR event{static_cast<USHORT>(kind), 1, 0, 4, 0, 0, 1};
                    ::EventWrite(registration_, &event, 0, nullptr);
                }
            }

        private:
            REGHANDLE registration_ = 0; // 本轮合作会话独占的 ETW 提供程序句柄。
        };

        void TraceAgentFailure(const std::wstring& errorText)
        {
            if (errorText.empty())
            {
                return;
            }

            const std::wstring outputText = L"[APIMonitor_x64] " + errorText + L"\n";
            ::OutputDebugStringW(outputText.c_str());
        }

        void CompleteCooperativeStartup(DWORD status)
        {
            DWORD pending = ERROR_IO_PENDING;
            g_cooperativeStartupResult.compare_exchange_strong(pending, status);
        }

        bool HasCooperativeStartupCoverage()
        {
            using namespace ks::winapi_monitor;
            const auto snapshot = LatestCoverageSnapshot();
            if (!snapshot || !snapshot->revision || snapshot->session != CurrentMonitorSessionIdentity())
            {
                return false;
            }
            return std::any_of(snapshot->items.begin(), snapshot->items.end(), [](const auto& item) {
                const auto kind = static_cast<HookKind>(item.hookKind);
                const auto state = static_cast<CoverageState>(item.coverageState);
                return item.apiId && item.hookAddress
                    && (kind == HookKind::Strong || kind == HookKind::Raw || kind == HookKind::DynamicExtension)
                    && (state == CoverageState::Installed || state == CoverageState::SharedEntry);
            });
        }

        // WaitForNextSessionConfig 作用：
        // - 输入：configOut 接收已完整加载且允许启动的下一份会话配置；
        // - 处理：停标记存在时保持 Agent 常驻，等 UI 原子提交新 INI 并清除停标记后才返回；
        // - 返回：获得可启动会话时为 true，DLL 卸载时为 false。
        bool WaitForNextSessionConfig(MonitorConfig* const configOut, const CooperativeSessionFiles* cooperative)
        {
            if (configOut == nullptr)
            {
                return false;
            }

            std::wstring lastErrorText;
            while (!g_processDetachRequested.load())
            {
                MonitorConfig candidateConfig;
                std::wstring errorText;
                if (!LoadMonitorConfigForCurrentProcess(&candidateConfig, &errorText, cooperative))
                {
                    if (errorText != lastErrorText)
                    {
                        TraceAgentFailure(errorText);
                        lastErrorText = errorText;
                    }
                    ::Sleep(kSessionIdlePollMs);
                    continue;
                }

                lastErrorText.clear();
                if (IsStopFlagPresent(candidateConfig))
                {
                    ::Sleep(kSessionIdlePollMs);
                    continue;
                }

                // 新会话只能在停标记已经撤销后重置停止状态，避免旧会话刚结束就被立即重新启用。
                g_stopRequested.store(false);
                *configOut = candidateConfig;
                return true;
            }
            return false;
        }

        // SessionConfigWasReplaced 作用：
        // - 输入：activeConfigValue 为当前已安装 Hook 的会话配置；
        // - 处理：重新读取原子提交后的 INI，比对 UI 写入的唯一 session_id；
        // - 返回：检测到不同的新会话时为 true，读取失败或旧版无标识配置时为 false。
        bool SessionConfigWasReplaced(const MonitorConfig& activeConfigValue, bool syncClipboardHooks,
            const CooperativeSessionFiles* cooperative)
        {
            if (activeConfigValue.sessionId.empty())
            {
                return false;
            }

            MonitorConfig observedConfig;
            std::wstring ignoredErrorText;
            if (!LoadMonitorConfigForCurrentProcess(&observedConfig, &ignoredErrorText, cooperative)
                || observedConfig.sessionId.empty())
            {
                return false;
            }
            if (observedConfig.sessionId == activeConfigValue.sessionId && observedConfig.threadScope) {
                const auto prior = g_threadScope.load();
                const auto& scope = *observedConfig.threadScope;
                if (!g_scopeMapping.load() && (!prior || scope.revision > prior->revision) &&
                    (!prior || scope.processCreation == prior->processCreation))
                    g_threadScope.store(
                        std::make_shared<const ks::winapi_monitor::MonitorThreadScope>(scope));
                AcknowledgeThreadScope();
            }
            // 顺带把剪贴板策略的最新取值刷进原子镜像：sessionId 没变说明还是同一个
            // 会话，只是策略字段被 UI 原地重写了（右键"拦截读"这类操作）。真的检测
            // 到 sessionId 变化时，调用方会立刻 RequestStop() 整体重建会话，
            // InstallConfiguredHooks 用全新配置重新起步，这里刷新的镜像值会被
            // 那次重建覆盖，不会遗留过期状态。这一步不引入新的 I/O——
            // observedConfig 是本函数原本就要读的同一份 INI。
            RefreshClipboardPolicyFromConfig(observedConfig);
            // tier2 hook 的装/卸取决于最新策略，同一轮顺带同步，
            // 保证"右键拦截读"之类的操作不但对 tier1 生效，也补上 win32u 深度防御。
            if (observedConfig.enableClipboard && syncClipboardHooks)
            {
                SyncClipboardWin32uHooks();
            }
            return observedConfig.sessionId != activeConfigValue.sessionId;
        }

        // WaitForCurrentSessionStop 作用：
        // - 输入：configValue 为本次已启动会话的稳定配置；
        // - 处理：等待 UI 写入停止标记或 DLL 卸载请求，并把文件标记同步到进程内停止状态；
        // - 返回：无返回值，返回后调用方必须卸载 Hook 并停止管道。
        void WaitForCurrentSessionStop(const MonitorConfig& configValue, HANDLE pauseEvent,
            const CooperativeSessionFiles* cooperative, bool initiallyPaused = false)
        {
            std::wstring lastRetryReport;
            bool hooksPaused = initiallyPaused;
            bool needsInstall = initiallyPaused;
            bool pauseFailureReported = false, resumeFailureReported = false;
            while (!g_processDetachRequested.load() && !StopRequested())
            {
                const bool pauseRequested = pauseEvent && ::WaitForSingleObject(pauseEvent, 0) == WAIT_OBJECT_0;
                if (IsStopFlagPresent(configValue) || SessionConfigWasReplaced(configValue, !pauseRequested && !needsInstall, cooperative))
                {
                    APIMON_DIAG_MARK("stop-observed",0,0);
                    RequestStop();
                    break;
                }
                if (pauseRequested)
                {
                    g_eventsPaused.store(true);
                    needsInstall = true;
                    if (!hooksPaused) {
                        if (UninstallConfiguredHooks()) {
                            hooksPaused = true; pauseFailureReported = false;
                            SendMonitorEvent(ks::winapi_monitor::EventCategory::Internal, L"Agent", L"HooksPaused", 0,
                                L"Configured hooks have been removed while monitoring is paused.");
                        } else if (!pauseFailureReported) {
                            SendMonitorEvent(ks::winapi_monitor::EventCategory::Internal, L"Agent", L"HooksPauseFailed", 1,
                                L"Hook removal is incomplete; retrying while events are suppressed.");
                            pauseFailureReported = true;
                        }
                    }
                    ::Sleep(kSessionActivePollMs);
                    continue;
                }
                if (needsInstall)
                {
                    std::wstring resumeError;
                    if (InstallConfiguredHooks(&resumeError)) {
                        if (pauseEvent && ::WaitForSingleObject(pauseEvent, 0) == WAIT_OBJECT_0) {
                            hooksPaused = false; // Pause was requested again during installation.
                            ::Sleep(kSessionActivePollMs);
                            continue;
                        }
                        needsInstall = false; hooksPaused = false; resumeFailureReported = false;
                        g_eventsPaused.store(false);
                        if (!resumeError.empty())
                            SendMonitorEvent(ks::winapi_monitor::EventCategory::Internal, L"Agent", L"HooksPartial", 0, resumeError);
                        SendMonitorEvent(ks::winapi_monitor::EventCategory::Internal, L"Agent", L"HooksResumed", 0,
                            L"Configured hooks were reinstalled after pause.");
                    } else if (!resumeFailureReported) {
                        SendMonitorEvent(ks::winapi_monitor::EventCategory::Internal, L"Agent", L"HooksResumeFailed", 1, resumeError);
                        resumeFailureReported = true;
                    }
                    ::Sleep(kSessionActivePollMs);
                    continue;
                }
                std::wstring retryReport;
                RetryPendingHooks(&retryReport);
                // 重试可能持续数秒甚至更久；只在诊断内容变化时上报，避免 250ms
                // 轮询把同一条 DWM 线程安全失败刷满管道。空报告表示本轮没有新的
                // 强类型/Fake 失败，清除去重标记，让后续再次失败时可以重新报告。
                if (retryReport.empty())
                {
                    lastRetryReport.clear();
                }
                else if (retryReport != lastRetryReport)
                {
                    SendMonitorEvent(
                        ks::winapi_monitor::EventCategory::Internal,
                        L"Agent",
                        L"HooksRetry",
                        1,
                        retryReport);
                    lastRetryReport = retryReport;
                }
                ::Sleep(kSessionActivePollMs);
            }
        }

        DWORD WINAPI MonitorWorkerBody(LPVOID parameterValue);
        DWORD HandleMonitorWorkerFailure(DWORD failure)
        {
                // Publish the first startup failure even if the worker died while the
                // cooperative directory/configuration was still being initialized.  The
                // caller must not be left with a pending startup result after the worker
                // has already entered the rejected state.
                CompleteCooperativeStartup(failure);
                // Agent exceptions must not terminate the host application.
                // Keep code resident, stop logging, and attempt safe restoration.
                ScopedInlineHookInternalBypass bypass;
                RequestStop();
                g_cooperativeState.store(CooperativeState::Rejected);
                try {
                    SendMonitorEventRaw(ks::winapi_monitor::EventCategory::Internal,L"Agent",L"AgentFailure",
                        failure,L"Agent worker exception; monitoring stopped and cleanup attempted.");
                } catch (...) {}
                bool removed=false;
                for(unsigned attempt=0;attempt<3&&!removed;++attempt){
                    try { removed=UninstallConfiguredHooks(); } catch (...) {}
                    if(!removed)::Sleep(kSessionActivePollMs);
                }
                if(removed){try {SendHooksRemovedEvent(L"Hooks restored after Agent worker failure.");}catch(...) {}}
                try {(void)DrainMonitorPipeServer(INFINITE,&g_processDetachRequested);StopMonitorPipeServer();}catch(...) {}
                return failure;
        }
        DWORD WINAPI MonitorWorkerThread(LPVOID parameterValue)
        {
            try { return MonitorWorkerBody(parameterValue); }
            catch (const std::bad_alloc&) {return HandleMonitorWorkerFailure(ERROR_NOT_ENOUGH_MEMORY);}
            catch (...) {return HandleMonitorWorkerFailure(ERROR_UNHANDLED_EXCEPTION);}
        }

        DWORD WINAPI MonitorWorkerBody(LPVOID parameterValue)
        {
            (void)parameterValue;

            // agentBypassScope：
            // - 输入：无；
            // - 处理：Agent worker 线程自身的会话等待、事件发送和卸载流程不进入监控事件流；
            // - 返回：无返回值，作用域覆盖可重启 worker 的完整生命周期。
            // - 原因：内部控制线程不是被测业务线程，监控它会引入 Wait/File/Loader 自递归噪声，并可能放大为退出期崩溃。
            HMODULE pinnedAgent = nullptr;
            if (!::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_PIN,
                    reinterpret_cast<LPCWSTR>(&MonitorWorkerThread), &pinnedAgent)) {
                CompleteCooperativeStartup(::GetLastError() ? ::GetLastError() : ERROR_INVALID_HANDLE);
                g_cooperativeState.store(CooperativeState::Rejected);
                return 1;
            }
            ScopedInlineHookInternalBypass agentBypassScope;
            using Directory = ks::winapi_monitor::CooperativeSessionDirectory;
            Directory directory;
            DWORD directoryError = ERROR_SUCCESS;
            CooperativeSessionFiles files;
            switch (directory.open(directoryError)) {
            case Directory::Selection::Rejected:
                CompleteCooperativeStartup(directoryError ? directoryError : ERROR_ACCESS_DENIED);
                g_cooperativeState.store(CooperativeState::Rejected);
                TraceAgentFailure(L"Cooperative session directory rejected. error=" + std::to_wstring(directoryError));
                return directoryError;
            case Directory::Selection::Opened: {
                FILETIME created{}, exited{}, kernel{}, user{};
                if (!::GetProcessTimes(::GetCurrentProcess(), &created, &exited, &kernel, &user)
                    || !ks::winapi_monitor::currentProcessUserSidString(&files.userSid)) {
                    CompleteCooperativeStartup(::GetLastError() ? ::GetLastError() : ERROR_ACCESS_DENIED);
                    g_cooperativeState.store(CooperativeState::Rejected);
                    TraceAgentFailure(L"Could not resolve cooperative Agent identity.");
                    return ERROR_ACCESS_DENIED;
                }
                const auto creation = (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
                const DWORD pid = ::GetCurrentProcessId();
                files.configPath = directory.configPath(pid, creation);
                files.stopPath = directory.stopPath(pid, creation);
                g_cooperativeState.store(CooperativeState::AwaitingEnable);
                while (!g_processDetachRequested.load() && g_cooperativeState.load() != CooperativeState::Enabled)
                    ::Sleep(kSessionIdlePollMs);
                break;
            }
            case Directory::Selection::Unset:
                g_cooperativeState.store(CooperativeState::Unselected);
                break;
            }
            const auto* cooperative = directory.selected() ? &files : nullptr;
            while (!g_processDetachRequested.load())
            {
                MonitorConfig configValue;
                if (!WaitForNextSessionConfig(&configValue, cooperative))
                {
                    break;
                }

                std::wstring scopeError;
                const bool scopeReady = OpenThreadScopeMapping(configValue, scopeError);
                ReplaceActiveConfig(configValue);
                g_eventsPaused.store(false);
                APIMON_DIAG_RESET();
                APIMON_DIAG_MARK("session-begin",0,0);
                // 初始化剪贴板策略的原子镜像，确保 InstallConfiguredHooks 之后
                // 第一次 hook 调用就能读到正确的读/写/枚举动作，而不是默认值 Allow。
                RefreshClipboardPolicyFromConfig(configValue);
                std::wstring errorText;
                if (!StartMonitorPipeServer(configValue, &errorText))
                {
                    if (cooperative)
                    {
                        CompleteCooperativeStartup(IsStopFlagPresent(configValue) || StopRequested()
                            ? ERROR_OPERATION_ABORTED : ERROR_CONNECTION_ABORTED);
                    }
                    if (!g_processDetachRequested.load() && !IsStopFlagPresent(configValue))
                    {
                        TraceAgentFailure(errorText);
                    }
                    // 管道握手失败后保留 worker；UI 可能在下一轮重新建立读取端，不能因为一次 45 秒超时永久失去重启能力。
                    ::Sleep(kSessionIdlePollMs);
                    continue;
                }

                const SessionEtw telemetry; // 管道连接成功后才登记，覆盖显式附加及合作启动。
                telemetry.Write(Etw::AgentEvent::PipeReady);
                SendMonitorEvent(
                    ks::winapi_monitor::EventCategory::Internal,
                    L"Agent",
                    L"SessionReady",
                    0,
                    std::wstring(L"definitionSha256=") + std::wstring(kDefinitionSha256, kDefinitionSha256 + 64));
                if (scopeReady) {
                    AcknowledgeThreadScope(); // 首份范围在Hook安装前已生效，Ready前回报，避免后续Held冻结刷新者。
                } else {
                    SendMonitorEventRaw(ks::winapi_monitor::EventCategory::Internal, L"Agent", L"ThreadScopeApplied",
                        ERROR_INVALID_DATA, scopeError.c_str(), ks::winapi_monitor::EventResultKind::StatusCode,
                        ks::winapi_monitor::EventKind::ApiCall, 0, 0, ks::winapi_monitor::kThreadScopeMappingVersion);
                }

                struct PauseHandle { HANDLE value = nullptr; ~PauseHandle() { if (value) ::CloseHandle(value); } } pause;
                if (!configValue.pauseEventName.empty()) {
                    pause.value = ::OpenEventW(SYNCHRONIZE, FALSE, configValue.pauseEventName.c_str());
                    if (!pause.value)
                        SendMonitorEvent(ks::winapi_monitor::EventCategory::Internal, L"Agent", L"PauseControlUnavailable", 1,
                            L"Could not open the session pause event: " + std::to_wstring(::GetLastError()));
                    else
                        SendMonitorEvent(ks::winapi_monitor::EventCategory::Internal, L"Agent", L"PauseControlReady", 0,
                            L"Session pause control is ready.");
                }
                const bool initiallyPaused = pause.value && ::WaitForSingleObject(pause.value, 0) == WAIT_OBJECT_0;
                if (initiallyPaused) g_eventsPaused.store(true);

                APIMON_DIAG_MARK("install-begin",0,0);
                if (!scopeReady) errorText = scopeError;
                const bool installed = scopeReady && (initiallyPaused || InstallConfiguredHooks(&errorText));
                const bool cancelled = StopRequested() || IsStopFlagPresent(configValue);
                if (!installed || cancelled)
                {
                    if (cooperative)
                    {
                        CompleteCooperativeStartup(cancelled ? ERROR_OPERATION_ABORTED : ERROR_GEN_FAILURE);
                    }
                    telemetry.Write(Etw::AgentEvent::InstallIncomplete);
                    if(cancelled)RequestStop();
                    SendMonitorEvent(
                        ks::winapi_monitor::EventCategory::Internal,
                        L"Agent",
                        cancelled ? L"InstallHooksCancelled" : L"InstallHooksFailed",
                        1,
                        errorText);
                    if(!cancelled)WaitForCurrentSessionStop(configValue, pause.value, cooperative);
                    bool restored = UninstallConfiguredHooks(); // 只有真实卸钩成功才能发布ACK，detach只结束等待。
                    while (!restored && !g_processDetachRequested.load())
                    {
                        ::Sleep(kSessionActivePollMs);
                        restored = UninstallConfiguredHooks();
                    }
                    if (restored)
                    {
                        SendHooksRemovedEvent(L"Inline hooks removed after incomplete installation.");
                    }
                    (void)DrainMonitorPipeServer(INFINITE, &g_processDetachRequested);
                    StopMonitorPipeServer();
                    continue;
                }
                APIMON_DIAG_MARK("install-end",0,0);
                if (!initiallyPaused)
                {
                    telemetry.Write(errorText.empty() ? Etw::AgentEvent::HooksInstalled : Etw::AgentEvent::HooksPartial);
                }
                if (!errorText.empty())
                {
                    SendMonitorEvent(
                        ks::winapi_monitor::EventCategory::Internal,
                        L"Agent",
                        L"HooksPartial",
                        0,
                        errorText);
                }

                constexpr auto installedDetail = L"Configured inline hooks are now active.";
                if (initiallyPaused)
                {
                    SendMonitorEvent(ks::winapi_monitor::EventCategory::Internal, L"Agent", L"HooksPaused", 0,
                        L"Session started paused; no hooks were installed.");
                }
                else if (cooperative)
                {
                    const bool announced = SendHooksInstalledEvent(installedDetail);
                    CompleteCooperativeStartup(!announced ? ERROR_WRITE_FAULT
                        : HasCooperativeStartupCoverage() ? ERROR_SUCCESS : ERROR_INVALID_DATA);
                }
                else
                {
                    SendMonitorEvent(ks::winapi_monitor::EventCategory::Internal, L"Agent", L"HooksInstalled", 0,
                        installedDetail);
                }

                WaitForCurrentSessionStop(configValue, pause.value, cooperative, initiallyPaused);
                APIMON_DIAG_MARK("uninstall-begin",0,0);
                std::wstring removalFailure, publishedRemovalFailure;
                bool restored = UninstallConfiguredHooks(&removalFailure); // 仅在卸载成功时发布 ETW 清退事件。
                while (!restored && !g_processDetachRequested.load())
                {
                    if (!removalFailure.empty() && removalFailure != publishedRemovalFailure) {
                        SendMonitorEvent(ks::winapi_monitor::EventCategory::Internal, L"Agent", L"HooksRemovalPending",
                            ERROR_RETRY, removalFailure);
                        publishedRemovalFailure = removalFailure;
                    }
                    ::Sleep(kSessionActivePollMs);
                    restored = UninstallConfiguredHooks(&removalFailure);
                }
                if (restored && !initiallyPaused)
                {
                    telemetry.Write(Etw::AgentEvent::HooksRestored);
                }
                // 进程退出时worker可能已停止或管道已失效；控制端由原进程对象确认，不伪造卸钩ACK。
                if (restored)
                {
                    SendHooksRemovedEvent(L"Inline hooks removed and agent is waiting for the next session.");
                }
                APIMON_DIAG_MARK("uninstall-end",0,0);
                // 原worker保留sender，慢读不能把卸钩ACK/最终快照变成未发送丢弃。
                // 只在排空、原管道失效或真实detach后结束发送生命周期。
                (void)DrainMonitorPipeServer(INFINITE, &g_processDetachRequested);
                StopMonitorPipeServer();
                g_eventsPaused.store(false);
            }
            return 0;
        }
    }

    void OnProcessAttach(const HMODULE moduleHandle)
    {
        ::DisableThreadLibraryCalls(moduleHandle);
        g_processDetachRequested.store(false);
        g_stopRequested.store(false);

        HANDLE workerHandle = ::CreateThread(
            nullptr,
            0,
            &MonitorWorkerThread,
            nullptr,
            0,
            nullptr);
        if (workerHandle != nullptr)
        {
            ::CloseHandle(workerHandle);
        }
        else
        {
            CompleteCooperativeStartup(ERROR_NOT_ENOUGH_MEMORY);
            g_cooperativeState.store(CooperativeState::Rejected);
            TraceAgentFailure(L"CreateThread for monitor worker failed.");
        }
    }

    void OnProcessDetach()
    {
        BeginInlineHookProcessDetach(); // CRT析构可再次调用已挂钩API，先停止读取会话/TLS/共享映射。
        g_processDetachRequested.store(true);
        RequestStop();
    }

    const MonitorConfig& ActiveConfig()
    {
        return *g_activeConfig.load();
    }

    void ReplaceActiveConfig(const MonitorConfig& configValue)
    {
        // Immutable snapshots remain valid for detours from the retiring session.
        g_activeConfig.store(new MonitorConfig(configValue));
        g_threadScope.store(configValue.threadScope ?
            std::make_shared<const ks::winapi_monitor::MonitorThreadScope>(*configValue.threadScope) : nullptr);
        g_scopeAcknowledged = 0;
    }

    bool StopRequested()
    {
        return g_stopRequested.load();
    }

    bool EventsPaused() { return g_eventsPaused.load(); }

    bool CurrentThreadTracked()
    {
        if (g_processDetachRequested.load()) return false; // 不读取正在析构的共享范围与退休映射。
        const auto saved = GetLastError();
        struct LastErrorRestore { DWORD value; ~LastErrorRestore() { SetLastError(value); } } restore{saved};
        ScopedInlineHookInternalBypass bypass; // 身份查询和共享快照释放不递归产生本线程业务包。
        const auto reader = g_scopeMapping.load();
        const auto scope = reader ? nullptr : g_threadScope.load();
        if (!reader && !scope) return true; // 无范围键保持原API Monitor语义与快速返回。
        // TLS跟随真实线程寿命，复用TID不会复用上一代线程的创建时间。
        thread_local std::uint64_t creation = 0;
        if (!creation) {
            FILETIME created{}, exited{}, kernel{}, user{};
            if (GetThreadTimes(GetCurrentThread(), &created, &exited, &kernel, &user))
                creation = (std::uint64_t(created.dwHighDateTime) << 32) | created.dwLowDateTime;
        }
        const auto key = std::make_pair(GetCurrentThreadId(), creation);
        if (reader) {
            if (!reader->view || !creation) return false;
            // 只缓存本线程准入结果；TLS不持有32KB列表，不等待worker更新镜像。
            struct CachedDecision {
                std::uint64_t generation = 0, revision = 0;
                bool allowed = false;
            };
            thread_local CachedDecision cached;
            const auto* mapping = reader->view;
            const LONG before = mapping->sequence;
            MemoryBarrier();
            if (before & 1) return false;
            constexpr auto revisionWord = offsetof(ks::winapi_monitor::MonitorThreadScopeSnapshot, revision) / sizeof(LONG);
            const DWORD low = static_cast<DWORD>(mapping->words[revisionWord]);
            const DWORD high = static_cast<DWORD>(mapping->words[revisionWord + 1]);
            const auto revision = (std::uint64_t(high) << 32) | low;
            // valid也属于每次判断，失败发布可以在不增加revision时立即撤销旧缓存。
            constexpr auto validWord = offsetof(ks::winapi_monitor::MonitorThreadScopeSnapshot, valid) / sizeof(LONG);
            const LONG valid = mapping->words[validWord];
            MemoryBarrier();
            if (before != mapping->sequence || valid != 1) return false;
            if (cached.generation == reader->generation && cached.revision == revision) return cached.allowed;
            std::uint64_t appliedRevision = 0;
            bool allowed = false;
            if (!ReadThreadScopeDecision(*reader, key.first, key.second, appliedRevision, allowed)) return false;
            cached = {reader->generation, appliedRevision, allowed};
            return cached.allowed;
        }
        const bool allowed = creation &&
            std::find(scope->excluded.begin(), scope->excluded.end(), key) == scope->excluded.end() &&
            (scope->wholeProcess || std::find(scope->included.begin(), scope->included.end(), key) != scope->included.end());
        return allowed;
    }

    void RequestStop()
    {
        g_stopRequested.store(true);
        if (g_cooperativeState.load() == CooperativeState::Enabled)
        {
            DWORD result = g_cooperativeStartupResult.load();
            while (result == ERROR_IO_PENDING || result == ERROR_SUCCESS)
            {
                if (g_cooperativeStartupResult.compare_exchange_strong(result, ERROR_OPERATION_ABORTED))
                {
                    break;
                }
            }
        }
    }

    DWORD EnableCooperativeCapture()
    {
        auto state = CooperativeState::AwaitingEnable;
        if (g_cooperativeState.compare_exchange_strong(state, CooperativeState::Enabled)
            || state == CooperativeState::Enabled) return ERROR_SUCCESS;
        if (state == CooperativeState::Initializing) return ERROR_NOT_READY;
        if (state == CooperativeState::Unselected) return ERROR_NOT_SUPPORTED;
        return ERROR_ACCESS_DENIED;
    }

    DWORD WaitForCooperativeStartup(DWORD timeoutMs)
    {
        if (timeoutMs > kCooperativeStartupMaxWaitMs) return ERROR_INVALID_PARAMETER;
        ScopedInlineHookInternalBypass bypass;
        const auto started = ::GetTickCount64();
        const auto deadline = started + timeoutMs;
        for (auto now = started; ; now = ::GetTickCount64())
        {
            if (timeoutMs && now >= deadline) return ERROR_TIMEOUT;
            const auto state = g_cooperativeState.load();
            if (state == CooperativeState::Unselected) return ERROR_NOT_SUPPORTED;
            const DWORD result = g_cooperativeStartupResult.load();
            if (state == CooperativeState::Rejected)
            {
                return result != ERROR_IO_PENDING && result != ERROR_SUCCESS ? result : ERROR_ACCESS_DENIED;
            }
            if (state != CooperativeState::Enabled) return ERROR_NOT_READY;
            if (result != ERROR_IO_PENDING)
            {
                return result == ERROR_SUCCESS && StopRequested() ? ERROR_OPERATION_ABORTED : result;
            }

            if (!timeoutMs) return ERROR_TIMEOUT;
            ::Sleep(static_cast<DWORD>((std::min)(deadline - now, static_cast<ULONGLONG>(kCooperativeStartupPollMs))));
        }
    }
}

// Called by the target itself outside loader lock, after its Agent is resident.
// Success accepts the local opt-in. The existing pipe handshake reports session readiness.
#ifdef _M_IX86
#pragma comment(linker, "/export:KSwordApiMonitorEnableCooperativeCapture=_KSwordApiMonitorEnableCooperativeCapture@0")
#pragma comment(linker, "/export:KSwordApiMonitorWaitForCooperativeStartup=_KSwordApiMonitorWaitForCooperativeStartup@4")
#endif
extern "C" __declspec(dllexport) DWORD WINAPI KSwordApiMonitorEnableCooperativeCapture()
{
    return apimon::EnableCooperativeCapture();
}

// Call outside loader lock after explicit cooperative opt-in. Zero polls the local status.
// ERROR_SUCCESS confirms active local hooks and published coverage for the startup attempt.
// The controller independently verifies the packets on its own connection.
extern "C" __declspec(dllexport) DWORD WINAPI KSwordApiMonitorWaitForCooperativeStartup(DWORD timeoutMs)
{
    return apimon::WaitForCooperativeStartup(timeoutMs);
}
