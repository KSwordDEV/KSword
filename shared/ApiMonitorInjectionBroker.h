#pragma once
#include "ApiMonitorInjectionProtocol.h"
#include <functional>
#include <memory>
#include <vector>

namespace ks::winapi_monitor
{
    // broker首次核验子进程时保留原对象；清退交接不重新打开PID。
    struct InjectionParticipant {
        DWORD pid = 0; // 原装载请求的目标PID。
        std::uint64_t creation = 0; // 与原句柄共同冻结的创建身份。
        std::shared_ptr<void> process; // 强持原进程句柄，最后一个拥有者负责CloseHandle。
    };
    // Hosted by the x64 main program, independent of Qt and the event queue.
    class InjectionBroker {
    public:
        using Injector = std::function<bool(DWORD, const std::wstring&, std::wstring*, std::uint64_t, HANDLE)>;
        InjectionBroker();
        ~InjectionBroker();
        InjectionBroker(const InjectionBroker&) = delete;
        InjectionBroker& operator=(const InjectionBroker&) = delete;
        bool start(DWORD rootPid, const std::wstring& agentPath, const std::wstring& session,
            const std::wstring& rootStopPath, std::wstring* error, Injector injector = {});
        void stop();
        // Stops and joins first, then transfers every accepted load identity,
        // including a canceled load whose remote thread may still finish.
        std::vector<InjectionParticipant> stopAndTakeParticipants();
        InjectionEndpoint endpoint() const;
    private:
        struct State;
        std::unique_ptr<State> m_state;
    };
}
