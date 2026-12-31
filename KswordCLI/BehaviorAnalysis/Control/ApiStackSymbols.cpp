#include "ApiStackSymbols.h"
#include "NativeStopStack.h"
#include <map>
#include <tuple>

namespace ks::cli::behavior_analysis::control {

class ApiStackSymbolSession::Impl final {
public:
    struct Source {
        HANDLE process = nullptr;
        NativeStopStackSession symbols; // 与原生停点完全相同的本地策略及有界正负缓存。
        ~Source()
        {
            symbols.Reset(); // DbgHelp清退早于强句柄关闭。
            if (process) CloseHandle(process);
        }
    };
    std::map<std::tuple<DWORD, std::uint64_t, std::uint64_t>, std::unique_ptr<Source>> sources;
};

ApiStackSymbolSession::ApiStackSymbolSession() : impl_(std::make_unique<Impl>()) {}
ApiStackSymbolSession::~ApiStackSymbolSession() = default;

Ksword::Evidence::ApiStackNamesPtr ApiStackSymbolSession::Resolve(
    const ks::winapi_monitor::ApiMonitorEventPacket& packet, std::uint64_t verifiedCreation)
{
    ks::winapi_monitor::CallStackSnapshot stack;
    if (!verifiedCreation || !packet.pid || !packet.sessionIdentity ||
        !ks::winapi_monitor::ReadCallStackSnapshot(packet, stack) || !stack.count) return {};
    const auto key = std::make_tuple(packet.pid, verifiedCreation, packet.sessionIdentity);
    auto found = impl_->sources.find(key);
    if (found == impl_->sources.end())
    {
        if (impl_->sources.size() == 64) return {}; // 同一采集最多64个来源，失败打开也占额度。
        auto source = std::make_unique<Impl::Source>();
        source->process = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE, FALSE, packet.pid);
        found = impl_->sources.emplace(key, std::move(source)).first;
    }
    auto& source = *found->second;
    return source.process ? source.symbols.ResolveApiAddresses(source.process, packet, verifiedCreation) : nullptr;
}

} // namespace ks::cli::behavior_analysis::control
