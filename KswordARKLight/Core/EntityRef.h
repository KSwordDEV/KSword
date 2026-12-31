#pragma once

#include <cstdint>
#include <string>

namespace Ksword::Core {

enum class EntityKind {
    None,
    Module,
    Process,
    Thread,
    File,
    RegistryKey,
    Window,
    Driver,
    NetworkEndpoint,
    // Service 用途：SCM 服务；text 为服务名（不是显示名）。追加在末尾，旧枚举值不变。
    Service
};

enum class NavigationTarget {
    Default,
    ProcessDetails,
    MemoryOperations,
    FileBrowser,
    RegistryBrowser,
    NetworkConnections,
    HandleTable,
    WindowManager,
    EtwMonitor,
    // ServiceManager 用途：打开“服务”页并定位 entity.text 指定的服务。追加在末尾，旧枚举值不变。
    ServiceManager
};

// EntityRef identifies the same system entity across pages. Process and thread
// identities may include a creation time; text carries a path, module title or
// endpoint tuple without weakening the numeric identity fields.
struct EntityRef final {
    EntityKind kind = EntityKind::None;
    std::uint64_t id = 0;
    std::uint64_t parentId = 0;
    std::uint64_t creationTime100ns = 0;
    std::wstring text;
    // address 用途：MemoryOperations 目标进程内要预填的地址；0 表示只选进程不预填地址。
    // 追加在末尾并有默认值，旧的按字段赋值写法不受影响。
    std::uint64_t address = 0;
};

struct NavigationRequest final {
    NavigationTarget target = NavigationTarget::Default;
    EntityRef entity;
};

enum class CommandInputKind {
    Invalid,
    Navigation,
    Shell
};

struct CommandInputResult final {
    CommandInputKind kind = CommandInputKind::Invalid;
    NavigationRequest navigation;
    std::wstring shellCommand;
    std::wstring error;
};

// ParseCommandInput implements the Lite command palette grammar. A leading !
// is the only shell escape; all other recognized prefixes produce a typed
// navigation request so arbitrary text is never silently executed.
CommandInputResult ParseCommandInput(const std::wstring& input);

} // namespace Ksword::Core
