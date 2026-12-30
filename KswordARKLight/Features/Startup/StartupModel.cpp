#include "StartupModel.h"
#include <algorithm>
#include <utility>
namespace Ksword::Features::Startup {
namespace {
std::wstring Wide(const std::string& text) {
    if (text.empty()) return {};
    const int needed = ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
    if (needed <= 0) return {};
    std::wstring result(static_cast<std::size_t>(needed), L'\0');
    return ::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), result.data(), needed) == needed ? result : std::wstring{};
}
void AddProperty(std::vector<StartupProperty>& properties, const std::wstring& name, const std::wstring& value) {
    if (!value.empty()) properties.push_back({name, value});
}
}
StartupModel::StartupModel() = default;
void StartupModel::setEntries(std::vector<StartupEntry> entries) {
    std::sort(entries.begin(), entries.end(), [](const StartupEntry& left, const StartupEntry& right) {
        if (left.kind != right.kind) return static_cast<int>(left.kind) < static_cast<int>(right.kind);
        if (left.scope != right.scope) return static_cast<int>(left.scope) < static_cast<int>(right.scope);
        return left.name < right.name;
    });
    entries_ = std::move(entries);
}
const std::vector<StartupEntry>& StartupModel::entries() const { return entries_; }
const StartupEntry* StartupModel::entryAt(int index) const {
    return index < 0 || index >= static_cast<int>(entries_.size()) ? nullptr : &entries_[index];
}
std::wstring StartupModel::textForColumn(const StartupEntry& entry, int column) const {
    switch (column) {
    case 0: return entry.name;
    case 1: return StartupKindText(entry.kind);
    case 2: return StartupScopeText(entry.scope);
    case 3:
        // 隐藏项没有启用/禁用语义，状态列改为显示判定文字（隐藏 / 疑似隐藏 / 无法检查 / 注册表异常 / 残留）。
        if (entry.kind == StartupEntryKind::HiddenFinding && !entry.hiddenVerdict.empty())
        {
            return entry.hiddenVerdict;
        }
        return StartupStateText(entry.state);
    case 4: return entry.command;
    case 5: return entry.location;
    default: return {};
    }
}
std::vector<StartupProperty> StartupModel::propertiesForEntry(const StartupEntry& entry) const {
    auto properties = entry.properties;
    AddProperty(properties, L"Kind", StartupKindText(entry.kind));
    AddProperty(properties, L"Name", entry.name);
    AddProperty(properties, L"Scope", StartupScopeText(entry.scope));
    AddProperty(properties, L"State", StartupStateText(entry.state));
    AddProperty(properties, L"Command", entry.command);
    AddProperty(properties, L"Location", entry.location);
    AddProperty(properties, L"Description", entry.description);
    AddProperty(properties, L"Publisher", entry.publisher);
    AddProperty(properties, L"Risk", Wide(entry.backendEntry.riskReasonText));
    return properties;
}
std::wstring StartupKindText(StartupEntryKind kind) {
    switch (kind) {
    case StartupEntryKind::RegistryRun: return L"Registry Run";
    case StartupEntryKind::RegistryRunOnce: return L"Registry RunOnce";
    case StartupEntryKind::StartupFolder: return L"Startup Folder";
    case StartupEntryKind::Service: return L"Service";
    case StartupEntryKind::DriverService: return L"Driver Service (read-only)";
    case StartupEntryKind::RegistryOnlyService: return L"Registry-observed Service (read-only)";
    case StartupEntryKind::ScheduledTaskFacade: return L"Scheduled Task";
    // 隐藏项交叉检查记录只报告不操作，类型文字标明只读，与驱动/注册表观察服务一致。
    case StartupEntryKind::HiddenFinding: return L"Hidden Check (read-only)";
    }
    return L"Unknown";
}
std::wstring StartupScopeText(StartupEntryScope scope) {
    switch (scope) {
    case StartupEntryScope::CurrentUser: return L"Current user";
    case StartupEntryScope::LocalMachine: return L"Local machine";
    case StartupEntryScope::AllUsers: return L"All users";
    default: return L"Unknown";
    }
}
std::wstring StartupStateText(StartupEntryState state) {
    switch (state) {
    case StartupEntryState::Active: return L"Active";
    case StartupEntryState::Disabled: return L"Disabled";
    case StartupEntryState::Manual: return L"Manual";
    default: return L"Unknown";
    }
}
} // namespace Ksword::Features::Startup
