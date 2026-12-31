#include "ApiSectionAliasObjects.h"
#include "../../../shared/usermode/backend/kernel/ObjectNamespace.h"

#include <cstring>
#include <limits>
#include <new>
#include <stdexcept>
#include <utility>
#include <winternl.h>

namespace Ksword::BehaviorAnalysis {
namespace {

using Status = ApiSectionAliasObjectStatus;
using Truth = ApiSectionAliasObjectTruth;
using Handle = ks::r3::common::UniqueHandle;
using CompareFunction = BOOL(WINAPI*)(HANDLE, HANDLE);

// 只解析系统已加载模块，既不加导入库，也不LoadLibrary或访问其它进程。
template<class Function>
Function Resolve(const wchar_t* moduleName, const char* exportName, DWORD& error) noexcept
{
    SetLastError(ERROR_SUCCESS);
    const HMODULE module = GetModuleHandleW(moduleName);
    if (!module) {
        error = GetLastError();
        return nullptr;
    }
    SetLastError(ERROR_SUCCESS);
    const auto address = GetProcAddress(module, exportName);
    if (!address) {
        error = GetLastError();
        return nullptr;
    }
    error = ERROR_SUCCESS;
    return reinterpret_cast<Function>(address);
}

ApiSectionAliasObjectComparison CompareHeld(HANDLE first, HANDLE second) noexcept
{
    ApiSectionAliasObjectComparison result;
    const auto compare = Resolve<CompareFunction>(L"Kernelbase.dll", "CompareObjectHandles", result.resolveError);
    result.apiAvailable = compare != nullptr;
    if (!compare) return result;
    result.attempted = true;
    SetLastError(ERROR_SUCCESS);
    result.returned = compare(first, second);
    result.lastError = GetLastError(); // 必须紧接真实API；不能用FALSE或残留错误猜不同对象。
    if (result.returned != FALSE) result.sameObjectVerified = Truth::Yes;
    else if (result.lastError == ERROR_NOT_SAME_OBJECT) result.sameObjectVerified = Truth::No;
    return result;
}

ApiSectionAliasTypeCheck QuerySection(HANDLE localSection) noexcept
{
    ApiSectionAliasTypeCheck result;
    const auto query = Resolve<ks::r3::kernel::NtQueryObjectFn>(L"ntdll.dll", "NtQueryObject", result.resolveError);
    result.apiAvailable = query != nullptr;
    if (!query) return result;
    try {
        // 复用SDK公开类型头及项目已有NtQueryObject签名/信息类；只读TypeName，不读对象名。
        ULONG bytes = static_cast<ULONG>(sizeof(PUBLIC_OBJECT_TYPE_INFORMATION));
        std::vector<std::max_align_t> buffer; // 保证原生输出头对齐，容量按原返回真实增长。
        for (;;) {
            const std::size_t units = bytes / sizeof(std::max_align_t) +
                (bytes % sizeof(std::max_align_t) != 0 ? 1 : 0);
            if (units > buffer.max_size()) {
                result.status = Status::CapacityExceeded;
                return result;
            }
            buffer.resize(units);
            result.attempted = true;
            result.bufferBytes = bytes;
            result.returnedBytes = 0;
            result.ntStatus = query(localSection, ks::r3::kernel::kObjectTypeInformation,
                buffer.data(), bytes, &result.returnedBytes);
            if (result.ntStatus == ks::r3::kernel::kStatusInfoLengthMismatch ||
                result.ntStatus == ks::r3::kernel::kStatusBufferTooSmall ||
                result.ntStatus == ks::r3::kernel::kStatusBufferOverflow) {
                // 不设固定轮数或截断；只在ULONG/容器真实容量耗尽时明确失败。
                if (result.returnedBytes > bytes) bytes = result.returnedBytes;
                else if (bytes < (std::numeric_limits<ULONG>::max)()) {
                    const ULONG remaining = (std::numeric_limits<ULONG>::max)() - bytes;
                    bytes += bytes < remaining ? bytes : remaining;
                } else {
                    result.status = Status::CapacityExceeded;
                    return result;
                }
                continue;
            }
            if (result.ntStatus != ks::r3::kernel::kStatusSuccess) return result;
            if (result.returnedBytes < sizeof(PUBLIC_OBJECT_TYPE_INFORMATION) || result.returnedBytes > bytes) {
                result.malformed = true;
                return result;
            }
            PUBLIC_OBJECT_TYPE_INFORMATION info{};
            std::memcpy(&info, buffer.data(), sizeof(info));
            const auto base = reinterpret_cast<std::uintptr_t>(buffer.data());
            const auto name = reinterpret_cast<std::uintptr_t>(info.TypeName.Buffer);
            const std::size_t length = info.TypeName.Length;
            const std::size_t capacity = info.TypeName.MaximumLength;
            if (!name || length == 0 || length % sizeof(wchar_t) != 0 || capacity % sizeof(wchar_t) != 0 ||
                length > capacity || name % alignof(wchar_t) != 0 || name < base ||
                name - base < sizeof(info) || name - base > result.returnedBytes ||
                capacity > result.returnedBytes - (name - base)) {
                result.malformed = true;
                return result;
            }
            constexpr wchar_t sectionType[] = L"Section";
            const bool isSection = length == sizeof(sectionType) - sizeof(wchar_t) &&
                std::memcmp(info.TypeName.Buffer, sectionType, length) == 0;
            result.section = isSection ? Truth::Yes : Truth::No;
            result.status = isSection ? Status::Accepted : Status::NotSection;
            return result;
        }
    } catch (const std::length_error&) {
        result.status = Status::CapacityExceeded;
    } catch (const std::bad_alloc&) {
        result.status = Status::ResourceFailure;
    }
    return result;
}

bool StrongKey(const ApiSectionAliasMapKey& key) noexcept
{
    return key.sourcePid != 0 && key.sourceCreationFileTime != 0 &&
        key.sourceSession != 0 && key.mapOperationId != 0;
}

// 最大值本身可以使用；下一次才由0哨兵明确报告计数溢出，绝不绕回旧ID。
void AdvanceId(std::uint64_t& next) noexcept
{
    next = next == (std::numeric_limits<std::uint64_t>::max)() ? 0 : next + 1;
}

} // namespace

ApiSectionAliasObjectStatus ApiSectionAliasObjects::Initialize(const Detection::SampleScope& scope,
    const std::string& referenceDomain) noexcept
{
    if (initialized_) return Status::AlreadyInitialized;
    if (scope.projectId.empty() || scope.sampleId.empty() || scope.machineId.empty() ||
        scope.bootId.empty() || scope.bootId == "live" || referenceDomain.empty()) return Status::InvalidInput;
    try {
        auto ownedScope = scope;
        auto ownedDomain = referenceDomain;
        scope_ = std::move(ownedScope);
        referenceDomain_ = std::move(ownedDomain);
        initialized_ = true;
        return Status::Accepted;
    } catch (const std::length_error&) {
        return Status::CapacityExceeded;
    } catch (const std::bad_alloc&) {
        return Status::ResourceFailure;
    }
}

bool ApiSectionAliasObjects::Valid(const ApiSectionAliasMapReference& map) const noexcept
{
    // 这里只查结构和采样边界；不能把这些数字/字符串的自报一致称为认证通过。
    return StrongKey(map.key) && Detection::HasEvidenceLocation(scope_, map.evidence);
}

ApiSectionAliasObjectResult ApiSectionAliasObjects::RegisterOwned(const ApiSectionAliasMapReference& map,
    Handle localSection) noexcept
{
    return Register(map, std::move(localSection));
}

ApiSectionAliasObjectResult ApiSectionAliasObjects::RegisterBorrowed(const ApiSectionAliasMapReference& map,
    HANDLE localSection) noexcept
{
    ApiSectionAliasObjectResult result;
    if (!initialized_) {
        result.status = Status::NotInitialized;
        return result;
    }
    if (!Valid(map) || !localSection || localSection == INVALID_HANDLE_VALUE) return result;
    result.stage = "duplicate-local-reference";
    result.duplicateAttempted = true;
    HANDLE copied = nullptr;
    SetLastError(ERROR_SUCCESS);
    result.duplicateReturned = DuplicateHandle(GetCurrentProcess(), localSection,
        GetCurrentProcess(), &copied, 0, FALSE, DUPLICATE_SAME_ACCESS);
    result.duplicateLastError = GetLastError(); // 原借用引用仍由调用方保持，绝不DUPLICATE_CLOSE_SOURCE。
    if (!result.duplicateReturned) {
        result.status = Status::DuplicateFailed;
        return result;
    }
    auto registered = Register(map, Handle(copied));
    registered.duplicateAttempted = result.duplicateAttempted;
    registered.duplicateReturned = result.duplicateReturned;
    registered.duplicateLastError = result.duplicateLastError;
    return registered;
}

ApiSectionAliasObjectResult ApiSectionAliasObjects::Register(const ApiSectionAliasMapReference& map,
    Handle localSection)
{
    ApiSectionAliasObjectResult result;
    if (!initialized_) {
        result.status = Status::NotInitialized;
        return result;
    }
    if (!Valid(map) || !localSection.valid()) return result;
    const auto found = maps_.find(map.key);
    Entry* existing = found == maps_.end() ? nullptr : &found->second;
    const bool sameMap = !existing || map == existing->value.map;
    const bool previouslyIncomplete = existing && existing->value.conflictDetailsIncomplete;
    if (existing && !sameMap) {
        // 合法同键原文已矛盾；后续类型查询/分配失败也不能让首次map继续冒充无冲突。
        existing->value.conflict = true;
        existing->value.conflictDetailsIncomplete = true;
    }
    result.stage = "query-section-type";
    result.typeCheck = QuerySection(localSection.get());
    if (result.typeCheck.status != Status::Accepted) {
        result.status = result.typeCheck.status;
        if (existing) {
            result.conflictLatched = existing->value.conflict;
            result.conflictDetailsIncomplete = existing->value.conflictDetailsIncomplete;
        }
        return result;
    }
    try {
        if (existing) {
            result.stage = "compare-existing-map";
            result.comparison = CompareHeld(localSection.get(), existing->pin.get());
            result.comparison.comparedReferenceId = existing->value.referenceId;
            if (!sameMap || result.comparison.sameObjectVerified == Truth::No) {
                // 先锁存已知矛盾，再分配诊断正文；分配失败也不能把这个map恢复成合法。
                existing->value.conflict = true;
                result.conflictLatched = true;
                existing->value.conflictDetailsIncomplete = true;
                result.conflictDetailsIncomplete = true;
                result.stage = "retain-map-conflict";
                if (existing->conflicts.size() == existing->conflicts.max_size()) {
                    result.status = Status::CapacityExceeded;
                    return result;
                }
                ConflictReference conflict;
                conflict.value.map = map;
                conflict.value.comparison = result.comparison;
                conflict.pin = std::move(localSection);
                existing->conflicts.push_back(std::move(conflict));
                // 原来已缺正文时不能由本次保存成功抹去该事实。
                existing->value.conflictDetailsIncomplete = result.conflictDetailsIncomplete =
                    previouslyIncomplete;
            }
            result.conflictLatched = existing->value.conflict;
            result.conflictDetailsIncomplete = existing->value.conflictDetailsIncomplete;
            result.stage = "copy-map-value";
            result.value = existing->value;
            if (existing->value.conflict) result.status = Status::Conflict;
            else if (result.comparison.sameObjectVerified == Truth::Yes) result.status = Status::Duplicate;
            else result.status = Status::CompareUnknown;
            return result;
        }

        result.stage = "compare-canonical-references";
        std::uint64_t objectId = 0;
        std::optional<ApiSectionAliasObjectComparison> firstUnknown;
        for (const auto& [key, entry] : maps_) {
            if (!entry.canonical) continue;
            auto comparison = CompareHeld(localSection.get(), entry.pin.get());
            comparison.comparedReferenceId = entry.value.referenceId;
            if (comparison.sameObjectVerified == Truth::Yes) {
                objectId = entry.value.sectionObjectId;
                result.comparison = comparison;
                break;
            }
            if (comparison.sameObjectVerified == Truth::Unknown && !firstUnknown) firstUnknown = comparison;
            result.comparison = comparison;
        }
        if (!objectId && firstUnknown) {
            result.status = Status::CompareUnknown;
            result.comparison = *firstUnknown;
            return result; // 未知关系不分配新objectId，也不按句柄/名称/hash强行合并。
        }
        const bool canonical = objectId == 0;
        if (!nextReferenceId_ || (canonical && !nextObjectId_)) {
            result.status = Status::CounterOverflow;
            return result;
        }
        if (maps_.size() == maps_.max_size() ||
            (canonical && objectCount_ == (std::numeric_limits<std::size_t>::max)())) {
            result.status = Status::CapacityExceeded;
            return result;
        }
        result.stage = "allocate-map-reference";
        Entry staged;
        staged.value.map = map;
        staged.value.referenceDomain = referenceDomain_;
        staged.value.referenceId = nextReferenceId_;
        staged.value.sectionObjectId = canonical ? nextObjectId_ : objectId;
        staged.canonical = canonical;
        staged.pin = std::move(localSection);
        result.value = staged.value; // 所有返回值复制在提交前完成，分配失败不能留下半次登记。
        result.stage = "commit-map-reference";
        const auto inserted = maps_.try_emplace(map.key, std::move(staged));
        if (!inserted.second) {
            result.value.reset();
            result.status = Status::InvalidInput; // 仅串行调用；不接受调用中重入改变map。
            return result;
        }
        AdvanceId(nextReferenceId_);
        if (canonical) {
            AdvanceId(nextObjectId_);
            ++objectCount_;
        }
        result.status = Status::Accepted;
        result.stage = "registered";
        return result;
    } catch (const std::length_error&) {
        result.status = Status::CapacityExceeded;
    } catch (const std::bad_alloc&) {
        result.status = Status::ResourceFailure;
    }
    result.value.reset();
    if (existing) {
        result.conflictLatched = existing->value.conflict;
        result.conflictDetailsIncomplete = existing->value.conflictDetailsIncomplete;
    }
    return result;
}

ApiSectionAliasObjectPair ApiSectionAliasObjects::Compare(const ApiSectionAliasMapKey& first,
    const ApiSectionAliasMapKey& second) const noexcept
{
    ApiSectionAliasObjectPair result;
    if (!initialized_) {
        result.status = Status::NotInitialized;
        return result;
    }
    if (!StrongKey(first) || !StrongKey(second) || first == second) return result;
    const auto a = maps_.find(first);
    const auto b = maps_.find(second);
    if (a == maps_.end() || b == maps_.end()) {
        result.status = Status::NotFound;
        return result;
    }
    try {
        result.first = a->second.value;
        result.second = b->second.value;
    } catch (const std::length_error&) {
        result.status = Status::CapacityExceeded;
        result.first.reset();
        result.second.reset();
        return result;
    } catch (const std::bad_alloc&) {
        result.status = Status::ResourceFailure;
        result.first.reset();
        result.second.reset();
        return result;
    }
    result.comparison = CompareHeld(a->second.pin.get(), b->second.pin.get());
    result.comparison.comparedReferenceId = b->second.value.referenceId;
    if (a->second.value.conflict || b->second.value.conflict) result.status = Status::Conflict;
    else result.status = result.comparison.sameObjectVerified == Truth::Unknown ? Status::CompareUnknown : Status::Accepted;
    return result;
}

ApiSectionAliasObjectSnapshot ApiSectionAliasObjects::Snapshot(const ApiSectionAliasMapKey& key) const noexcept
{
    ApiSectionAliasObjectSnapshot result;
    if (!initialized_) {
        result.status = Status::NotInitialized;
        return result;
    }
    const auto found = maps_.find(key);
    if (found == maps_.end()) return result;
    try {
        result.value = found->second.value;
        if (found->second.conflicts.size() > result.conflicts.max_size()) {
            result.value.reset();
            result.status = Status::CapacityExceeded;
            return result;
        }
        result.conflicts.reserve(found->second.conflicts.size());
        for (const auto& conflict : found->second.conflicts) result.conflicts.push_back(conflict.value);
        result.status = found->second.value.conflict ? Status::Conflict : Status::Accepted;
        return result;
    } catch (const std::length_error&) {
        result.status = Status::CapacityExceeded;
    } catch (const std::bad_alloc&) {
        result.status = Status::ResourceFailure;
    }
    result.value.reset();
    result.conflicts.clear();
    return result;
}

} // namespace Ksword::BehaviorAnalysis
