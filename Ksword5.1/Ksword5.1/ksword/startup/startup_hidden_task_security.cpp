// ============================================================
// ksword/startup/startup_hidden_task_security.cpp
// 命名空间：ks::startup::detail::task_probe
// 作用：
// - 读取 TaskCache\Tree 键上的 SD 值，区分“键打不开 / 没有 SD / SD 为空 / SD 损坏”，
//   打开失败只算无法检查，绝不当作“SD 被删除”；
// - 用当前进程令牌对 SD 做 FILE_READ_DATA 访问检查：任务计划程序接口会按调用者权限静默过滤任务，
//   当前账户无权读取的任务对它本来就不可见，不能据此判为隐藏。
// 调用方式：startup_hidden_tasks.cpp 在后台枚举线程调用 ReadTreeSecurity / CheckReadAccess。
// ============================================================

#include "startup_hidden_task_probe.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <array>   // std::array：访问检查用的特权集与空 SID 缓冲。
#include <cstring> // std::memcpy：从原始字节读取结构头与 ACE 掩码。

#pragma comment(lib, "Advapi32.lib")

namespace
{
    // 本模块声明与共用工具都在这两个命名空间里。
    using namespace ks::startup::detail;
    using namespace ks::startup::detail::task_probe;

    // IsSidWithinBuffer：
    // - 作用：检查自相对 SD 中 offset 处的 SID 是否完整落在缓冲区内；
    // - 传入：bytes 为 SD 原始字节；offset 为 SID 偏移，0 表示该部分不存在；
    // - 传出：true 表示不存在或完整可读。
    bool IsSidWithinBuffer(const std::vector<std::uint8_t>& bytes, const DWORD offset)
    {
        if (offset == 0)
        {
            return true;
        }
        // SID 头 8 字节：版本、子授权数量与 6 字节标识符授权，其后每个子授权 4 字节。
        if (offset > bytes.size() || bytes.size() - offset < 8)
        {
            return false;
        }
        const std::size_t subAuthorityCount = bytes[offset + 1];
        const std::size_t sidLength = 8 + subAuthorityCount * sizeof(DWORD);
        return bytes.size() - offset >= sidLength;
    }

    // IsAclWithinBuffer：
    // - 作用：检查自相对 SD 中 offset 处的 ACL 是否完整落在缓冲区内；
    // - 传入：bytes 为 SD 原始字节；offset 为 ACL 偏移，0 表示该部分不存在；
    // - 传出：true 表示不存在或完整可读。
    bool IsAclWithinBuffer(const std::vector<std::uint8_t>& bytes, const DWORD offset)
    {
        if (offset == 0)
        {
            return true;
        }
        if (offset > bytes.size() || bytes.size() - offset < sizeof(ACL))
        {
            return false;
        }
        // aclHeader：ACL 头，AclSize 必须覆盖整个 ACL 且不越界。
        ACL aclHeader{};
        std::memcpy(&aclHeader, bytes.data() + offset, sizeof(ACL));
        return aclHeader.AclSize >= sizeof(ACL) && aclHeader.AclSize <= bytes.size() - offset;
    }

    // IsSelfRelativeDescriptorValid：
    // - 作用：先按缓冲区长度检查各部分偏移，再交给 IsValidSecurityDescriptor 做结构校验；
    // - 传入：bytes 为从注册表读出的 SD 原始字节；
    // - 传出：true 表示可以安全交给 AccessCheck 等 API。
    bool IsSelfRelativeDescriptorValid(const std::vector<std::uint8_t>& bytes)
    {
        if (bytes.size() < sizeof(SECURITY_DESCRIPTOR_RELATIVE))
        {
            return false;
        }
        SECURITY_DESCRIPTOR_RELATIVE header{};
        std::memcpy(&header, bytes.data(), sizeof(header));
        if (header.Revision != SECURITY_DESCRIPTOR_REVISION || (header.Control & SE_SELF_RELATIVE) == 0)
        {
            return false;
        }
        // 只在对应“存在”标志置位时检查 DACL/SACL 偏移；偏移为 0 表示空 ACL。
        const DWORD daclOffset = (header.Control & SE_DACL_PRESENT) != 0 ? header.Dacl : 0;
        const DWORD saclOffset = (header.Control & SE_SACL_PRESENT) != 0 ? header.Sacl : 0;
        if (!IsSidWithinBuffer(bytes, header.Owner)
            || !IsSidWithinBuffer(bytes, header.Group)
            || !IsAclWithinBuffer(bytes, daclOffset)
            || !IsAclWithinBuffer(bytes, saclOffset))
        {
            return false;
        }
        return ::IsValidSecurityDescriptor(const_cast<std::uint8_t*>(bytes.data())) != FALSE;
    }

    // MapAceGenericRights：
    // - 作用：把 ACL 中每个 ACE 掩码里的通用权限按文件映射展开，使 AccessCheck 能正确比较；
    // - 传入：aclPointer 为可写的 ACL（位于调用方的工作副本里）；mapping 为文件通用映射；
    // - 传出：无返回值，直接改写 ACE 掩码。
    void MapAceGenericRights(PACL aclPointer, GENERIC_MAPPING& mapping)
    {
        for (DWORD aceIndex = 0; aceIndex < aclPointer->AceCount; ++aceIndex)
        {
            LPVOID acePointer = nullptr;
            if (::GetAce(aclPointer, aceIndex, &acePointer) == FALSE || acePointer == nullptr)
            {
                continue;
            }
            // 所有标准 ACE 结构都在 ACE_HEADER 之后紧跟 4 字节访问掩码。
            const auto* aceHeader = static_cast<const ACE_HEADER*>(acePointer);
            if (aceHeader->AceSize < sizeof(ACE_HEADER) + sizeof(ACCESS_MASK))
            {
                continue;
            }
            auto* maskPointer = static_cast<std::uint8_t*>(acePointer) + sizeof(ACE_HEADER);
            ACCESS_MASK aceMask = 0;
            std::memcpy(&aceMask, maskPointer, sizeof(aceMask));
            ::MapGenericMask(&aceMask, &mapping);
            std::memcpy(maskPointer, &aceMask, sizeof(aceMask));
        }
    }
}

namespace ks::startup::detail::task_probe
{
    bool IsSecurityRemoved(const TreeSecurityState state)
    {
        return state == TreeSecurityState::Missing
            || state == TreeSecurityState::Empty
            || state == TreeSecurityState::Invalid;
    }

    bool IsSecurityUnreadable(const TreeSecurityState state)
    {
        return state == TreeSecurityState::KeyUnreadable
            || state == TreeSecurityState::ValueUnreadable;
    }

    TreeSecurityRecord ReadTreeSecurity(const std::wstring& treeSubKeyText)
    {
        TreeSecurityRecord record;
        HKEY openedKey = nullptr;
        const LONG openResult = ::RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            treeSubKeyText.c_str(),
            0,
            KEY_QUERY_VALUE,
            &openedKey);
        if (openResult != ERROR_SUCCESS || openedKey == nullptr)
        {
            // 打不开只说明无法检查（拒绝访问或已被删除），不能当作 SD 缺失。
            record.state = TreeSecurityState::KeyUnreadable;
            record.errorCode = openResult;
            return record;
        }

        // 先查长度：值不存在与读取失败要分开处理。
        DWORD valueType = REG_NONE;
        DWORD valueBytes = 0;
        const LONG sizeResult = ::RegQueryValueExW(openedKey, L"SD", nullptr, &valueType, nullptr, &valueBytes);
        if (sizeResult == ERROR_FILE_NOT_FOUND)
        {
            ::RegCloseKey(openedKey);
            record.state = TreeSecurityState::Missing;
            return record;
        }
        if (sizeResult != ERROR_SUCCESS && sizeResult != ERROR_MORE_DATA)
        {
            ::RegCloseKey(openedKey);
            record.state = TreeSecurityState::ValueUnreadable;
            record.errorCode = sizeResult;
            return record;
        }
        if (valueBytes == 0)
        {
            ::RegCloseKey(openedKey);
            record.state = TreeSecurityState::Empty;
            return record;
        }

        // 再读数据：读取失败按“读不出”处理，读到 0 字节按“为空”处理。
        record.bytes.resize(static_cast<std::size_t>(valueBytes));
        DWORD readBytes = valueBytes;
        const LONG dataResult = ::RegQueryValueExW(
            openedKey,
            L"SD",
            nullptr,
            &valueType,
            record.bytes.data(),
            &readBytes);
        ::RegCloseKey(openedKey);
        if (dataResult != ERROR_SUCCESS)
        {
            record.bytes.clear();
            record.state = TreeSecurityState::ValueUnreadable;
            record.errorCode = dataResult;
            return record;
        }
        record.bytes.resize(static_cast<std::size_t>(readBytes));
        if (record.bytes.empty())
        {
            record.state = TreeSecurityState::Empty;
            return record;
        }
        record.state = IsSelfRelativeDescriptorValid(record.bytes)
            ? TreeSecurityState::Present
            : TreeSecurityState::Invalid;
        return record;
    }

    ScanAccessToken::ScanAccessToken()
    {
        HANDLE processToken = nullptr;
        if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &processToken) == FALSE)
        {
            return;
        }
        // AccessCheck 只接受模拟令牌；识别级足够做访问检查。
        HANDLE duplicatedToken = nullptr;
        if (::DuplicateTokenEx(
                processToken,
                TOKEN_QUERY,
                nullptr,
                SecurityIdentification,
                TokenImpersonation,
                &duplicatedToken) != FALSE)
        {
            m_handle = duplicatedToken;
        }
        ::CloseHandle(processToken);
    }

    ScanAccessToken::~ScanAccessToken()
    {
        if (m_handle != nullptr)
        {
            ::CloseHandle(m_handle);
        }
    }

    HANDLE ScanAccessToken::handle() const
    {
        return m_handle;
    }

    TaskAccessResult CheckReadAccess(const HANDLE tokenHandle, const std::vector<std::uint8_t>& descriptorBytes)
    {
        if (tokenHandle == nullptr || descriptorBytes.empty())
        {
            return TaskAccessResult::Unknown;
        }
        // workingCopy：ACE 通用权限要展开，只改副本，不动原始数据。
        std::vector<std::uint8_t> workingCopy(descriptorBytes);
        PSECURITY_DESCRIPTOR relativeDescriptor = workingCopy.data();
        GENERIC_MAPPING fileMapping{ FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };

        // 取出 DACL 并展开通用权限；没有 DACL 或空 DACL 由 AccessCheck 按规则全部放行。
        BOOL daclPresent = FALSE;
        BOOL daclDefaulted = FALSE;
        PACL daclPointer = nullptr;
        if (::GetSecurityDescriptorDacl(relativeDescriptor, &daclPresent, &daclPointer, &daclDefaulted) == FALSE)
        {
            return TaskAccessResult::Unknown;
        }
        if (daclPresent != FALSE && daclPointer != nullptr)
        {
            MapAceGenericRights(daclPointer, fileMapping);
        }

        // 取出所有者与主组；AccessCheck 要求两者都存在。
        PSID ownerSid = nullptr;
        PSID groupSid = nullptr;
        BOOL ownerDefaulted = FALSE;
        BOOL groupDefaulted = FALSE;
        if (::GetSecurityDescriptorOwner(relativeDescriptor, &ownerSid, &ownerDefaulted) == FALSE
            || ::GetSecurityDescriptorGroup(relativeDescriptor, &groupSid, &groupDefaulted) == FALSE)
        {
            return TaskAccessResult::Unknown;
        }

        // 缺所有者或主组时用空 SID（S-1-0-0）补齐，它不匹配任何账户，也不带来所有者隐含权限。
        // nullSidBuffer：按 SID 结构对齐，GetSidSubAuthority 写入的 DWORD 子授权保持对齐。
        alignas(SID) std::array<std::uint8_t, SECURITY_MAX_SID_SIZE> nullSidBuffer{};
        SID_IDENTIFIER_AUTHORITY nullAuthority = SECURITY_NULL_SID_AUTHORITY;
        if (::InitializeSid(nullSidBuffer.data(), &nullAuthority, 1) == FALSE)
        {
            return TaskAccessResult::Unknown;
        }
        *::GetSidSubAuthority(nullSidBuffer.data(), 0) = SECURITY_NULL_RID;
        PSID ownerForCheck = ownerSid != nullptr ? ownerSid : static_cast<PSID>(nullSidBuffer.data());
        PSID groupForCheck = groupSid != nullptr ? groupSid : static_cast<PSID>(nullSidBuffer.data());

        // 组装绝对格式 SD：DACL 指向工作副本，不复制 SACL（访问检查不需要）。
        SECURITY_DESCRIPTOR absoluteDescriptor{};
        if (::InitializeSecurityDescriptor(&absoluteDescriptor, SECURITY_DESCRIPTOR_REVISION) == FALSE
            || ::SetSecurityDescriptorDacl(&absoluteDescriptor, daclPresent, daclPointer, FALSE) == FALSE
            || ::SetSecurityDescriptorOwner(&absoluteDescriptor, ownerForCheck, FALSE) == FALSE
            || ::SetSecurityDescriptorGroup(&absoluteDescriptor, groupForCheck, FALSE) == FALSE)
        {
            return TaskAccessResult::Unknown;
        }

        // 只请求 FILE_READ_DATA：所有者隐含的 READ_CONTROL/WRITE_DAC 不影响结论。
        alignas(PRIVILEGE_SET) std::array<std::uint8_t, sizeof(PRIVILEGE_SET) + 8 * sizeof(LUID_AND_ATTRIBUTES)> privilegeBuffer{};
        DWORD privilegeLength = static_cast<DWORD>(privilegeBuffer.size());
        DWORD grantedAccess = 0;
        BOOL accessStatus = FALSE;
        if (::AccessCheck(
                &absoluteDescriptor,
                tokenHandle,
                FILE_READ_DATA,
                &fileMapping,
                reinterpret_cast<PPRIVILEGE_SET>(privilegeBuffer.data()),
                &privilegeLength,
                &grantedAccess,
                &accessStatus) == FALSE)
        {
            return TaskAccessResult::Unknown;
        }
        return accessStatus != FALSE ? TaskAccessResult::Granted : TaskAccessResult::Denied;
    }
}
