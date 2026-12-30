#include "AutostartLocationCheck.h"

#include <QDir>
#include <QDirIterator>
#include <QFileInfo>

#include <Windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <array>
#include <cwchar>
#include <string>

#pragma comment(lib, "advapi32.lib")

namespace ks::autostart
{
    namespace
    {
        // 普通权限对文件、目录、上级目录拥有这些权限之一，就能替换以管理员运行的程序。
        constexpr DWORD kFileModifyRights = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | DELETE | WRITE_DAC | WRITE_OWNER;
        constexpr DWORD kDirectoryModifyRights =
            FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_DELETE_CHILD | FILE_WRITE_EA | DELETE | WRITE_DAC | WRITE_OWNER;
        constexpr DWORD kAncestorReplaceRights = DELETE | WRITE_DAC | WRITE_OWNER;
        // 程序目录下最多检查的条目数；超过时按无法确认处理，避免在巨大目录上长时间扫描。
        constexpr int kMaximumCheckedEntries = 5000;
        // TrustedInstaller 服务的固定 SID；与 SYSTEM、Administrators 一起作为可持有改动权限的可信主体。
        constexpr wchar_t kTrustedInstallerSid[] = L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

        // processIsAdministrator：当前进程令牌是否启用了 Administrators 组（关闭 UAC 的管理员会是 true）。
        bool processIsAdministrator()
        {
            BYTE sidBuffer[SECURITY_MAX_SID_SIZE] = {};
            DWORD sidSize = static_cast<DWORD>(sizeof(sidBuffer));
            if (::CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, sidBuffer, &sidSize) == FALSE)
            {
                return false;
            }
            BOOL isMember = FALSE;
            if (::CheckTokenMembership(nullptr, sidBuffer, &isMember) == FALSE)
            {
                return false;
            }
            return isMember != FALSE;
        }

        // duplicateForAccessCheck：复制当前进程令牌为识别级令牌，供 AccessCheck 使用；失败返回空。
        HANDLE duplicateForAccessCheck(HANDLE processToken)
        {
            HANDLE duplicateToken = nullptr;
            if (::DuplicateToken(processToken, SecurityIdentification, &duplicateToken) == FALSE)
            {
                return nullptr;
            }
            return duplicateToken;
        }

        // acquireLimitedToken：取得“不提权时”的令牌，用于判断当前账户的普通权限进程能对路径做什么。
        // 已提权时取关联的普通令牌，未提权的管理员与标准用户复制当前令牌；返回的令牌用于 AccessCheck，调用方负责关闭。
        // 标准用户同样要检查：任务本身虽以普通权限运行，但设置时要以管理员身份运行同目录的 KSword 注册助手，
        // 它的 DLL 在任何检查代码运行前就已加载。
        // 关闭了 UAC 的管理员把 daclOnly 置为 true（返回空令牌，只做 DACL 检查，防其他账户改写）。
        HANDLE acquireLimitedToken(bool* daclOnly)
        {
            *daclOnly = false;
            HANDLE processToken = nullptr;
            if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &processToken) == FALSE)
            {
                return nullptr;
            }
            HANDLE limitedToken = nullptr;
            TOKEN_ELEVATION_TYPE elevationType = TokenElevationTypeDefault;
            DWORD returnedLength = 0;
            if (::GetTokenInformation(processToken, TokenElevationType, &elevationType,
                static_cast<DWORD>(sizeof(elevationType)), &returnedLength) != FALSE)
            {
                if (elevationType == TokenElevationTypeFull)
                {
                    // 没有 SeTcbPrivilege 时得到的是识别级模拟令牌，正好用于 AccessCheck。
                    TOKEN_LINKED_TOKEN linkedToken = {};
                    if (::GetTokenInformation(processToken, TokenLinkedToken, &linkedToken,
                        static_cast<DWORD>(sizeof(linkedToken)), &returnedLength) != FALSE)
                    {
                        limitedToken = linkedToken.LinkedToken;
                    }
                }
                else if (elevationType == TokenElevationTypeLimited)
                {
                    limitedToken = duplicateForAccessCheck(processToken);
                }
                else if (processIsAdministrator())
                {
                    *daclOnly = true;
                }
                else
                {
                    // 标准用户：当前令牌就是普通权限令牌。
                    limitedToken = duplicateForAccessCheck(processToken);
                }
            }
            ::CloseHandle(processToken);
            return limitedToken;
        }

        // isTrustedPrincipal：只有 SYSTEM、Administrators 与 TrustedInstaller 可以持有改动权限。
        // CREATOR OWNER 只是继承占位、OWNER RIGHTS 代表所有者（所有者另行检查），两者不单独授予任何人。
        bool isTrustedPrincipal(PSID sid)
        {
            if (sid == nullptr || ::IsValidSid(sid) == FALSE)
            {
                return false;
            }
            if (::IsWellKnownSid(sid, WinLocalSystemSid) != FALSE
                || ::IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != FALSE
                || ::IsWellKnownSid(sid, WinCreatorOwnerSid) != FALSE
                || ::IsWellKnownSid(sid, WinCreatorOwnerRightsSid) != FALSE)
            {
                return true;
            }
            LPWSTR sidText = nullptr;
            if (::ConvertSidToStringSidW(sid, &sidText) == FALSE || sidText == nullptr)
            {
                return false;
            }
            const bool trustedInstaller = std::wcscmp(sidText, kTrustedInstallerSid) == 0;
            ::LocalFree(sidText);
            return trustedInstaller;
        }

        // onlyTrustedCanModify：检查安全描述符的所有者与 DACL。
        // 所有者不可信、DACL 为空，或有任何生效的允许项把 rights 中的权限给了不可信主体，trusted 输出 false。
        // 这样另一个标准用户、Users、Authenticated Users 等单独持有的写权限也会被发现，
        // 不依赖当前账户令牌里有没有这些身份。解析失败返回 false。
        bool onlyTrustedCanModify(PSECURITY_DESCRIPTOR descriptor, const DWORD rights, bool* trusted)
        {
            PSID owner = nullptr;
            BOOL ownerDefaulted = FALSE;
            if (::GetSecurityDescriptorOwner(descriptor, &owner, &ownerDefaulted) == FALSE)
            {
                return false;
            }
            // 所有者隐含改权限的能力，必须是可信主体。
            if (!isTrustedPrincipal(owner))
            {
                *trusted = false;
                return true;
            }
            BOOL daclPresent = FALSE;
            BOOL daclDefaulted = FALSE;
            PACL dacl = nullptr;
            if (::GetSecurityDescriptorDacl(descriptor, &daclPresent, &dacl, &daclDefaulted) == FALSE)
            {
                return false;
            }
            // 没有 DACL 等于所有人完全控制。
            if (daclPresent == FALSE || dacl == nullptr)
            {
                *trusted = false;
                return true;
            }
            ACL_SIZE_INFORMATION sizeInformation = {};
            if (::GetAclInformation(dacl, &sizeInformation, static_cast<DWORD>(sizeof(sizeInformation)), AclSizeInformation) == FALSE)
            {
                return false;
            }
            GENERIC_MAPPING mapping = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
            for (DWORD aceIndex = 0; aceIndex < sizeInformation.AceCount; ++aceIndex)
            {
                void* aceAddress = nullptr;
                if (::GetAce(dacl, aceIndex, &aceAddress) == FALSE || aceAddress == nullptr)
                {
                    return false;
                }
                const ACE_HEADER* header = static_cast<const ACE_HEADER*>(aceAddress);
                // 只继承给子项的条目不作用于本对象；子项会在遍历时各自检查。
                if ((header->AceFlags & INHERIT_ONLY_ACE) != 0)
                {
                    continue;
                }
                if (header->AceType == ACCESS_ALLOWED_ACE_TYPE || header->AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE)
                {
                    // 两种类型布局相同：头、掩码、SID。泛型权限先映射成具体文件权限再比较。
                    const ACCESS_ALLOWED_ACE* allowedAce = static_cast<const ACCESS_ALLOWED_ACE*>(aceAddress);
                    ACCESS_MASK mask = allowedAce->Mask;
                    ::MapGenericMask(&mask, &mapping);
                    PSID aceSid = const_cast<DWORD*>(&allowedAce->SidStart);
                    if ((mask & rights) != 0 && !isTrustedPrincipal(aceSid))
                    {
                        *trusted = false;
                        return true;
                    }
                    continue;
                }
                if (header->AceType == ACCESS_ALLOWED_OBJECT_ACE_TYPE
                    || header->AceType == ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE
                    || header->AceType == ACCESS_ALLOWED_COMPOUND_ACE_TYPE)
                {
                    // 文件系统不使用这些允许类型；无法逐项判断时按不可信处理。
                    *trusted = false;
                    return true;
                }
                // 拒绝项等其它类型只会收紧权限，跳过。
            }
            *trusted = true;
            return true;
        }

        // evaluatePathAccess：输入普通令牌（可为空）、路径与危险权限；exposed 输出该路径能否被非管理员改动。
        // 同时做两项检查：DACL/所有者白名单（覆盖任何其他账户）与普通令牌的 AccessCheck（含完整性级别规则）。
        // 读取安全描述符或检查失败返回 false。
        bool evaluatePathAccess(HANDLE token, const QString& path, const DWORD rights, bool* exposed)
        {
            const std::wstring nativePath = QDir::toNativeSeparators(path).toStdWString();
            PSECURITY_DESCRIPTOR descriptor = nullptr;
            const DWORD readResult = ::GetNamedSecurityInfoW(nativePath.c_str(), SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION,
                nullptr, nullptr, nullptr, nullptr, &descriptor);
            if (readResult != ERROR_SUCCESS || descriptor == nullptr)
            {
                if (descriptor != nullptr)
                {
                    ::LocalFree(descriptor);
                }
                return false;
            }

            // 第一项：所有者与 DACL 只把改动权限给可信主体。
            bool onlyTrusted = false;
            const bool scanned = onlyTrustedCanModify(descriptor, rights, &onlyTrusted);

            // 第二项：当前账户不提权时实际能拿到的权限；没有普通令牌（已关闭 UAC 的管理员）时跳过。
            bool accessChecked = true;
            DWORD grantedRights = 0;
            if (token != nullptr)
            {
                GENERIC_MAPPING mapping = { FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS };
                std::array<BYTE, 512> privilegeBuffer = {};
                DWORD privilegeLength = static_cast<DWORD>(privilegeBuffer.size());
                DWORD grantedAccess = 0;
                BOOL accessStatus = FALSE;
                accessChecked = ::AccessCheck(descriptor, token, MAXIMUM_ALLOWED, &mapping,
                    reinterpret_cast<PPRIVILEGE_SET>(privilegeBuffer.data()), &privilegeLength,
                    &grantedAccess, &accessStatus) != FALSE;
                grantedRights = accessStatus != FALSE ? grantedAccess : 0;
            }
            ::LocalFree(descriptor);
            if (!scanned || !accessChecked)
            {
                return false;
            }
            *exposed = !onlyTrusted || (grantedRights & rights) != 0;
            return true;
        }
    }

    LocationSafety checkElevatedLaunchLocation(const QString& programPath)
    {
        // daclOnly：关闭 UAC 的管理员，没有普通令牌可比。
        bool daclOnly = false;
        HANDLE limitedToken = acquireLimitedToken(&daclOnly);
        if (limitedToken == nullptr && !daclOnly)
        {
            return LocationSafety::Unknown;
        }

        // grants：路径的 rights 权限可能落在非管理员手里（任何账户）时返回 true；检查失败时记为无法确认。
        bool checkFailed = false;
        const auto grants = [limitedToken, &checkFailed](const QString& path, const DWORD rights) -> bool
        {
            bool exposed = false;
            if (!evaluatePathAccess(limitedToken, path, rights, &exposed))
            {
                checkFailed = true;
                return false;
            }
            return exposed;
        };

        LocationSafety result = LocationSafety::Protected;
        const QString programDirectory = QFileInfo(programPath).absolutePath();

        // 1) 程序目录与其下全部条目：可写、可删、可改权限都算不安全。
        if (grants(programDirectory, kDirectoryModifyRights))
        {
            result = LocationSafety::UserWritable;
        }
        int checkedEntries = 0;
        QDirIterator iterator(programDirectory,
            QDir::AllEntries | QDir::NoDotAndDotDot | QDir::Hidden | QDir::System,
            QDirIterator::Subdirectories);
        while (result == LocationSafety::Protected && iterator.hasNext())
        {
            const QString entryPath = iterator.next();
            ++checkedEntries;
            if (checkedEntries > kMaximumCheckedEntries)
            {
                checkFailed = true;
                break;
            }
            const DWORD rights = iterator.fileInfo().isDir() ? kDirectoryModifyRights : kFileModifyRights;
            if (grants(entryPath, rights))
            {
                result = LocationSafety::UserWritable;
            }
        }

        // 2) 上级目录链：某一级能被删除/改名，或其父目录允许删除子项，就能把整个目录换掉。
        QDir currentDirectory(programDirectory);
        while (result == LocationSafety::Protected)
        {
            const QString currentPath = currentDirectory.absolutePath();
            if (!currentDirectory.cdUp())
            {
                break;
            }
            const QString parentPath = currentDirectory.absolutePath();
            if (parentPath == currentPath)
            {
                break;
            }
            if (grants(currentPath, kAncestorReplaceRights) || grants(parentPath, FILE_DELETE_CHILD))
            {
                result = LocationSafety::UserWritable;
            }
        }
        if (limitedToken != nullptr)
        {
            ::CloseHandle(limitedToken);
        }

        if (result == LocationSafety::Protected && checkFailed)
        {
            return LocationSafety::Unknown;
        }
        return result;
    }
}
