// ============================================================
// ksword/persist/persist_locate.cpp
// 命名空间：ks::persist
// 作用：
// - 求出持久化内容清单用到的各个根（主程序目录、已知文件夹、临时目录、Windows 目录、固定卷、Light 目录、桌面、用户缓存目录）；
// - 把清单位置模板拆成“父位置 + 最后一段”，提供最后一段的通配匹配（* 与 {PID}）；
// - 判断位置是否位于允许根之内、路径上是否有重解析点，并在删除后清理确认已空的上级。
// 约束：
// - 只读求根：SHGetKnownFolderPath 只用 KF_FLAG_DEFAULT（不带 KF_FLAG_CREATE），从不建目录；
// - 注册表只用 RegOpenKeyExW / RegQueryInfoKeyW 读取，从不调用 RegCreateKeyExW；
// - 本文件不依赖 Qt、不写日志，只返回值。
// ============================================================

#include "persist_locate.h"

#include "../service/service.h"

#include <ShlObj.h>
#include <KnownFolders.h>
#include <sddl.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <string>
#include <string_view>
#include <vector>

// 链接库：已知文件夹（Shell32）、CoTaskMemFree（Ole32）、注册表与令牌（Advapi32）；主工程已链接，这里写明便于单独编译。
#pragma comment(lib, "Shell32.lib")
#pragma comment(lib, "Ole32.lib")
#pragma comment(lib, "Advapi32.lib")

namespace ks::persist
{
    namespace
    {
        // RootMarker：模板开头的根标记（含末尾反斜杠）与它代表的根。
        struct RootMarker
        {
            const wchar_t* text = nullptr; // text：标记文字，比较时不区分大小写；末尾反斜杠让文案抽取跳过它。
            Root root = Root::None;        // root：标记代表的根。
        };

        // kRootMarkers：除任务计划程序（单个前导反斜杠）以外的全部根标记。
        constexpr RootMarker kRootMarkers[] = {
            {L"<exe>\\", Root::ExeDir},
            {L"%LOCALAPPDATA%\\", Root::LocalAppData},
            {L"%APPDATA%\\", Root::RoamingAppData},
            {L"%TEMP%\\", Root::Temp},
            {L"%SystemRoot%\\", Root::SystemRoot},
            {L"%ProgramData%\\", Root::ProgramData},
            {L"%Startup%\\", Root::StartupFolder},
            {L"<volumes>\\", Root::FixedVolumes},
            {L"<light>\\", Root::LightDir},
            {L"%Desktop%\\", Root::Desktop},
            {L"<usercache>\\", Root::UserCache},
            {L"HKCU\\", Root::Hkcu},
            {L"HKLM\\", Root::Hklm},
        };

        // kMaxCleanupDepth：空父级清理最多向上走的层数，防止异常路径导致长循环。
        constexpr int kMaxCleanupDepth = 32;

        // kMaxMatchSteps：一次通配匹配最多尝试的步数，防止病态模式导致回溯爆炸。
        constexpr int kMaxMatchSteps = 200000;

        // kMaxPidDigits：{PID} 最多匹配的十进制位数（uint32 最大 10 位）。
        constexpr std::size_t kMaxPidDigits = 10;

        // StartsWithNoCase 作用：判断 text 是否以 prefix 开头（不区分大小写的序数比较）。
        // 调用方式：StartsWithNoCase(path, root)；传入两个文本视图；传出：是前缀返回 true。
        bool StartsWithNoCase(std::wstring_view text, std::wstring_view prefix)
        {
            // 长度不够时直接否定，避免越界截取。
            if (text.size() < prefix.size())
            {
                return false;
            }
            return SameLocation(text.substr(0, prefix.size()), prefix);
        }

        // IsStrictlyUnder 作用：判断 location 是否严格位于 root 之下（以 root + 反斜杠开头且更长）。
        // 传入：location 为规范位置；root 为根位置（不带末尾反斜杠）。传出：位于其下返回 true。
        bool IsStrictlyUnder(std::wstring_view location, std::wstring_view root)
        {
            // 空根从不包含任何位置；位置必须比根至少多出“\x”两个字符。
            if (root.empty() || location.size() <= root.size() + 1)
            {
                return false;
            }
            if (location[root.size()] != L'\\')
            {
                return false;
            }
            return StartsWithNoCase(location, root);
        }

        // NormalizeDirectory 作用：把目录文字规范成“反斜杠分隔、无 \\?\ 前缀、无末尾反斜杠”的形式。
        // 传入：path 为原始目录（可能来自 Qt 的正斜杠路径）。传出：规范后的目录；空串原样返回。
        std::wstring NormalizeDirectory(std::wstring path)
        {
            // 正斜杠统一换成反斜杠，兼容调用方传入 Qt 风格路径。
            for (wchar_t& character : path)
            {
                if (character == L'/')
                {
                    character = L'\\';
                }
            }
            // 去掉扩展长度前缀：\\?\UNC\server → \\server，\\?\C:\ → C:\。
            if (StartsWithNoCase(path, L"\\\\?\\UNC\\"))
            {
                path = L"\\\\" + path.substr(8);
            }
            else if (StartsWithNoCase(path, L"\\\\?\\"))
            {
                path = path.substr(4);
            }
            // 去掉末尾反斜杠（盘符根 C:\ 变成 C:，与固定卷根写法一致）。
            while (!path.empty() && path.back() == L'\\')
            {
                path.pop_back();
            }
            return path;
        }

        // KnownFolderPath 作用：只读取得已知文件夹路径（KF_FLAG_DEFAULT，不创建目录）。
        // 传入：folderId 为 FOLDERID_*。传出：规范目录；不存在或失败时返回空串（相关模板被跳过）。
        std::wstring KnownFolderPath(REFKNOWNFOLDERID folderId)
        {
            // rawPath：系统分配的路径缓冲，无论成功与否都用 CoTaskMemFree 释放（空指针也安全）。
            PWSTR rawPath = nullptr;
            const HRESULT result = ::SHGetKnownFolderPath(folderId, KF_FLAG_DEFAULT, nullptr, &rawPath);
            // folder：复制出的路径文本。
            std::wstring folder;
            if (SUCCEEDED(result) && rawPath != nullptr)
            {
                folder.assign(rawPath);
            }
            ::CoTaskMemFree(rawPath);
            return NormalizeDirectory(folder);
        }

        // CurrentAccountSidText 作用：读取当前进程令牌的用户 SID 文本（S-1-5-21-…）。
        // 传出：SID 文本；取不到时返回空串（含 {SID} 的模板被跳过）。
        std::wstring CurrentAccountSidText()
        {
            // processToken：当前进程令牌，只用 TOKEN_QUERY 打开。
            HANDLE processToken = nullptr;
            if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &processToken) == FALSE)
            {
                return std::wstring();
            }
            // requiredLength：TOKEN_USER 所需字节数，先探测再分配。
            DWORD requiredLength = 0;
            ::GetTokenInformation(processToken, TokenUser, nullptr, 0, &requiredLength);
            // tokenUserBuffer：TOKEN_USER 结构缓冲。
            std::vector<BYTE> tokenUserBuffer(requiredLength == 0 ? 1 : requiredLength);
            // sidText：转换得到的 SID 文本。
            std::wstring sidText;
            if (requiredLength > 0
                && ::GetTokenInformation(processToken, TokenUser, tokenUserBuffer.data(), requiredLength, &requiredLength) != FALSE)
            {
                const TOKEN_USER* tokenUser = reinterpret_cast<const TOKEN_USER*>(tokenUserBuffer.data());
                // rawSid：ConvertSidToStringSidW 分配的文本，用 LocalFree 释放。
                LPWSTR rawSid = nullptr;
                if (::ConvertSidToStringSidW(tokenUser->User.Sid, &rawSid) != FALSE && rawSid != nullptr)
                {
                    sidText.assign(rawSid);
                    ::LocalFree(rawSid);
                }
            }
            ::CloseHandle(processToken);
            return sidText;
        }

        // TempDirectory 作用：取当前账户临时目录（GetTempPathW 去掉末尾反斜杠）。
        // 传出：规范目录；失败返回空串。
        std::wstring TempDirectory()
        {
            // buffer：GetTempPathW 输出缓冲，MAX_PATH + 1 足够（该接口最长返回 MAX_PATH）。
            wchar_t buffer[MAX_PATH + 1] = {};
            const DWORD length = ::GetTempPathW(static_cast<DWORD>(MAX_PATH + 1), buffer);
            if (length == 0 || length > static_cast<DWORD>(MAX_PATH))
            {
                return std::wstring();
            }
            return NormalizeDirectory(std::wstring(buffer, length));
        }

        // WindowsDirectory 作用：取 Windows 目录（GetWindowsDirectoryW）。
        // 传出：规范目录；失败返回空串。
        std::wstring WindowsDirectory()
        {
            // buffer：Windows 目录输出缓冲。
            wchar_t buffer[MAX_PATH + 1] = {};
            const UINT length = ::GetWindowsDirectoryW(buffer, static_cast<UINT>(MAX_PATH + 1));
            if (length == 0 || length > static_cast<UINT>(MAX_PATH))
            {
                return std::wstring();
            }
            return NormalizeDirectory(std::wstring(buffer, length));
        }

        // EnumerateFixedVolumes 作用：列出全部固定卷根（形如 "C:"），只读，不访问卷内容。
        // 传出：卷根列表；失败返回空列表。
        std::vector<std::wstring> EnumerateFixedVolumes()
        {
            // volumes：结果列表。
            std::vector<std::wstring> volumes;
            // requiredLength：GetLogicalDriveStringsW 需要的字符数（含结尾空字符）。
            const DWORD requiredLength = ::GetLogicalDriveStringsW(0, nullptr);
            if (requiredLength == 0)
            {
                return volumes;
            }
            // buffer：形如 "C:\\\0D:\\\0\0" 的多串缓冲。
            std::vector<wchar_t> buffer(static_cast<std::size_t>(requiredLength) + 1, L'\0');
            const DWORD written = ::GetLogicalDriveStringsW(static_cast<DWORD>(buffer.size()), buffer.data());
            if (written == 0 || written >= buffer.size())
            {
                return volumes;
            }
            // 逐个根检查卷类型，只保留固定卷。
            const wchar_t* current = buffer.data();
            while (*current != L'\0')
            {
                const std::wstring rootText(current);
                if (::GetDriveTypeW(rootText.c_str()) == DRIVE_FIXED && rootText.size() >= 2)
                {
                    volumes.push_back(rootText.substr(0, 2));
                }
                current += rootText.size() + 1;
            }
            return volumes;
        }

        // FileExistsPlain 作用：判断路径是否为存在的普通文件（不是目录）。
        // 传入：path 为完整路径。传出：存在且不是目录返回 true。
        bool FileExistsPlain(const std::wstring& path)
        {
            const DWORD attributes = ::GetFileAttributesW(path.c_str());
            return attributes != INVALID_FILE_ATTRIBUTES && (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0;
        }

        // ResolveLightDirectory 作用：按 KswordARK 服务的映像路径求 KswordARKLight 所在目录。
        // 规则：服务映像所在目录里有 KswordARKLight.exe，且该目录不同于主程序目录时才返回它。
        // 传入：exeDir 为主程序目录；systemRoot 为 Windows 目录（用于展开 \SystemRoot\ 写法）。
        // 传出：Light 目录；条件不满足或查询失败返回空串。
        std::wstring ResolveLightDirectory(const std::wstring& exeDir, const std::wstring& systemRoot)
        {
            // config：KswordARK 服务配置（只读查询，SERVICE_QUERY_CONFIG）。
            ks::service::ServiceConfig config;
            if (!ks::service::QueryServiceConfig(L"KswordARK", &config) || config.binaryPath.empty())
            {
                return std::wstring();
            }
            // imagePath：去掉首尾空白与引号后的映像路径。
            std::wstring imagePath = config.binaryPath;
            while (!imagePath.empty() && std::iswspace(static_cast<wint_t>(imagePath.front())) != 0)
            {
                imagePath.erase(imagePath.begin());
            }
            while (!imagePath.empty() && std::iswspace(static_cast<wint_t>(imagePath.back())) != 0)
            {
                imagePath.pop_back();
            }
            if (imagePath.size() >= 2 && imagePath.front() == L'"' && imagePath.back() == L'"')
            {
                imagePath = imagePath.substr(1, imagePath.size() - 2);
            }
            // 驱动服务常见三种写法：\??\C:\...、\SystemRoot\...、System32\...（相对 Windows 目录）。
            if (StartsWithNoCase(imagePath, L"\\??\\"))
            {
                imagePath = imagePath.substr(4);
            }
            else if (StartsWithNoCase(imagePath, L"\\SystemRoot\\"))
            {
                if (systemRoot.empty())
                {
                    return std::wstring();
                }
                imagePath = systemRoot + imagePath.substr(11);
            }
            else if (imagePath.size() >= 2 && imagePath[1] != L':' && imagePath.front() != L'\\')
            {
                if (systemRoot.empty())
                {
                    return std::wstring();
                }
                imagePath = systemRoot + L"\\" + imagePath;
            }
            // directory：映像所在目录。
            const std::size_t lastSlash = imagePath.find_last_of(L"\\/");
            if (lastSlash == std::wstring::npos || lastSlash == 0)
            {
                return std::wstring();
            }
            const std::wstring directory = NormalizeDirectory(imagePath.substr(0, lastSlash));
            // 与主程序同目录时那是发行包原件，不算 Light 目录。
            if (directory.empty() || (!exeDir.empty() && SameLocation(directory, exeDir)))
            {
                return std::wstring();
            }
            if (!FileExistsPlain(directory + L"\\KswordARKLight.exe"))
            {
                return std::wstring();
            }
            return directory;
        }

        // DetectRootMarker 作用：识别模板开头的根标记，并给出标记之后的剩余部分。
        // 传入：text 为一段模板；root、rest 为输出。传出：总是返回 true；无标记时 root 为 None、rest 为整段。
        // 说明：注册表与文件系统标记的 rest 不含开头反斜杠；任务计划程序路径的 rest 为整段（含开头反斜杠）。
        bool DetectRootMarker(const std::wstring& text, Root* root, std::wstring* rest)
        {
            // 逐个比对带反斜杠的标记，命中即截掉标记。
            for (const RootMarker& marker : kRootMarkers)
            {
                const std::wstring_view markerText(marker.text);
                if (StartsWithNoCase(text, markerText))
                {
                    *root = marker.root;
                    *rest = text.substr(markerText.size());
                    return true;
                }
            }
            // 单个前导反斜杠（不是 \\ 开头的网络路径）表示任务计划程序路径。
            if (text.size() >= 2 && text[0] == L'\\' && text[1] != L'\\')
            {
                *root = Root::TaskScheduler;
                *rest = text;
                return true;
            }
            *root = Root::None;
            *rest = text;
            return true;
        }

        // ReplaceAll 作用：把 text 中全部 token 替换为 value（区分大小写）。
        // 传入：text 为待改写文本；token、value 为替换对。传出：无返回值，原地改写。
        void ReplaceAll(std::wstring* text, std::wstring_view token, std::wstring_view value)
        {
            if (text == nullptr || token.empty())
            {
                return;
            }
            // position：下一次查找的起点，跳过已替换内容避免循环替换。
            std::size_t position = text->find(token);
            while (position != std::wstring::npos)
            {
                text->replace(position, token.size(), value);
                position = text->find(token, position + value.size());
            }
        }

        // HasParentReference 作用：判断相对路径是否含 “..” 段（含则视为不安全模板而跳过）。
        // 传入：relative 为根之后的部分。传出：含 “..” 段返回 true。
        bool HasParentReference(const std::wstring& relative)
        {
            // segmentStart：当前段的起点；逐段比较是否恰好为 “..”。
            std::size_t segmentStart = 0;
            while (segmentStart <= relative.size())
            {
                const std::size_t segmentEnd = relative.find(L'\\', segmentStart);
                const std::size_t length = (segmentEnd == std::wstring::npos ? relative.size() : segmentEnd) - segmentStart;
                if (relative.compare(segmentStart, length, L"..") == 0)
                {
                    return true;
                }
                if (segmentEnd == std::wstring::npos)
                {
                    break;
                }
                segmentStart = segmentEnd + 1;
            }
            return false;
        }

        // LeafHasWildcard 作用：判断最后一段是否含 * 或 {PID}。
        bool LeafHasWildcard(const std::wstring& leaf)
        {
            if (leaf.find(L'*') != std::wstring::npos)
            {
                return true;
            }
            // 逐个位置比较 {PID}（不区分大小写）。
            for (std::size_t index = 0; index + 5 <= leaf.size(); ++index)
            {
                if (SameLocation(std::wstring_view(leaf).substr(index, 5), L"{PID}"))
                {
                    return true;
                }
            }
            return false;
        }

        // SplitParentLeaf 作用：按最后一个反斜杠把完整位置拆成父位置与最后一段。
        // 传入：full 为完整位置；parent、leaf 为输出。传出：两段都非空返回 true。
        bool SplitParentLeaf(const std::wstring& full, std::wstring* parent, std::wstring* leaf)
        {
            const std::size_t lastSlash = full.find_last_of(L'\\');
            if (lastSlash == std::wstring::npos || lastSlash == 0 || lastSlash + 1 >= full.size())
            {
                return false;
            }
            *parent = full.substr(0, lastSlash);
            *leaf = full.substr(lastSlash + 1);
            return true;
        }

        // CharEqualNoCase 作用：不区分大小写比较两个字符（序数比较，与文件系统一致）。
        bool CharEqualNoCase(wchar_t left, wchar_t right)
        {
            if (left == right)
            {
                return true;
            }
            return ::CompareStringOrdinal(&left, 1, &right, 1, TRUE) == CSTR_EQUAL;
        }

        // MatchLeafFrom 作用：从 pattern[patternIndex] 与 name[nameIndex] 开始递归匹配（回溯实现）。
        // 传入：pattern、name 为整串；两个下标为当前位置；pidOut 为捕获输出（可空）；steps 为剩余步数计数。
        // 传出：剩余部分完全匹配返回 true，并在匹配到 {PID} 时写入捕获值。
        bool MatchLeafFrom(std::wstring_view pattern, std::size_t patternIndex,
            std::wstring_view name, std::size_t nameIndex,
            std::uint32_t* pidOut, int* steps)
        {
            // 步数用尽视为不匹配，保证最坏情况可控。
            if (--(*steps) <= 0)
            {
                return false;
            }
            // 模式与名称同时走完才算匹配。
            if (patternIndex >= pattern.size())
            {
                return nameIndex >= name.size();
            }
            // * 匹配任意串：合并连续的 *，再尝试每个可能的剩余起点。
            if (pattern[patternIndex] == L'*')
            {
                std::size_t nextPattern = patternIndex;
                while (nextPattern < pattern.size() && pattern[nextPattern] == L'*')
                {
                    ++nextPattern;
                }
                for (std::size_t candidate = nameIndex; candidate <= name.size(); ++candidate)
                {
                    if (MatchLeafFrom(pattern, nextPattern, name, candidate, pidOut, steps))
                    {
                        return true;
                    }
                }
                return false;
            }
            // {PID} 匹配一段十进制数字，优先尝试最长的数字串。
            if (patternIndex + 5 <= pattern.size() && SameLocation(pattern.substr(patternIndex, 5), L"{PID}"))
            {
                // digitCount：从 nameIndex 起连续数字的个数（最多 10 位）。
                std::size_t digitCount = 0;
                while (nameIndex + digitCount < name.size()
                    && digitCount < kMaxPidDigits
                    && name[nameIndex + digitCount] >= L'0'
                    && name[nameIndex + digitCount] <= L'9')
                {
                    ++digitCount;
                }
                for (std::size_t length = digitCount; length >= 1; --length)
                {
                    // value：这一段数字的数值，超出 uint32 的段不接受。
                    std::uint64_t value = 0;
                    for (std::size_t offset = 0; offset < length; ++offset)
                    {
                        value = value * 10u + static_cast<std::uint64_t>(name[nameIndex + offset] - L'0');
                    }
                    if (value <= 0xFFFFFFFFull
                        && MatchLeafFrom(pattern, patternIndex + 5, name, nameIndex + length, pidOut, steps))
                    {
                        if (pidOut != nullptr)
                        {
                            *pidOut = static_cast<std::uint32_t>(value);
                        }
                        return true;
                    }
                }
                return false;
            }
            // 普通字符逐个比较。
            if (nameIndex >= name.size() || !CharEqualNoCase(pattern[patternIndex], name[nameIndex]))
            {
                return false;
            }
            return MatchLeafFrom(pattern, patternIndex + 1, name, nameIndex + 1, pidOut, steps);
        }

        // AllowedRoots 作用：列出允许清理与删除的根（文件系统根与注册表根）。
        // 传入：context 为上下文。传出：非空根列表（不带末尾反斜杠）。
        std::vector<std::wstring> AllowedRoots(const LocateContext& context)
        {
            // roots：结果；按“主程序目录、已知文件夹、临时目录、Windows 临时目录、Light 目录、桌面、用户缓存目录、注册表根”顺序。
            // 桌面与用户缓存目录只为安装程序快捷方式与 KSword MCP 运行环境而列；两者本身是止点，从不被清理。
            std::vector<std::wstring> roots;
            const std::wstring candidates[] = {
                context.exeDir,
                context.localAppData,
                context.roamingAppData,
                context.temp,
                context.programData,
                context.startupFolder,
                context.systemRoot.empty() ? std::wstring() : context.systemRoot + L"\\Temp",
                context.lightDir,
                context.desktop,
                context.userCache,
                L"HKCU\\Software",
                L"HKLM\\SOFTWARE",
                L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\KswordARK",
            };
            for (const std::wstring& candidate : candidates)
            {
                if (!candidate.empty())
                {
                    roots.push_back(candidate);
                }
            }
            return roots;
        }

        // IsStopLocation 作用：判断位置是否为清理止点（任一允许根、Windows 目录、卷根或系统关键键）。
        // 传入：context 为上下文；location 为规范位置。传出：是止点返回 true（止点本身从不删除）。
        bool IsStopLocation(const LocateContext& context, const std::wstring& location)
        {
            // 允许根本身是止点（处理临时目录位于 LocalAppData 之内这类嵌套）。
            for (const std::wstring& root : AllowedRoots(context))
            {
                if (SameLocation(location, root))
                {
                    return true;
                }
            }
            // 其它解析到的根与系统关键位置同样是止点。
            // 崩溃转储目录（含 TEMP 下的备用目录）也是止点：崩溃处理只在启动时建一次目录，
            // 删掉最后一个转储后若连目录一起清掉，本次运行再崩溃就写不出转储。
            // 开始菜单“程序”文件夹是止点：删掉安装程序的开始菜单快捷方式后只清理 KswordARK 子文件夹，绝不向上删系统文件夹。
            const std::wstring extraStops[] = {
                context.systemRoot,
                context.localAppData.empty() ? std::wstring() : context.localAppData + L"\\KswordARK\\CrashDumps",
                context.temp.empty() ? std::wstring() : context.temp + L"\\KswordARK-CrashDumps",
                context.roamingAppData.empty() ? std::wstring()
                    : context.roamingAppData + L"\\Microsoft\\Windows\\Start Menu\\Programs",
                L"HKCU\\Software\\Classes",
                L"HKCU\\Software\\Microsoft",
                L"HKLM\\SOFTWARE\\Classes",
                L"HKLM\\SOFTWARE\\Microsoft",
            };
            for (const std::wstring& stop : extraStops)
            {
                if (!stop.empty() && SameLocation(location, stop))
                {
                    return true;
                }
            }
            for (const std::wstring& volume : context.fixedVolumes)
            {
                if (SameLocation(location, volume))
                {
                    return true;
                }
            }
            return false;
        }

        // ParentLocation 作用：返回规范位置的上一级（去掉最后一个反斜杠及之后部分）。
        // 传出：上一级；没有上一级时返回空串。
        std::wstring ParentLocation(const std::wstring& location)
        {
            const std::size_t lastSlash = location.find_last_of(L'\\');
            if (lastSlash == std::wstring::npos || lastSlash == 0)
            {
                return std::wstring();
            }
            return location.substr(0, lastSlash);
        }

        // IsDrivePath 作用：判断是否为 “X:\...” 形式的本地完整路径。
        bool IsDrivePath(const std::wstring& path)
        {
            return path.size() >= 3
                && std::iswalpha(static_cast<wint_t>(path[0])) != 0
                && path[1] == L':'
                && path[2] == L'\\';
        }

        // Win32PathArgument 作用：路径过长时加 \\?\ 前缀，供文件系统接口使用。
        // 传入：path 为规范完整路径。传出：可直接传给 Win32 文件接口的文字。
        std::wstring Win32PathArgument(const std::wstring& path)
        {
            if (path.size() < static_cast<std::size_t>(MAX_PATH - 12))
            {
                return path;
            }
            if (path.size() >= 2 && path[0] == L'\\' && path[1] == L'\\')
            {
                return L"\\\\?\\UNC\\" + path.substr(2);
            }
            return L"\\\\?\\" + path;
        }

        // IsMissingPathError 作用：判断错误码是否表示“位置不存在”（不存在时没有可跟随的链接）。
        bool IsMissingPathError(DWORD error)
        {
            return error == ERROR_FILE_NOT_FOUND
                || error == ERROR_PATH_NOT_FOUND
                || error == ERROR_INVALID_NAME
                || error == ERROR_DIRECTORY
                || error == ERROR_NOT_READY
                || error == ERROR_INVALID_DRIVE;
        }

        // kRegistryLinkValueName 用途：注册表链接键保存目标的值名（值名不区分大小写，写成小写）。
        constexpr const wchar_t* kRegistryLinkValueName = L"symboliclinkvalue";

        // kRegistryVendorPrefixes 用途：空父级清理只在这些 KSword 厂商键之内进行（含厂商键本身）。
        // 说明：HKCU\Software\Classes 下的 *\shell、Directory\shell 等是各程序共用的键，
        //       即使为空也可能是用户或别的软件建的，删掉会改变合并视图 HKCR 的写入位置，所以不在清理范围内。
        constexpr const wchar_t* kRegistryVendorPrefixes[] = {
            L"HKCU\\Software\\Ksword",
            L"HKCU\\Software\\KSwordDEV",
            L"HKCU\\Software\\KswordARK",
            L"HKCU\\Software\\KswordARKLight",
            L"HKLM\\SOFTWARE\\Ksword",
            L"HKLM\\SOFTWARE\\KSwordDEV",
            L"HKLM\\SOFTWARE\\KswordARK",
            L"HKLM\\SOFTWARE\\KswordARKLight",
            L"HKLM\\SYSTEM\\CurrentControlSet\\Services\\KswordARK",
        };

        // IsVendorRegistryLocation 作用：判断注册表位置是否为 KSword 厂商键本身或位于其下。
        // 传入：location 为规范注册表位置。传出：是 KSword 自己的键返回 true。
        bool IsVendorRegistryLocation(const std::wstring& location)
        {
            for (const wchar_t* prefix : kRegistryVendorPrefixes)
            {
                if (SameLocation(location, prefix) || IsStrictlyUnder(location, prefix))
                {
                    return true;
                }
            }
            return false;
        }

        // IsSystemRegistryLink 作用：判断子键前缀是否为系统自带的注册表链接（HKCU\Software\Classes、HKLM\SYSTEM\CurrentControlSet）。
        // 传入：root 为根键；prefix 为根下的子键前缀。传出：是系统链接返回 true（这一级跟随链接打开，不当作外来链接拒绝）。
        bool IsSystemRegistryLink(HKEY root, std::wstring_view prefix)
        {
            if (root == HKEY_CURRENT_USER)
            {
                return SameLocation(prefix, L"Software\\Classes");
            }
            if (root == HKEY_LOCAL_MACHINE)
            {
                return SameLocation(prefix, L"SYSTEM\\CurrentControlSet");
            }
            return false;
        }

        // DeleteRegistryKeyIfEmpty 作用：注册表键确认没有子键也没有值时才删除。
        // 处理：逐级不跟随链接打开（任一级是外来链接即放弃），经同一句柄确认为空后按句柄删除，检查与删除是同一个键。
        // 传入：location 为 "HKCU\..."/"HKLM\..."。传出：已删除返回 true；非空、读不到、是链接或删除失败返回 false。
        bool DeleteRegistryKeyIfEmpty(const std::wstring& location)
        {
            // rootKey / subKey：拆出的根键与子键路径。
            HKEY rootKey = nullptr;
            std::wstring subKey;
            if (!SplitRegistryLocation(location, &rootKey, &subKey))
            {
                return false;
            }
            // key：带查询与删除权限、逐级核对过不是链接的句柄。
            HKEY key = nullptr;
            if (OpenRegistryKeyBound(rootKey, subKey, KEY_QUERY_VALUE | DELETE, &key, nullptr) != RegistryChainStatus::Opened)
            {
                return false;
            }
            // subkeyCount / valueCount：键下直接子键数与值数。
            DWORD subkeyCount = 0;
            DWORD valueCount = 0;
            const LSTATUS queryStatus = ::RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, &subkeyCount,
                nullptr, nullptr, &valueCount, nullptr, nullptr, nullptr, nullptr);
            // 确认已空后经同一句柄删除（键在此期间有了子键时删除会失败）。
            bool removed = false;
            if (queryStatus == ERROR_SUCCESS && subkeyCount == 0 && valueCount == 0)
            {
                removed = DeleteRegistryKeyByHandle(key) == ERROR_SUCCESS;
            }
            ::RegCloseKey(key);
            return removed;
        }

        // FileSystemRootCandidates 作用：列出可能包含文件系统位置的已知根（含固定卷根），用于找所属根。
        // 传入：context 为上下文。传出：候选根列表（可能含空串，调用方跳过）。
        std::vector<std::wstring> FileSystemRootCandidates(const LocateContext& context)
        {
            std::vector<std::wstring> roots = {
                context.exeDir,
                context.localAppData,
                context.roamingAppData,
                context.temp,
                context.systemRoot,
                context.programData,
                context.startupFolder,
                context.lightDir,
                context.desktop,
                context.userCache,
            };
            roots.insert(roots.end(), context.fixedVolumes.begin(), context.fixedVolumes.end());
            return roots;
        }

        // BestFileSystemRoot 作用：返回包含 path（或等于 path）的最长已知根。
        // 传入：context 为上下文；path 为完整路径。传出：根路径；不在任何已知根之下返回空串。
        std::wstring BestFileSystemRoot(const LocateContext& context, const std::wstring& path)
        {
            // bestRoot：目前找到的最长匹配根。
            std::wstring bestRoot;
            for (const std::wstring& root : FileSystemRootCandidates(context))
            {
                if (root.empty() || root.size() <= bestRoot.size())
                {
                    continue;
                }
                if (SameLocation(path, root) || IsStrictlyUnder(path, root))
                {
                    bestRoot = root;
                }
            }
            return bestRoot;
        }

        // OpenDirectoryPin 作用：以只读属性权限打开一级目录，共享读写但不共享删除（持有期间不能改名或删除）。
        // 传入：path 为完整目录或卷根（"C:"）；followLink 为是否跟随重解析点（只有根本身跟随）。
        // 传出：句柄；失败返回 INVALID_HANDLE_VALUE，错误码见 GetLastError。
        HANDLE OpenDirectoryPin(const std::wstring& path, bool followLink)
        {
            // argument：卷根 "C:" 补成 "C:\"，否则会被当成该盘的当前目录；过长时加 \\?\ 前缀。
            std::wstring argument = path;
            if (argument.size() == 2 && argument[1] == L':')
            {
                argument.push_back(L'\\');
            }
            argument = Win32PathArgument(argument);
            // flags：目录需要 BACKUP_SEMANTICS；根之下的各级不跟随链接，打开的是这一级本身。
            DWORD flags = static_cast<DWORD>(FILE_FLAG_BACKUP_SEMANTICS);
            if (!followLink)
            {
                flags |= static_cast<DWORD>(FILE_FLAG_OPEN_REPARSE_POINT);
            }
            return ::CreateFileW(argument.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                nullptr, OPEN_EXISTING, flags, nullptr);
        }

        // ReadHandleAttributes 作用：经句柄读取文件属性（含重解析点标志），读的是句柄指向的那个对象的当前属性。
        // 传入：handle 为文件或目录句柄；attributes 为输出。传出：读取成功返回 true。
        bool ReadHandleAttributes(HANDLE handle, DWORD* attributes)
        {
            FILE_ATTRIBUTE_TAG_INFO tagInfo{};
            if (::GetFileInformationByHandleEx(handle, FileAttributeTagInfo, &tagInfo, static_cast<DWORD>(sizeof(tagInfo))) == FALSE)
            {
                return false;
            }
            *attributes = tagInfo.FileAttributes;
            return true;
        }

        // ReadHandleIdentity 作用：经句柄读取对象所在卷的序列号与 128 位文件 ID，用来判断两个句柄是否指向同一个目录。
        // 调用方式：DirectoryPins 合并重复目录时调用。
        // 传入：handle 为文件或目录句柄；volumeSerial 为卷序列号输出；fileId 指向至少 16 字节的文件 ID 输出缓冲。
        // 传出：读取成功返回 true；文件系统不提供 128 位文件 ID（例如 FAT）时返回 false，调用方不做合并。
        bool ReadHandleIdentity(HANDLE handle, std::uint64_t* volumeSerial, std::uint8_t* fileId)
        {
            // idInfo：FileIdInfo 查询结果（卷序列号 + 128 位文件 ID）。
            FILE_ID_INFO idInfo{};
            if (::GetFileInformationByHandleEx(handle, FileIdInfo, &idInfo, static_cast<DWORD>(sizeof(idInfo))) == FALSE)
            {
                return false;
            }
            // 文件 ID 固定 16 字节，与 PinnedHandle::fileId 的长度一致。
            static_assert(sizeof(idInfo.FileId.Identifier) == 16);
            *volumeSerial = static_cast<std::uint64_t>(idInfo.VolumeSerialNumber);
            std::memcpy(fileId, idInfo.FileId.Identifier, sizeof(idInfo.FileId.Identifier));
            return true;
        }
    }

    std::wstring ModuleDirectory()
    {
        // buffer：GetModuleFileNameW 输出缓冲，不够时加倍重试（最多到 32768 字符）。
        std::vector<wchar_t> buffer(MAX_PATH, L'\0');
        while (buffer.size() <= 32768)
        {
            const DWORD length = ::GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
            if (length == 0)
            {
                return std::wstring();
            }
            // 返回值小于缓冲长度表示完整取得路径。
            if (static_cast<std::size_t>(length) < buffer.size())
            {
                const std::wstring modulePath = NormalizeDirectory(std::wstring(buffer.data(), length));
                const std::size_t lastSlash = modulePath.find_last_of(L'\\');
                if (lastSlash == std::wstring::npos)
                {
                    return std::wstring();
                }
                return modulePath.substr(0, lastSlash);
            }
            buffer.resize(buffer.size() * 2, L'\0');
        }
        return std::wstring();
    }

    LocateContext BuildLocateContext(const std::wstring& exeDir)
    {
        // context：逐项只读求根；任何一项失败都只让该字段为空。
        LocateContext context;
        context.exeDir = NormalizeDirectory(exeDir);
        context.accountSid = CurrentAccountSidText();
        context.localAppData = KnownFolderPath(FOLDERID_LocalAppData);
        context.roamingAppData = KnownFolderPath(FOLDERID_RoamingAppData);
        context.temp = TempDirectory();
        context.systemRoot = WindowsDirectory();
        context.programData = KnownFolderPath(FOLDERID_ProgramData);
        context.startupFolder = KnownFolderPath(FOLDERID_Startup);
        context.desktop = KnownFolderPath(FOLDERID_Desktop);
        // userProfile：当前用户主目录；用户缓存目录固定为其下的 .cache（npm 版 KSword MCP 的默认缓存位置），不要求已存在。
        const std::wstring userProfile = KnownFolderPath(FOLDERID_Profile);
        context.userCache = userProfile.empty() ? std::wstring() : userProfile + L"\\.cache";
        context.fixedVolumes = EnumerateFixedVolumes();
        // Light 目录依赖 Windows 目录展开服务映像路径，放在最后求。
        context.lightDir = ResolveLightDirectory(context.exeDir, context.systemRoot);
        return context;
    }

    std::wstring RootPath(const LocateContext& context, Root root)
    {
        // 按根逐个返回；固定卷是多值、无根没有路径，二者都返回空串。
        switch (root)
        {
        case Root::ExeDir:
            return context.exeDir;
        case Root::LocalAppData:
            return context.localAppData;
        case Root::RoamingAppData:
            return context.roamingAppData;
        case Root::Temp:
            return context.temp;
        case Root::SystemRoot:
            return context.systemRoot;
        case Root::ProgramData:
            return context.programData;
        case Root::StartupFolder:
            return context.startupFolder;
        case Root::LightDir:
            return context.lightDir;
        case Root::Desktop:
            return context.desktop;
        case Root::UserCache:
            return context.userCache;
        case Root::Hkcu:
            return L"HKCU";
        case Root::Hklm:
            return L"HKLM";
        case Root::TaskScheduler:
            return L"\\";
        case Root::FixedVolumes:
        case Root::None:
        default:
            return std::wstring();
        }
    }

    std::vector<std::wstring> SplitList(const wchar_t* list)
    {
        // parts：非空段结果。
        std::vector<std::wstring> parts;
        if (list == nullptr)
        {
            return parts;
        }
        // segment：正在累积的当前段。
        std::wstring segment;
        // flushSegment：去掉首尾空白后把非空段放进结果。
        const auto flushSegment = [&parts, &segment]() {
            std::size_t begin = 0;
            std::size_t end = segment.size();
            while (begin < end && std::iswspace(static_cast<wint_t>(segment[begin])) != 0)
            {
                ++begin;
            }
            while (end > begin && std::iswspace(static_cast<wint_t>(segment[end - 1])) != 0)
            {
                --end;
            }
            if (end > begin)
            {
                parts.push_back(segment.substr(begin, end - begin));
            }
            segment.clear();
        };
        // 逐字符扫描，遇到分号结束一段。
        for (const wchar_t* cursor = list; *cursor != L'\0'; ++cursor)
        {
            if (*cursor == L';')
            {
                flushSegment();
            }
            else
            {
                segment.push_back(*cursor);
            }
        }
        flushSegment();
        return parts;
    }

    std::vector<LocationTemplate> ResolveTemplates(const LocateContext& context, const EntryDef& entry)
    {
        // templates：可用的解析结果。
        std::vector<LocationTemplate> templates;
        for (const std::wstring& rawText : SplitList(entry.pattern))
        {
            // text：替换 {SID} 后的模板；取不到 SID 时整段跳过。
            std::wstring text = rawText;
            if (text.find(L"{SID}") != std::wstring::npos)
            {
                if (context.accountSid.empty())
                {
                    continue;
                }
                ReplaceAll(&text, L"{SID}", context.accountSid);
            }
            // root / rest：识别出的根与标记之后的部分。
            Root root = Root::None;
            std::wstring rest;
            DetectRootMarker(text, &root, &rest);
            // 文件系统与注册表模板不允许 “..” 段，也不允许只有根本身。
            if (root != Root::None && root != Root::TaskScheduler && (rest.empty() || HasParentReference(rest)))
            {
                continue;
            }

            // fullPaths：本模板展开后的完整位置（固定卷按卷展开成多个）。
            std::vector<std::wstring> fullPaths;
            switch (root)
            {
            case Root::ExeDir:
            case Root::LocalAppData:
            case Root::RoamingAppData:
            case Root::Temp:
            case Root::SystemRoot:
            case Root::ProgramData:
            case Root::StartupFolder:
            case Root::LightDir:
            case Root::Desktop:
            case Root::UserCache:
            {
                // base：根目录；根不可用时跳过本模板。
                const std::wstring base = RootPath(context, root);
                if (!base.empty())
                {
                    fullPaths.push_back(base + L"\\" + rest);
                }
                break;
            }
            case Root::FixedVolumes:
                for (const std::wstring& volume : context.fixedVolumes)
                {
                    fullPaths.push_back(volume + L"\\" + rest);
                }
                break;
            case Root::Hkcu:
                fullPaths.push_back(L"HKCU\\" + rest);
                break;
            case Root::Hklm:
                fullPaths.push_back(L"HKLM\\" + rest);
                break;
            case Root::TaskScheduler:
                fullPaths.push_back(rest);
                break;
            case Root::None:
            default:
                break;
            }

            // 无根模板：整段就是名称或规格，父位置为空。
            if (root == Root::None)
            {
                LocationTemplate resolved;
                resolved.root = Root::None;
                resolved.text = rawText;
                resolved.leaf = text;
                resolved.wildcard = LeafHasWildcard(text);
                templates.push_back(resolved);
                continue;
            }

            // 有根模板：拆成父位置与最后一段。
            for (const std::wstring& fullPath : fullPaths)
            {
                LocationTemplate resolved;
                resolved.root = root;
                resolved.text = rawText;
                if (root == Root::TaskScheduler)
                {
                    // 任务路径：\KSword 的父位置是根 “\”；\KSword\Task 的父位置是 \KSword。
                    const std::size_t lastSlash = fullPath.find_last_of(L'\\');
                    if (lastSlash == std::wstring::npos || lastSlash + 1 >= fullPath.size())
                    {
                        continue;
                    }
                    resolved.parent = lastSlash == 0 ? std::wstring(L"\\") : fullPath.substr(0, lastSlash);
                    resolved.leaf = fullPath.substr(lastSlash + 1);
                }
                else if (!SplitParentLeaf(fullPath, &resolved.parent, &resolved.leaf))
                {
                    continue;
                }
                resolved.wildcard = LeafHasWildcard(resolved.leaf);
                templates.push_back(resolved);
            }
        }
        return templates;
    }

    bool MatchLeaf(std::wstring_view pattern, std::wstring_view name, std::uint32_t* pidOut)
    {
        // capturedPid：匹配过程中的捕获值，只有整体匹配成功才写给调用方。
        std::uint32_t capturedPid = 0;
        // steps：回溯步数上限。
        int steps = kMaxMatchSteps;
        const bool matched = MatchLeafFrom(pattern, 0, name, 0, &capturedPid, &steps);
        if (matched && pidOut != nullptr)
        {
            *pidOut = capturedPid;
        }
        return matched;
    }

    bool SameLocation(std::wstring_view left, std::wstring_view right)
    {
        // 长度不同直接否定；CompareStringOrdinal 的长度参数是 int，先确认不会截断。
        if (left.size() != right.size())
        {
            return false;
        }
        if (left.empty())
        {
            return true;
        }
        if (left.size() > static_cast<std::size_t>(0x7FFFFFFF))
        {
            return false;
        }
        return ::CompareStringOrdinal(left.data(), static_cast<int>(left.size()),
            right.data(), static_cast<int>(right.size()), TRUE) == CSTR_EQUAL;
    }

    bool IsInsideAllowedRoot(const LocateContext& context, const std::wstring& location)
    {
        // 只要严格位于任一允许根之下即可（根本身不算）。
        for (const std::wstring& root : AllowedRoots(context))
        {
            if (IsStrictlyUnder(location, root))
            {
                return true;
            }
        }
        return false;
    }

    bool HasReparsePointOnPath(const LocateContext& context, const std::wstring& path)
    {
        if (path.empty())
        {
            return true;
        }
        // bestRoot：可能包含该路径的文件系统根里最长的那个，作为逐级检查的起点。
        const std::wstring bestRoot = BestFileSystemRoot(context, path);
        // 不在任何已知根之下：无法判断，按链接处理。
        if (bestRoot.empty())
        {
            return true;
        }
        // 路径就是根本身：根与上级之间没有可检查的层级。
        if (SameLocation(path, bestRoot))
        {
            return false;
        }

        // 从根之后的第一级开始，逐级检查到路径本身。
        std::size_t position = bestRoot.size();
        while (position < path.size())
        {
            const std::size_t next = path.find(L'\\', position + 1);
            const std::wstring prefix = path.substr(0, next == std::wstring::npos ? path.size() : next);
            const std::wstring argument = Win32PathArgument(prefix);
            const DWORD attributes = ::GetFileAttributesW(argument.c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES)
            {
                // 这一级不存在：更深的层级也不存在，没有可跟随的链接；其它错误无法判断。
                return !IsMissingPathError(::GetLastError());
            }
            if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            {
                return true;
            }
            if (next == std::wstring::npos)
            {
                break;
            }
            position = next;
        }
        return false;
    }

    bool SplitRegistryLocation(const std::wstring& location, HKEY* rootKey, std::wstring* subKey)
    {
        // rootHandle / remainder：识别出的根键与子键路径。
        HKEY rootHandle = nullptr;
        std::wstring remainder;
        if (StartsWithNoCase(location, L"HKCU\\"))
        {
            rootHandle = HKEY_CURRENT_USER;
            remainder = location.substr(5);
        }
        else if (StartsWithNoCase(location, L"HKLM\\"))
        {
            rootHandle = HKEY_LOCAL_MACHINE;
            remainder = location.substr(5);
        }
        else
        {
            return false;
        }
        // 去掉末尾反斜杠；子键为空（根本身）一律拒绝，避免调用方误把整个根当作目标。
        while (!remainder.empty() && remainder.back() == L'\\')
        {
            remainder.pop_back();
        }
        if (remainder.empty())
        {
            return false;
        }
        if (rootKey != nullptr)
        {
            *rootKey = rootHandle;
        }
        if (subKey != nullptr)
        {
            *subKey = remainder;
        }
        return true;
    }

    DirectoryPins::~DirectoryPins()
    {
        release();
    }

    void DirectoryPins::release()
    {
        // 逐个关闭已固定的句柄，然后清空列表；重复调用时列表已空。
        for (PinnedHandle& pinned : m_handles)
        {
            if (pinned.handle != INVALID_HANDLE_VALUE && pinned.handle != nullptr)
            {
                ::CloseHandle(pinned.handle);
            }
            pinned.handle = INVALID_HANDLE_VALUE;
        }
        m_handles.clear();
    }

    PinStatus DirectoryPins::pinParents(const LocateContext& context, const std::wstring& path, DWORD* errorOut)
    {
        // finish：写出错误码并返回结果的小工具。
        const auto finish = [errorOut](PinStatus status, DWORD error)
        {
            if (errorOut != nullptr)
            {
                *errorOut = error;
            }
            return status;
        };

        // root：path 所属的最长已知根；不在任何根之下时无法判断，按链接处理。
        const std::wstring root = BestFileSystemRoot(context, path);
        if (root.empty())
        {
            return finish(PinStatus::Link, static_cast<DWORD>(ERROR_ACCESS_DENIED));
        }
        if (SameLocation(path, root))
        {
            return finish(PinStatus::Failed, static_cast<DWORD>(ERROR_INVALID_PARAMETER));
        }

        // prefixes：要固定的各级目录：根本身，以及根之下直到 path 上一级的每一级（path 自身不固定）。
        std::vector<std::wstring> prefixes;
        prefixes.push_back(root);
        std::size_t position = root.size();
        while (position < path.size())
        {
            const std::size_t next = path.find(L'\\', position + 1);
            if (next == std::wstring::npos)
            {
                break;
            }
            prefixes.push_back(path.substr(0, next));
            position = next;
        }

        // added：本次新打开且要保留的句柄；全部层级成功后才并入 m_handles，任一级失败时全部关闭。
        // 先预留两边的容量，保证下面 push_back 不会因扩容抛出而漏关刚打开的句柄；
        // m_handles 按倍数扩容，同一对象连续固定很多路径时不会每次都整体搬移。
        std::vector<PinnedHandle> added;
        added.reserve(prefixes.size());
        const std::size_t needed = m_handles.size() + prefixes.size();
        if (needed > m_handles.capacity())
        {
            const std::size_t doubled = m_handles.capacity() * 2;
            m_handles.reserve(doubled > needed ? doubled : needed);
        }

        // closeAdded：失败路径上关闭本次新打开的句柄，对象里只留此前成功固定的句柄。
        const auto closeAdded = [&added]()
        {
            for (PinnedHandle& pinned : added)
            {
                if (pinned.handle != INVALID_HANDLE_VALUE && pinned.handle != nullptr)
                {
                    ::CloseHandle(pinned.handle);
                }
                pinned.handle = INVALID_HANDLE_VALUE;
            }
            added.clear();
        };
        // holdsSameObject：list 里是否已有复核方式相同、指向同一目录对象的句柄（按卷序列号 + 128 位文件 ID 判断）。
        const auto holdsSameObject = [](const std::vector<PinnedHandle>& list, const PinnedHandle& candidate)
        {
            for (const PinnedHandle& existing : list)
            {
                if (existing.hasIdentity
                    && existing.checkReparse == candidate.checkReparse
                    && existing.volumeSerial == candidate.volumeSerial
                    && std::memcmp(existing.fileId, candidate.fileId, sizeof(existing.fileId)) == 0)
                {
                    return true;
                }
            }
            return false;
        };

        for (std::size_t index = 0; index < prefixes.size(); ++index)
        {
            // isRoot：根本身跟随链接打开（根可以是链接，例如临时目录指向内存盘）；根之下打开这一级本身。
            const bool isRoot = index == 0;
            const HANDLE handle = OpenDirectoryPin(prefixes[index], isRoot);
            if (handle == INVALID_HANDLE_VALUE)
            {
                const DWORD error = ::GetLastError();
                closeAdded();
                return finish(IsMissingPathError(error) ? PinStatus::Missing : PinStatus::Failed, error);
            }

            // 经同一句柄确认：根之下不能是重解析点；每一级都必须是目录。
            // failure / failureError：这一级的检查结论；错误码在关闭句柄前取出，避免被 CloseHandle 改写。
            PinStatus failure = PinStatus::Pinned;
            DWORD failureError = ERROR_SUCCESS;
            DWORD attributes = 0;
            if (!ReadHandleAttributes(handle, &attributes))
            {
                failure = PinStatus::Failed;
                failureError = ::GetLastError();
            }
            else if (!isRoot && (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            {
                failure = PinStatus::Link;
                failureError = static_cast<DWORD>(ERROR_ACCESS_DENIED);
            }
            else if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
            {
                failure = PinStatus::Failed;
                failureError = static_cast<DWORD>(ERROR_DIRECTORY);
            }
            if (failure != PinStatus::Pinned)
            {
                // 检查未通过的这一级与本次已打开的各级都不保留，之后的 stillPlain 只复核成功固定的目录。
                ::CloseHandle(handle);
                closeAdded();
                return finish(failure, failureError);
            }

            // pinned：这一级的固定记录；同一目录对象已被持有（此前的路径或本次更上一级）时关闭新句柄，只保留一个。
            PinnedHandle pinned;
            pinned.handle = handle;
            pinned.checkReparse = !isRoot;
            pinned.hasIdentity = ReadHandleIdentity(handle, &pinned.volumeSerial, pinned.fileId);
            if (pinned.hasIdentity && (holdsSameObject(m_handles, pinned) || holdsSameObject(added, pinned)))
            {
                ::CloseHandle(handle);
                continue;
            }
            added.push_back(pinned);
        }

        // 全部层级都已固定：并入对象（容量已预留，不会扩容）。
        for (const PinnedHandle& pinned : added)
        {
            m_handles.push_back(pinned);
        }
        return finish(PinStatus::Pinned, static_cast<DWORD>(ERROR_SUCCESS));
    }

    bool DirectoryPins::stillPlain() const
    {
        // 逐个复核根之下的各级：句柄指向的目录若被清空后改成挂载点，属性里会出现重解析点标志。
        for (const PinnedHandle& pinned : m_handles)
        {
            if (!pinned.checkReparse)
            {
                continue;
            }
            DWORD attributes = 0;
            if (!ReadHandleAttributes(pinned.handle, &attributes) || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
            {
                return false;
            }
        }
        return true;
    }

    EmptyDirectoryRemoval RemoveEmptyDirectoryBound(const LocateContext& context, const std::wstring& path, DWORD* errorOut)
    {
        // finish：写出错误码并返回结果的小工具。
        const auto finish = [errorOut](EmptyDirectoryRemoval status, DWORD error)
        {
            if (errorOut != nullptr)
            {
                *errorOut = error;
            }
            return status;
        };
        if (!IsDrivePath(path))
        {
            return finish(EmptyDirectoryRemoval::Failed, static_cast<DWORD>(ERROR_INVALID_NAME));
        }

        // pins：固定根到上一级的每级目录，期间它们不能被改名或换成链接。
        DirectoryPins pins;
        DWORD pinError = ERROR_SUCCESS;
        const PinStatus pinStatus = pins.pinParents(context, path, &pinError);
        if (pinStatus == PinStatus::Missing)
        {
            return finish(EmptyDirectoryRemoval::Missing, pinError);
        }
        if (pinStatus == PinStatus::Link)
        {
            return finish(EmptyDirectoryRemoval::Link, pinError);
        }
        if (pinStatus != PinStatus::Pinned)
        {
            return finish(EmptyDirectoryRemoval::Failed, pinError);
        }

        // handle：不跟随链接打开目录本身，带删除权限；后面的检查与删除都经这一个句柄。
        const std::wstring argument = Win32PathArgument(path);
        const HANDLE handle = ::CreateFileW(argument.c_str(), DELETE | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (handle == INVALID_HANDLE_VALUE)
        {
            const DWORD error = ::GetLastError();
            return finish(IsMissingPathError(error) ? EmptyDirectoryRemoval::Missing : EmptyDirectoryRemoval::Failed, error);
        }

        // result / resultError：本次结论；先确认是普通目录、上级在打开后仍是普通目录，再设置删除标记。
        EmptyDirectoryRemoval result = EmptyDirectoryRemoval::Removed;
        DWORD resultError = ERROR_SUCCESS;
        DWORD attributes = 0;
        if (!ReadHandleAttributes(handle, &attributes))
        {
            result = EmptyDirectoryRemoval::Failed;
            resultError = ::GetLastError();
        }
        else if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        {
            result = EmptyDirectoryRemoval::Link;
        }
        else if ((attributes & FILE_ATTRIBUTE_DIRECTORY) == 0)
        {
            result = EmptyDirectoryRemoval::Failed;
            resultError = static_cast<DWORD>(ERROR_DIRECTORY);
        }
        else if (!pins.stillPlain())
        {
            // 打开前上级被清空并改成挂载点：句柄可能指向别处，放弃。
            result = EmptyDirectoryRemoval::Link;
        }
        else
        {
            // posixDisposition：先按 POSIX 语义删除，名称立即从上级目录移除；
            // 别的进程以共享删除方式开着这个目录（资源管理器窗口、目录监视）时也不会留下“删除挂起”的目录挡住上级清理。
            // 目录非空时系统拒绝并返回 ERROR_DIR_NOT_EMPTY，从不递归。
            FILE_DISPOSITION_INFO_EX posixDisposition{};
            posixDisposition.Flags = FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS;
            BOOL marked = ::SetFileInformationByHandle(handle, FileDispositionInfoEx, &posixDisposition,
                static_cast<DWORD>(sizeof(posixDisposition)));
            // markError：设置删除标记失败时的错误码。
            DWORD markError = marked == FALSE ? ::GetLastError() : static_cast<DWORD>(ERROR_SUCCESS);
            if (marked == FALSE
                && (markError == static_cast<DWORD>(ERROR_INVALID_PARAMETER)
                    || markError == static_cast<DWORD>(ERROR_NOT_SUPPORTED)
                    || markError == static_cast<DWORD>(ERROR_INVALID_FUNCTION)))
            {
                // 文件系统或系统不支持 POSIX 删除（FAT、旧系统）：退回旧删除标记，所有句柄关闭后才真正删除。
                FILE_DISPOSITION_INFO legacyDisposition{};
                legacyDisposition.DeleteFile = TRUE;
                marked = ::SetFileInformationByHandle(handle, FileDispositionInfo, &legacyDisposition,
                    static_cast<DWORD>(sizeof(legacyDisposition)));
                markError = marked == FALSE ? ::GetLastError() : static_cast<DWORD>(ERROR_SUCCESS);
            }
            if (marked == FALSE)
            {
                resultError = markError;
                result = resultError == static_cast<DWORD>(ERROR_DIR_NOT_EMPTY)
                    ? EmptyDirectoryRemoval::NotEmpty
                    : EmptyDirectoryRemoval::Failed;
            }
        }
        ::CloseHandle(handle);
        return finish(result, resultError);
    }

    RegistryChainStatus IsRegistryLinkKey(HKEY key, LSTATUS* errorOut)
    {
        // valueType：链接键的 SymbolicLinkValue 类型为 REG_LINK；值不存在说明不是链接。
        DWORD valueType = REG_NONE;
        const LSTATUS status = ::RegQueryValueExW(key, kRegistryLinkValueName, nullptr, &valueType, nullptr, nullptr);
        if ((status == ERROR_SUCCESS || status == ERROR_MORE_DATA) && valueType == REG_LINK)
        {
            return RegistryChainStatus::Link;
        }
        if (status == ERROR_SUCCESS || status == ERROR_MORE_DATA || status == ERROR_FILE_NOT_FOUND)
        {
            return RegistryChainStatus::Opened;
        }
        if (errorOut != nullptr)
        {
            *errorOut = status;
        }
        return RegistryChainStatus::Failed;
    }

    RegistryChainStatus OpenRegistryKeyBound(HKEY root, const std::wstring& subKey, REGSAM access, HKEY* keyOut, LSTATUS* errorOut)
    {
        // finish：写出错误码并返回结果的小工具。
        const auto finish = [errorOut](RegistryChainStatus status, LSTATUS error)
        {
            if (errorOut != nullptr)
            {
                *errorOut = error;
            }
            return status;
        };
        *keyOut = nullptr;
        if (root == nullptr || subKey.empty())
        {
            return finish(RegistryChainStatus::Failed, ERROR_INVALID_PARAMETER);
        }

        // current / ownsCurrent：当前一级的句柄；根键是预定义句柄，不关闭。
        HKEY current = root;
        bool ownsCurrent = false;
        // start：当前一段在 subKey 里的起点。
        std::size_t start = 0;
        while (start < subKey.size())
        {
            const std::size_t separator = subKey.find(L'\\', start);
            const std::size_t end = separator == std::wstring::npos ? subKey.size() : separator;
            const bool isLast = separator == std::wstring::npos;
            if (end == start)
            {
                // 空段（连续反斜杠或末尾反斜杠）：路径格式不对。
                if (ownsCurrent)
                {
                    ::RegCloseKey(current);
                }
                return finish(RegistryChainStatus::Failed, ERROR_INVALID_NAME);
            }

            // component：这一级的键名；systemLink：这一级是否为系统自带链接（跟随打开、不当作外来链接）。
            const std::wstring component = subKey.substr(start, end - start);
            const bool systemLink = IsSystemRegistryLink(root, std::wstring_view(subKey).substr(0, end));
            const DWORD options = systemLink ? 0u : static_cast<DWORD>(REG_OPTION_OPEN_LINK);
            const REGSAM componentAccess = (isLast ? access : static_cast<REGSAM>(0)) | KEY_QUERY_VALUE | KEY_WOW64_64KEY;

            // 相对上一级句柄打开；打开后立即关闭上一级（预定义根除外）。
            HKEY next = nullptr;
            const LSTATUS status = ::RegOpenKeyExW(current, component.c_str(), options, componentAccess, &next);
            if (ownsCurrent)
            {
                ::RegCloseKey(current);
            }
            ownsCurrent = false;
            if (status != ERROR_SUCCESS)
            {
                const bool missing = status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND;
                return finish(missing ? RegistryChainStatus::Missing : RegistryChainStatus::Failed, status);
            }
            current = next;
            ownsCurrent = true;

            // 外来链接：经这一级自己的句柄确认不是链接，否则立即放弃。
            if (!systemLink)
            {
                LSTATUS linkError = ERROR_SUCCESS;
                const RegistryChainStatus linkStatus = IsRegistryLinkKey(current, &linkError);
                if (linkStatus != RegistryChainStatus::Opened)
                {
                    ::RegCloseKey(current);
                    return finish(linkStatus, linkError);
                }
            }
            if (isLast)
            {
                *keyOut = current;
                return RegistryChainStatus::Opened;
            }
            start = end + 1;
        }

        // 末尾是反斜杠时走到这里：路径格式不对。
        if (ownsCurrent)
        {
            ::RegCloseKey(current);
        }
        return finish(RegistryChainStatus::Failed, ERROR_INVALID_NAME);
    }

    LSTATUS DeleteRegistryKeyByHandle(HKEY key)
    {
        // NtDeleteKeyFunction / StatusToErrorFunction：ntdll 导出的按句柄删键与状态码转换函数。
        using NtDeleteKeyFunction = LONG (NTAPI*)(HANDLE);
        using StatusToErrorFunction = ULONG (NTAPI*)(LONG);
        if (key == nullptr)
        {
            return ERROR_INVALID_HANDLE;
        }
        const HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
        if (ntdll == nullptr)
        {
            return ERROR_PROC_NOT_FOUND;
        }
        const FARPROC deleteAddress = ::GetProcAddress(ntdll, "NtDeleteKey");
        if (deleteAddress == nullptr)
        {
            return ERROR_PROC_NOT_FOUND;
        }
        // deleteKey：按函数原型取出的入口；用 memcpy 转换函数指针类型。
        NtDeleteKeyFunction deleteKey = nullptr;
        static_assert(sizeof(deleteKey) == sizeof(deleteAddress));
        std::memcpy(&deleteKey, &deleteAddress, sizeof(deleteKey));
        const LONG status = deleteKey(static_cast<HANDLE>(key));
        if (status >= 0)
        {
            return ERROR_SUCCESS;
        }

        // 失败：把 NTSTATUS 转成 Win32 错误码；转换函数取不到时给通用错误。
        const FARPROC convertAddress = ::GetProcAddress(ntdll, "RtlNtStatusToDosError");
        if (convertAddress == nullptr)
        {
            return ERROR_GEN_FAILURE;
        }
        StatusToErrorFunction convert = nullptr;
        static_assert(sizeof(convert) == sizeof(convertAddress));
        std::memcpy(&convert, &convertAddress, sizeof(convert));
        return static_cast<LSTATUS>(convert(status));
    }

    void RemoveEmptyParents(const LocateContext& context, const std::wstring& removedLocation)
    {
        // registry：被删位置是否为注册表位置；否则必须是本地完整路径才清理。
        const bool registry = SplitRegistryLocation(removedLocation, nullptr, nullptr);
        if (!registry && !IsDrivePath(removedLocation))
        {
            return;
        }
        // current：从被删位置的上一级开始。
        std::wstring current = ParentLocation(removedLocation);
        for (int depth = 0; depth < kMaxCleanupDepth && !current.empty(); ++depth)
        {
            // 只在允许根之内向上走；到达任一止点即停（止点本身从不删除）。
            if (!IsInsideAllowedRoot(context, current) || IsStopLocation(context, current))
            {
                return;
            }
            // 注册表只清理 KSword 自己的厂商键；共用键（如 Classes 下的 shell）即使为空也不删。
            if (registry && !IsVendorRegistryLocation(current))
            {
                return;
            }
            // 确认已空才删：目录固定上级后经句柄删除，注册表键逐级不跟随链接打开后经句柄删除；
            // 非空、读取或删除失败、遇到链接都静默停止。
            const bool removed = registry
                ? DeleteRegistryKeyIfEmpty(current)
                : RemoveEmptyDirectoryBound(context, current, nullptr) == EmptyDirectoryRemoval::Removed;
            if (!removed)
            {
                return;
            }
            current = ParentLocation(current);
        }
    }
}
