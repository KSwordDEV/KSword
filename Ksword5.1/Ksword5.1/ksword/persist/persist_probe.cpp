// ============================================================
// ksword/persist/persist_probe.cpp
// 命名空间：ks::persist
// 作用：
// - ProbeEntry：按模板的根把一个清单定义分派到文件系统、注册表与各系统检查，合并结果；
// - 文件系统检查：FindFirstFileExW(FindExInfoBasic, FIND_FIRST_EX_LARGE_FETCH)，不跟随重解析点，
//   目录大小递归求和，每 256 项检查一次取消；
// - 注册表检查：64 位视图只读打开，键大小 = 递归各值的值名字节 + 数据字节；指定值只读列出的值；
// - IsFileOpenedByOthers：用不允许写共享的只读方式打开文件，判断是否被别的句柄写入占用。
// 约束：全部只读；不依赖 Qt；不写日志。
// ============================================================

#include "persist_probe.h"

#include <cstddef>
#include <cstdint>
#include <cwchar>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace ks::persist
{
    namespace
    {
        // TemplateFamily 作用：模板所属的检查方式；同一条目的模板可能分属多种方式（混合条目）。
        enum class TemplateFamily : std::uint8_t
        {
            FileSystem = 0,  // 文件、目录、文件集
            Registry,        // 注册表键或值
            Service,         // SCM 服务
            Certificate,     // 证书存储
            EtwSession,      // ETW 会话
            ScheduledTask,   // 任务计划程序
            Firewall,        // 防火墙规则
            SystemValue,     // 系统值（测试签名）
            Unsupported      // 无法识别的模板（跳过）
        };

        // PathState 作用：单个具体位置的检查结论。
        enum class PathState : std::uint8_t
        {
            Missing = 0,  // 不存在
            Found,        // 存在且可读
            Unreadable    // 存在性无法确认（读取失败），ProbeItem::errorCode 给出错误码
        };

        // kCancelCheckInterval：文件系统遍历每处理多少项检查一次取消。
        constexpr std::uint64_t kCancelCheckInterval = 256;

        // kMaxRegistryDepth：注册表递归统计的最大深度，超过后标记大小不完整。
        constexpr int kMaxRegistryDepth = 64;

        // kUnixEpochFileTime：1970-01-01 对应的 FILETIME（100ns 单位）。
        constexpr std::uint64_t kUnixEpochFileTime = 116444736000000000ull;

        // IsCanceled 作用：安全调用可能为空的取消回调。
        // 传入：canceled 为回调（可空）。传出：回调存在且返回 true 时为 true。
        bool IsCanceled(const std::function<bool()>& canceled)
        {
            return canceled && canceled();
        }

        // FileTimeToUnixMs 作用：把 FILETIME 换算成 UTC 毫秒；早于 1970 年返回 0。
        std::int64_t FileTimeToUnixMs(const FILETIME& fileTime)
        {
            // value：FILETIME 的 64 位整数形式。
            ULARGE_INTEGER value{};
            value.LowPart = fileTime.dwLowDateTime;
            value.HighPart = fileTime.dwHighDateTime;
            if (value.QuadPart < kUnixEpochFileTime)
            {
                return 0;
            }
            return static_cast<std::int64_t>((value.QuadPart - kUnixEpochFileTime) / 10000ull);
        }

        // CombineFileSize 作用：把高低两个 DWORD 拼成 64 位文件大小。
        std::int64_t CombineFileSize(DWORD high, DWORD low)
        {
            // size：无符号拼接后再转成有符号（文件大小不会超过 int64 上限）。
            const std::uint64_t size = (static_cast<std::uint64_t>(high) << 32) | static_cast<std::uint64_t>(low);
            return static_cast<std::int64_t>(size);
        }

        // Win32PathArgument 作用：路径过长时加 \\?\ 前缀，供文件系统接口使用。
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

        // IsMissingError 作用：判断文件系统或注册表错误码是否表示“不存在”（含卷未就绪等无法到达的情况）。
        bool IsMissingError(DWORD error)
        {
            return error == ERROR_FILE_NOT_FOUND
                || error == ERROR_PATH_NOT_FOUND
                || error == ERROR_INVALID_NAME
                || error == ERROR_DIRECTORY
                || error == ERROR_NOT_READY
                || error == ERROR_INVALID_DRIVE
                || error == ERROR_UNRECOGNIZED_VOLUME
                || error == ERROR_BAD_NETPATH;
        }

        // IsDotEntry 作用：判断枚举到的名称是否为 “.” 或 “..”。
        bool IsDotEntry(const wchar_t* name)
        {
            return name[0] == L'.' && (name[1] == L'\0' || (name[1] == L'.' && name[2] == L'\0'));
        }

        // IsWin32UnaddressableName 作用：判断名称是否以点或空格结尾（含 “...”）。
        // 说明：Win32 路径接口会去掉每段末尾的点和空格，“X ”会被解析成同级的“X”，“...”会被解析成上级目录；
        //       这类名称只能经 \\?\ 路径创建，KSword 从不写这种名称，列出来只会让检查与删除落到别的对象上。
        // 传入：name 为枚举到的名称。传出：以点或空格结尾返回 true。
        bool IsWin32UnaddressableName(const wchar_t* name)
        {
            const std::size_t length = std::wcslen(name);
            return length == 0 || name[length - 1] == L'.' || name[length - 1] == L' ';
        }

        // JoinLocation 作用：把父位置与最后一段拼成完整位置（父位置为空时只返回最后一段；任务根 “\” 不重复反斜杠）。
        std::wstring JoinLocation(const std::wstring& parent, const std::wstring& leaf)
        {
            if (parent.empty())
            {
                return leaf;
            }
            if (parent.back() == L'\\')
            {
                return parent + leaf;
            }
            return parent + L"\\" + leaf;
        }

        // IsFileSystemRoot 作用：判断根是否为文件系统根。
        bool IsFileSystemRoot(Root root)
        {
            switch (root)
            {
            case Root::ExeDir:
            case Root::LocalAppData:
            case Root::RoamingAppData:
            case Root::Temp:
            case Root::SystemRoot:
            case Root::ProgramData:
            case Root::StartupFolder:
            case Root::FixedVolumes:
            case Root::LightDir:
            case Root::Desktop:
            case Root::UserCache:
                return true;
            case Root::None:
            case Root::Hkcu:
            case Root::Hklm:
            case Root::TaskScheduler:
            default:
                return false;
            }
        }

        // RootNeedsAdmin 作用：判断根下的内容是否需要管理员才能删除（与检查流水线第 8 步一致）。
        bool RootNeedsAdmin(Root root)
        {
            return root == Root::Hklm
                || root == Root::SystemRoot
                || root == Root::ProgramData
                || root == Root::TaskScheduler
                || root == Root::FixedVolumes;
        }

        // FamilyOf 作用：判断一个模板用哪种方式检查；无根模板按条目单元区分。
        // 传入：tmpl 为解析后的模板；entry 为清单定义。传出：检查方式。
        TemplateFamily FamilyOf(const LocationTemplate& tmpl, const EntryDef& entry)
        {
            if (IsFileSystemRoot(tmpl.root))
            {
                return TemplateFamily::FileSystem;
            }
            if (tmpl.root == Root::Hkcu || tmpl.root == Root::Hklm)
            {
                return TemplateFamily::Registry;
            }
            if (tmpl.root == Root::TaskScheduler)
            {
                return TemplateFamily::ScheduledTask;
            }
            // 无根模板：名称、规格或分组，由条目单元决定检查方式。
            switch (entry.unit)
            {
            case UnitKind::Service:
                return TemplateFamily::Service;
            case UnitKind::Certificate:
                return TemplateFamily::Certificate;
            case UnitKind::EtwSession:
                return TemplateFamily::EtwSession;
            case UnitKind::FirewallRule:
                return TemplateFamily::Firewall;
            case UnitKind::SystemValue:
                return TemplateFamily::SystemValue;
            case UnitKind::ScheduledTask:
                return TemplateFamily::ScheduledTask;
            case UnitKind::File:
            case UnitKind::Directory:
            case UnitKind::FileSet:
            case UnitKind::RegistryKey:
            case UnitKind::RegistryValue:
            default:
                return TemplateFamily::Unsupported;
            }
        }

        // DisplayLocation 作用：模板的显示位置（含通配时保留原样模式）。
        std::wstring DisplayLocation(const LocationTemplate& tmpl)
        {
            return JoinLocation(tmpl.parent, tmpl.leaf);
        }

        // FinalizeInstanceState 作用：按子项计算实例状态。
        // 规则：有可读子项 → 存在（任一可读子项经过重解析点 → 位置是链接）；只有读取失败的子项 → 无法读取；没有子项 → 未发现。
        void FinalizeInstanceState(EntryInstance* instance)
        {
            // anyReadable / anyLink / firstError：逐项汇总的结论。
            bool anyReadable = false;
            bool anyLink = false;
            std::uint32_t firstError = 0;
            for (const ProbeItem& item : instance->items)
            {
                if (item.errorCode == 0)
                {
                    anyReadable = true;
                    anyLink = anyLink || item.reparsePoint;
                }
                else if (firstError == 0)
                {
                    firstError = item.errorCode;
                }
            }
            // 按优先级写出状态与错误码。
            if (anyReadable)
            {
                instance->state = anyLink ? RowState::IsLink : RowState::Exists;
                instance->errorCode = 0;
            }
            else if (!instance->items.empty())
            {
                instance->state = RowState::Unreadable;
                instance->errorCode = firstError;
            }
            else
            {
                instance->state = RowState::NotFound;
                instance->errorCode = 0;
            }
        }

        // ContainsItem 作用：判断子项列表里是否已有同一位置（不区分大小写）。
        bool ContainsItem(const std::vector<ProbeItem>& items, const std::wstring& location)
        {
            for (const ProbeItem& item : items)
            {
                if (SameLocation(item.location, location))
                {
                    return true;
                }
            }
            return false;
        }

        // ContainsInstanceKey 作用：判断实例列表里是否已有同一实例键（避免两个模板命中同一位置出两行）。
        bool ContainsInstanceKey(const std::vector<EntryInstance>& instances, const std::wstring& key)
        {
            for (const EntryInstance& instance : instances)
            {
                if (!instance.instanceKey.empty() && SameLocation(instance.instanceKey, key))
                {
                    return true;
                }
            }
            return false;
        }

        // AddAggregateItem 作用：把一个子项并入汇总实例；需要管理员的根优先作为汇总行的根。
        // 传入：aggregate 为汇总实例；started 记录是否已放入过子项；item 为子项；root 为子项所属模板的根。
        void AddAggregateItem(EntryInstance* aggregate, bool* started, const ProbeItem& item, Root root)
        {
            if (ContainsItem(aggregate->items, item.location))
            {
                return;
            }
            // 第一个子项决定根；之后遇到需要管理员的根时提升，保证权限判断偏保守。
            if (!*started)
            {
                *started = true;
                aggregate->root = root;
            }
            else if (RootNeedsAdmin(root) && !RootNeedsAdmin(aggregate->root))
            {
                aggregate->root = root;
            }
            aggregate->items.push_back(item);
        }

        // AddKeyedInstance 作用：为一个子项单独建一个实例（实例键 = 子项位置），已存在同键实例时忽略。
        // 传入：instances 为输出列表；item 为子项；root、unit、label 为实例属性。
        void AddKeyedInstance(std::vector<EntryInstance>* instances, const ProbeItem& item,
            Root root, UnitKind unit, const std::wstring& label)
        {
            if (ContainsInstanceKey(*instances, item.location))
            {
                return;
            }
            // instance：单个子项组成的实例。
            EntryInstance instance;
            instance.instanceKey = item.location;
            instance.unit = unit;
            instance.root = root;
            instance.location = item.location;
            instance.instanceLabel = label;
            instance.items.push_back(item);
            FinalizeInstanceState(&instance);
            instances->push_back(std::move(instance));
        }

        // FirstItemLocation 作用：汇总实例的显示位置：第一个可读子项，没有可读子项时用第一个子项。
        std::wstring FirstItemLocation(const EntryInstance& instance)
        {
            for (const ProbeItem& item : instance.items)
            {
                if (item.errorCode == 0)
                {
                    return item.location;
                }
            }
            return instance.items.empty() ? std::wstring() : instance.items.front().location;
        }

        // FileSystemUnit 作用：文件系统子项的实际单元（读取失败时用清单单元）。
        UnitKind FileSystemUnit(const ProbeItem& item, const EntryDef& entry)
        {
            if (item.errorCode != 0)
            {
                return entry.unit;
            }
            return item.directory ? UnitKind::Directory : UnitKind::File;
        }

        // AggregateFileSystemUnit 作用：汇总行的单元：全是目录 → 目录；全是文件 → 文件；混合 → 文件集。
        UnitKind AggregateFileSystemUnit(const EntryInstance& aggregate, const EntryDef& entry)
        {
            // directories / files：可读子项里目录与文件的个数。
            std::size_t directories = 0;
            std::size_t files = 0;
            for (const ProbeItem& item : aggregate.items)
            {
                if (item.errorCode != 0)
                {
                    continue;
                }
                if (item.directory)
                {
                    ++directories;
                }
                else
                {
                    ++files;
                }
            }
            if (directories == 0 && files == 0)
            {
                return entry.unit;
            }
            if (files == 0)
            {
                return UnitKind::Directory;
            }
            if (directories == 0)
            {
                return UnitKind::File;
            }
            return UnitKind::FileSet;
        }

        // ProbeFileSystemPath 作用：检查一个不带通配的完整路径。
        // 传入：context 为环境；path 为完整路径；measure 为是否统计目录大小；item 为输出。
        // 传出：不存在 / 存在 / 无法读取。
        PathState ProbeFileSystemPath(const ProbeContext& context, const std::wstring& path, bool measure, ProbeItem* item)
        {
            item->location = path;
            // data：基本属性（大小、时间、属性位）。
            WIN32_FILE_ATTRIBUTE_DATA data{};
            const std::wstring argument = Win32PathArgument(path);
            if (::GetFileAttributesExW(argument.c_str(), GetFileExInfoStandard, &data) == FALSE)
            {
                const DWORD error = ::GetLastError();
                if (IsMissingError(error))
                {
                    return PathState::Missing;
                }
                item->errorCode = static_cast<std::uint32_t>(error);
                return PathState::Unreadable;
            }
            // 记录目录标志、最后写入时间与重解析点检查结果。
            item->directory = (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
            item->lastWriteUnixMs = FileTimeToUnixMs(data.ftLastWriteTime);
            item->reparsePoint = (data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
                || HasReparsePointOnPath(context.locate, path);
            // 文件直接取大小；目录按需递归统计（重解析点目录从不进入）。
            if (!item->directory)
            {
                item->sizeBytes = CombineFileSize(data.nFileSizeHigh, data.nFileSizeLow);
                item->fileCount = 1;
                return PathState::Found;
            }
            if (item->reparsePoint || !measure)
            {
                item->sizeBytes = -1;
                return PathState::Found;
            }
            if (!MeasureFileSystemItem(path, context.canceled, item))
            {
                // 刚检查过存在却统计失败：多半是并发删除，按实际错误分类。
                return IsMissingError(static_cast<DWORD>(item->errorCode)) ? PathState::Missing : PathState::Unreadable;
            }
            return PathState::Found;
        }

        // EnumerateFileSystemMatches 作用：枚举模板父目录，收集名称匹配最后一段模式的项。
        // 传入：context 为环境；tmpl 为带通配的模板；measure 为是否统计目录大小；matches 为输出；errorOut 为读取失败的错误码。
        // 传出：父目录可读（含不存在）返回 true；父目录读取失败返回 false。
        bool EnumerateFileSystemMatches(const ProbeContext& context, const LocationTemplate& tmpl, bool measure,
            std::vector<ProbeItem>* matches, std::uint32_t* errorOut)
        {
            // findData / searchPattern：枚举父目录全部项，再由 MatchLeaf 判断（不使用 Win32 通配，避免短文件名误配）。
            WIN32_FIND_DATAW findData{};
            const std::wstring searchPattern = Win32PathArgument(tmpl.parent + L"\\*");
            const HANDLE findHandle = ::FindFirstFileExW(searchPattern.c_str(), FindExInfoBasic, &findData,
                FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
            if (findHandle == INVALID_HANDLE_VALUE)
            {
                const DWORD error = ::GetLastError();
                if (IsMissingError(error))
                {
                    return true;
                }
                *errorOut = static_cast<std::uint32_t>(error);
                return false;
            }
            // parentReparse：父目录到根之间是否有重解析点（对每个匹配项都成立）。
            const bool parentReparse = HasReparsePointOnPath(context.locate, tmpl.parent);
            // processed：已处理的项数，用于每 256 项检查一次取消。
            std::uint64_t processed = 0;
            do
            {
                if (IsDotEntry(findData.cFileName))
                {
                    continue;
                }
                ++processed;
                if (processed % kCancelCheckInterval == 0 && IsCanceled(context.canceled))
                {
                    break;
                }
                // 以点或空格结尾的名称无法经普通 Win32 路径定位，不列入本行（也就不会成为删除目标）。
                if (IsWin32UnaddressableName(findData.cFileName))
                {
                    continue;
                }
                // pid：名称里 {PID} 捕获的进程 ID。
                std::uint32_t pid = 0;
                if (!MatchLeaf(tmpl.leaf, findData.cFileName, &pid))
                {
                    continue;
                }
                // item：匹配项的检查结果。
                ProbeItem item;
                item.location = tmpl.parent + L"\\" + findData.cFileName;
                item.directory = (findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                item.pidInName = pid;
                item.lastWriteUnixMs = FileTimeToUnixMs(findData.ftLastWriteTime);
                item.reparsePoint = parentReparse || (findData.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                if (!item.directory)
                {
                    item.sizeBytes = CombineFileSize(findData.nFileSizeHigh, findData.nFileSizeLow);
                    item.fileCount = 1;
                }
                else if (measure && !item.reparsePoint)
                {
                    // 统计失败且是并发删除时跳过该项；其它失败保留为读取失败的子项。
                    if (!MeasureFileSystemItem(item.location, context.canceled, &item)
                        && IsMissingError(static_cast<DWORD>(item.errorCode)))
                    {
                        continue;
                    }
                }
                matches->push_back(std::move(item));
            } while (::FindNextFileW(findHandle, &findData) != FALSE);
            ::FindClose(findHandle);
            return true;
        }

        // ProbeFileSystemTemplates 作用：检查一组文件系统模板并按行规则组成实例。
        // 规则：文件集全部汇总一行；带通配模板每个匹配一行；不带通配模板汇总一行；
        //       固定卷模板与 separateRows（空父级条目）每个模板单独一行。
        // 传入：context、entry；templates 为已解析模板（只处理文件系统根）；measure 为是否统计大小。
        std::vector<EntryInstance> ProbeFileSystemTemplates(const ProbeContext& context, const EntryDef& entry,
            const std::vector<LocationTemplate>& templates, bool measure, bool separateRows)
        {
            // keyed：逐个实例的结果；aggregate：汇总实例；aggregateStarted：汇总实例是否有子项。
            std::vector<EntryInstance> keyed;
            EntryInstance aggregate;
            bool aggregateStarted = false;
            // fileSet：条目是否为文件集；fileSetDisplay：文件集的显示位置（第一个模板原样模式）。
            const bool fileSet = entry.unit == UnitKind::FileSet;
            std::wstring fileSetDisplay;

            for (const LocationTemplate& tmpl : templates)
            {
                if (!IsFileSystemRoot(tmpl.root))
                {
                    continue;
                }
                if (IsCanceled(context.canceled))
                {
                    break;
                }
                if (fileSetDisplay.empty())
                {
                    fileSetDisplay = DisplayLocation(tmpl);
                }
                // ownRow：不带通配模板是否单独出行（固定卷每卷一行、空父级每个容器一行）。
                const bool ownRow = !fileSet && (separateRows || tmpl.root == Root::FixedVolumes);

                // 不带通配：直接检查完整路径。
                if (!tmpl.wildcard)
                {
                    ProbeItem item;
                    const std::wstring path = DisplayLocation(tmpl);
                    if (ProbeFileSystemPath(context, path, measure, &item) == PathState::Missing)
                    {
                        continue;
                    }
                    if (ownRow)
                    {
                        // label：固定卷行用卷根（如 C:）作名称后缀，其它不加。
                        const std::wstring label = tmpl.root == Root::FixedVolumes ? path.substr(0, 2) : std::wstring();
                        AddKeyedInstance(&keyed, item, tmpl.root, FileSystemUnit(item, entry), label);
                    }
                    else
                    {
                        AddAggregateItem(&aggregate, &aggregateStarted, item, tmpl.root);
                    }
                    continue;
                }

                // 带通配：枚举父目录；父目录读取失败时以模式位置记一个读取失败的子项。
                std::vector<ProbeItem> matches;
                std::uint32_t enumerateError = 0;
                if (!EnumerateFileSystemMatches(context, tmpl, measure, &matches, &enumerateError))
                {
                    ProbeItem errorItem;
                    errorItem.location = DisplayLocation(tmpl);
                    errorItem.errorCode = enumerateError;
                    if (fileSet)
                    {
                        AddAggregateItem(&aggregate, &aggregateStarted, errorItem, tmpl.root);
                    }
                    else
                    {
                        AddKeyedInstance(&keyed, errorItem, tmpl.root, entry.unit, std::wstring());
                    }
                    continue;
                }
                for (const ProbeItem& match : matches)
                {
                    if (fileSet)
                    {
                        AddAggregateItem(&aggregate, &aggregateStarted, match, tmpl.root);
                    }
                    else
                    {
                        AddKeyedInstance(&keyed, match, tmpl.root, FileSystemUnit(match, entry), std::wstring());
                    }
                }
            }

            // 汇总实例放在最前，再接逐个实例。
            std::vector<EntryInstance> result;
            if (aggregateStarted)
            {
                aggregate.unit = fileSet ? UnitKind::FileSet : AggregateFileSystemUnit(aggregate, entry);
                aggregate.location = fileSet ? fileSetDisplay : FirstItemLocation(aggregate);
                FinalizeInstanceState(&aggregate);
                result.push_back(std::move(aggregate));
            }
            for (EntryInstance& instance : keyed)
            {
                result.push_back(std::move(instance));
            }
            return result;
        }

        // OpenRegistryKey 作用：按规范位置只读打开注册表键（64 位视图）。
        // 传入：location 为 "HKCU\..."；access 为访问掩码（会自动加 KEY_WOW64_64KEY）；keyOut 为输出。
        // 传出：RegOpenKeyExW 的状态码；位置格式错误返回 ERROR_INVALID_NAME。
        LSTATUS OpenRegistryKey(const std::wstring& location, REGSAM access, HKEY* keyOut)
        {
            // rootKey / subKey：拆出的根键与子键。
            HKEY rootKey = nullptr;
            std::wstring subKey;
            if (!SplitRegistryLocation(location, &rootKey, &subKey))
            {
                return ERROR_INVALID_NAME;
            }
            return ::RegOpenKeyExW(rootKey, subKey.c_str(), 0, access | KEY_WOW64_64KEY, keyOut);
        }

        // IsRegistryMissing 作用：判断注册表状态码是否表示“不存在”。
        bool IsRegistryMissing(LSTATUS status)
        {
            return status == ERROR_FILE_NOT_FOUND || status == ERROR_PATH_NOT_FOUND || status == ERROR_INVALID_NAME;
        }

        // MeasureOpenRegistryKey 作用：递归累计已打开键的子键数、值数与值名加数据字节数。
        // 传入：key 为已打开的键（需 KEY_READ）；depth 为当前深度；item 为累计输出（sizeBytes 调用前已置 0）。
        void MeasureOpenRegistryKey(HKEY key, int depth, ProbeItem* item)
        {
            // subkeyCount / maxSubkeyLength / valueCount / maxValueNameLength / lastWrite：本键信息。
            DWORD subkeyCount = 0;
            DWORD maxSubkeyLength = 0;
            DWORD valueCount = 0;
            DWORD maxValueNameLength = 0;
            FILETIME lastWrite{};
            if (::RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, &subkeyCount, &maxSubkeyLength, nullptr,
                &valueCount, &maxValueNameLength, nullptr, nullptr, &lastWrite) != ERROR_SUCCESS)
            {
                item->sizeIncomplete = true;
                return;
            }
            if (depth == 0)
            {
                item->lastWriteUnixMs = FileTimeToUnixMs(lastWrite);
            }
            item->valueCount += valueCount;
            item->subkeyCount += subkeyCount;

            // 逐个值累计“值名字节 + 数据字节”（数据缓冲传空，只取长度）。
            std::vector<wchar_t> valueName(static_cast<std::size_t>(maxValueNameLength) + 2, L'\0');
            for (DWORD index = 0; index < valueCount; ++index)
            {
                DWORD nameLength = static_cast<DWORD>(valueName.size());
                DWORD dataBytes = 0;
                const LSTATUS status = ::RegEnumValueW(key, index, valueName.data(), &nameLength, nullptr, nullptr,
                    nullptr, &dataBytes);
                if (status == ERROR_NO_MORE_ITEMS)
                {
                    break;
                }
                if (status != ERROR_SUCCESS)
                {
                    item->sizeIncomplete = true;
                    continue;
                }
                item->sizeBytes += static_cast<std::int64_t>(nameLength) * static_cast<std::int64_t>(sizeof(wchar_t))
                    + static_cast<std::int64_t>(dataBytes);
            }

            // 子键超过深度上限时不再进入，只标记不完整。
            if (subkeyCount == 0)
            {
                return;
            }
            if (depth >= kMaxRegistryDepth)
            {
                item->sizeIncomplete = true;
                return;
            }
            std::vector<wchar_t> subkeyName(static_cast<std::size_t>(maxSubkeyLength) + 2, L'\0');
            for (DWORD index = 0; index < subkeyCount; ++index)
            {
                DWORD nameLength = static_cast<DWORD>(subkeyName.size());
                const LSTATUS status = ::RegEnumKeyExW(key, index, subkeyName.data(), &nameLength, nullptr, nullptr,
                    nullptr, nullptr);
                if (status == ERROR_NO_MORE_ITEMS)
                {
                    break;
                }
                if (status != ERROR_SUCCESS)
                {
                    item->sizeIncomplete = true;
                    continue;
                }
                // child：子键只读打开后递归统计。
                HKEY child = nullptr;
                if (::RegOpenKeyExW(key, subkeyName.data(), 0, KEY_READ | KEY_WOW64_64KEY, &child) != ERROR_SUCCESS)
                {
                    item->sizeIncomplete = true;
                    continue;
                }
                MeasureOpenRegistryKey(child, depth + 1, item);
                ::RegCloseKey(child);
            }
        }

        // ProbeRegistryKeyPath 作用：检查一个注册表键是否存在，并按需统计大小。
        // 传入：location 为键；measure 为是否递归统计；item 为输出。传出：不存在 / 存在 / 无法读取。
        PathState ProbeRegistryKeyPath(const std::wstring& location, bool measure, ProbeItem* item)
        {
            item->location = location;
            // key：只读打开的键。
            HKEY key = nullptr;
            const LSTATUS openStatus = OpenRegistryKey(location, KEY_READ, &key);
            if (openStatus != ERROR_SUCCESS)
            {
                if (IsRegistryMissing(openStatus))
                {
                    return PathState::Missing;
                }
                item->errorCode = static_cast<std::uint32_t>(openStatus);
                return PathState::Unreadable;
            }
            // 统计模式递归累计；否则只读本键的直接子键数与值数。
            if (measure)
            {
                item->sizeBytes = 0;
                MeasureOpenRegistryKey(key, 0, item);
            }
            else
            {
                DWORD subkeyCount = 0;
                DWORD valueCount = 0;
                FILETIME lastWrite{};
                if (::RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, &subkeyCount, nullptr, nullptr, &valueCount,
                    nullptr, nullptr, nullptr, &lastWrite) == ERROR_SUCCESS)
                {
                    item->subkeyCount = subkeyCount;
                    item->valueCount = valueCount;
                    item->lastWriteUnixMs = FileTimeToUnixMs(lastWrite);
                }
                item->sizeBytes = -1;
            }
            ::RegCloseKey(key);
            return PathState::Found;
        }

        // ProbeRegistryValues 作用：检查注册表键下清单列出的值，至少一个存在才算存在。
        // 传入：location 为键；valueNames 为分号分隔的值名；item 为输出（valueCount = 存在的值个数，sizeBytes = 名字加数据字节）。
        // 传出：不存在 / 存在 / 无法读取。
        PathState ProbeRegistryValues(const std::wstring& location, const wchar_t* valueNames, ProbeItem* item)
        {
            // names：要检查的值名；清单没写值名时按整键处理。
            const std::vector<std::wstring> names = SplitList(valueNames);
            if (names.empty())
            {
                return ProbeRegistryKeyPath(location, false, item);
            }
            item->location = location;
            // key：只需查询值的权限。
            HKEY key = nullptr;
            const LSTATUS openStatus = OpenRegistryKey(location, KEY_QUERY_VALUE, &key);
            if (openStatus != ERROR_SUCCESS)
            {
                if (IsRegistryMissing(openStatus))
                {
                    return PathState::Missing;
                }
                item->errorCode = static_cast<std::uint32_t>(openStatus);
                return PathState::Unreadable;
            }
            // presentCount / totalBytes：存在的值个数与字节数。
            std::uint64_t presentCount = 0;
            std::int64_t totalBytes = 0;
            for (const std::wstring& name : names)
            {
                DWORD dataBytes = 0;
                if (::RegQueryValueExW(key, name.c_str(), nullptr, nullptr, nullptr, &dataBytes) == ERROR_SUCCESS)
                {
                    ++presentCount;
                    totalBytes += static_cast<std::int64_t>(name.size() * sizeof(wchar_t)) + static_cast<std::int64_t>(dataBytes);
                }
            }
            // 顺带取键的最后写入时间。
            FILETIME lastWrite{};
            if (::RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                nullptr, nullptr, &lastWrite) == ERROR_SUCCESS)
            {
                item->lastWriteUnixMs = FileTimeToUnixMs(lastWrite);
            }
            ::RegCloseKey(key);
            if (presentCount == 0)
            {
                return PathState::Missing;
            }
            item->valueCount = presentCount;
            item->sizeBytes = totalBytes;
            return PathState::Found;
        }

        // EnumerateRegistryMatches 作用：枚举模板父键的子键，收集名称匹配最后一段模式的键。
        // 传入：context 为环境；tmpl 为带通配模板；measure 为是否统计；matches 为输出；errorOut 为父键读取失败的错误码。
        // 传出：父键可读（含不存在）返回 true；读取失败返回 false。
        bool EnumerateRegistryMatches(const ProbeContext& context, const LocationTemplate& tmpl, bool measure,
            std::vector<ProbeItem>* matches, std::uint32_t* errorOut)
        {
            // parentKey：只读打开的父键。
            HKEY parentKey = nullptr;
            const LSTATUS openStatus = OpenRegistryKey(tmpl.parent, KEY_READ, &parentKey);
            if (openStatus != ERROR_SUCCESS)
            {
                if (IsRegistryMissing(openStatus))
                {
                    return true;
                }
                *errorOut = static_cast<std::uint32_t>(openStatus);
                return false;
            }
            // subkeyCount / maxSubkeyLength：用于分配名称缓冲。
            DWORD subkeyCount = 0;
            DWORD maxSubkeyLength = 0;
            const LSTATUS infoStatus = ::RegQueryInfoKeyW(parentKey, nullptr, nullptr, nullptr, &subkeyCount,
                &maxSubkeyLength, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
            if (infoStatus != ERROR_SUCCESS)
            {
                ::RegCloseKey(parentKey);
                *errorOut = static_cast<std::uint32_t>(infoStatus);
                return false;
            }
            // names：先收集全部匹配名称再逐个检查，避免枚举中途打开其它键。
            std::vector<std::pair<std::wstring, std::uint32_t>> names;
            std::vector<wchar_t> nameBuffer(static_cast<std::size_t>(maxSubkeyLength) + 2, L'\0');
            for (DWORD index = 0; index < subkeyCount; ++index)
            {
                DWORD nameLength = static_cast<DWORD>(nameBuffer.size());
                const LSTATUS status = ::RegEnumKeyExW(parentKey, index, nameBuffer.data(), &nameLength, nullptr,
                    nullptr, nullptr, nullptr);
                if (status == ERROR_NO_MORE_ITEMS)
                {
                    break;
                }
                if (status != ERROR_SUCCESS)
                {
                    continue;
                }
                const std::wstring name(nameBuffer.data(), nameLength);
                std::uint32_t pid = 0;
                if (MatchLeaf(tmpl.leaf, name, &pid))
                {
                    names.emplace_back(name, pid);
                }
            }
            ::RegCloseKey(parentKey);
            // 逐个匹配键检查（每个都可能被并发删除，按实际结果放入）。
            for (const auto& [name, pid] : names)
            {
                if (IsCanceled(context.canceled))
                {
                    break;
                }
                ProbeItem item;
                const PathState state = ProbeRegistryKeyPath(tmpl.parent + L"\\" + name, measure, &item);
                if (state == PathState::Missing)
                {
                    continue;
                }
                item.pidInName = pid;
                matches->push_back(std::move(item));
            }
            return true;
        }

        // ProbeRegistryTemplates 作用：检查一组注册表模板并按行规则组成实例。
        // 规则：值条目只读列出的值；不带通配模板汇总一行；带通配模板每个子键一行；separateRows 时每个模板单独一行。
        std::vector<EntryInstance> ProbeRegistryTemplates(const ProbeContext& context, const EntryDef& entry,
            const std::vector<LocationTemplate>& templates, bool measure, bool separateRows)
        {
            // valueMode：条目是否按“指定值”检查；空父级条目的注册表模板按键检查。
            const bool valueMode = entry.unit == UnitKind::RegistryValue;
            // rowUnit：汇总行的单元（值条目为注册表值，其它为注册表键）。
            const UnitKind rowUnit = valueMode ? UnitKind::RegistryValue : UnitKind::RegistryKey;
            // keyed / aggregate / aggregateStarted：逐个实例、汇总实例与汇总实例是否有子项。
            std::vector<EntryInstance> keyed;
            EntryInstance aggregate;
            bool aggregateStarted = false;

            for (const LocationTemplate& tmpl : templates)
            {
                if (tmpl.root != Root::Hkcu && tmpl.root != Root::Hklm)
                {
                    continue;
                }
                if (IsCanceled(context.canceled))
                {
                    break;
                }
                // 不带通配：检查完整键（或键下的指定值）。
                if (!tmpl.wildcard)
                {
                    ProbeItem item;
                    const std::wstring location = DisplayLocation(tmpl);
                    const PathState state = valueMode
                        ? ProbeRegistryValues(location, entry.valueNames, &item)
                        : ProbeRegistryKeyPath(location, measure, &item);
                    if (state == PathState::Missing)
                    {
                        continue;
                    }
                    if (separateRows)
                    {
                        AddKeyedInstance(&keyed, item, tmpl.root, UnitKind::RegistryKey, std::wstring());
                    }
                    else
                    {
                        AddAggregateItem(&aggregate, &aggregateStarted, item, tmpl.root);
                    }
                    continue;
                }
                // 带通配：枚举父键的子键，每个匹配一行。
                // 行单元沿用 rowUnit：值条目即使用通配定位键，也只删清单列出的值，绝不变成整键删除。
                std::vector<ProbeItem> matches;
                std::uint32_t enumerateError = 0;
                if (!EnumerateRegistryMatches(context, tmpl, measure, &matches, &enumerateError))
                {
                    ProbeItem errorItem;
                    errorItem.location = DisplayLocation(tmpl);
                    errorItem.errorCode = enumerateError;
                    AddKeyedInstance(&keyed, errorItem, tmpl.root, rowUnit, std::wstring());
                    continue;
                }
                for (const ProbeItem& match : matches)
                {
                    AddKeyedInstance(&keyed, match, tmpl.root, rowUnit, std::wstring());
                }
            }

            // 汇总实例放在最前。
            std::vector<EntryInstance> result;
            if (aggregateStarted)
            {
                aggregate.unit = rowUnit;
                aggregate.location = FirstItemLocation(aggregate);
                FinalizeInstanceState(&aggregate);
                result.push_back(std::move(aggregate));
            }
            for (EntryInstance& instance : keyed)
            {
                result.push_back(std::move(instance));
            }
            return result;
        }

        // MergeAggregates 作用：把多个检查方式各自给出的汇总实例（实例键为空）合并成一个，保证行身份唯一。
        // 传入：instances 为全部实例（原地合并）。传出：无返回值。
        void MergeAggregates(std::vector<EntryInstance>* instances)
        {
            // baseIndex：第一个汇总实例的位置；之后的汇总实例并入它。
            std::size_t baseIndex = instances->size();
            for (std::size_t index = 0; index < instances->size(); ++index)
            {
                if ((*instances)[index].instanceKey.empty())
                {
                    baseIndex = index;
                    break;
                }
            }
            if (baseIndex >= instances->size())
            {
                return;
            }
            // merged：是否发生过合并，只有合并过才重算状态。
            bool merged = false;
            std::size_t index = baseIndex + 1;
            while (index < instances->size())
            {
                if (!(*instances)[index].instanceKey.empty())
                {
                    ++index;
                    continue;
                }
                EntryInstance& base = (*instances)[baseIndex];
                const EntryInstance& other = (*instances)[index];
                for (const ProbeItem& item : other.items)
                {
                    if (!ContainsItem(base.items, item.location))
                    {
                        base.items.push_back(item);
                    }
                }
                if (RootNeedsAdmin(other.root) && !RootNeedsAdmin(base.root))
                {
                    base.root = other.root;
                }
                instances->erase(instances->begin() + static_cast<std::ptrdiff_t>(index));
                merged = true;
            }
            if (merged)
            {
                FinalizeInstanceState(&(*instances)[baseIndex]);
            }
        }

        // FallbackLocation 作用：没有任何可解析模板时的显示位置：第一个原始模板文字（例如 <light>\KswordARK.sys）。
        std::wstring FallbackLocation(const EntryDef& entry)
        {
            const std::vector<std::wstring> rawTemplates = SplitList(entry.pattern);
            if (rawTemplates.empty())
            {
                return std::wstring();
            }
            return rawTemplates.front();
        }

        // StripAngleMarker 作用：去掉模板开头 “<...>\” 形式的标记，只留下相对部分作说明。
        std::wstring StripAngleMarker(const std::wstring& text)
        {
            if (text.empty() || text.front() != L'<')
            {
                return text;
            }
            const std::size_t closing = text.find(L">\\");
            if (closing == std::wstring::npos)
            {
                return text;
            }
            return text.substr(closing + 2);
        }

        // MakeNotFoundInstance 作用：没有任何发现时的占位实例（供“显示未发现的位置”列出）。
        // 传入：entry 为清单定义；templates 为已解析模板。传出：状态为未发现的实例。
        EntryInstance MakeNotFoundInstance(const EntryDef& entry, const std::vector<LocationTemplate>& templates)
        {
            EntryInstance instance;
            instance.unit = entry.unit;
            instance.state = RowState::NotFound;
            if (!templates.empty())
            {
                instance.root = templates.front().root;
                instance.location = DisplayLocation(templates.front());
            }
            else
            {
                instance.root = entry.root;
                instance.location = FallbackLocation(entry);
            }
            return instance;
        }

        // MakeCannotCheckInstance 作用：位置不固定、从不检查的条目给出一个“无法检查”实例。
        EntryInstance MakeCannotCheckInstance(const EntryDef& entry, const std::vector<LocationTemplate>& templates)
        {
            EntryInstance instance;
            instance.unit = entry.unit;
            instance.root = entry.root;
            instance.state = RowState::CannotCheck;
            instance.location = templates.empty() ? StripAngleMarker(FallbackLocation(entry)) : DisplayLocation(templates.front());
            return instance;
        }

        // AppendInstances 作用：把一组实例移动追加到结果末尾。
        void AppendInstances(std::vector<EntryInstance>* target, std::vector<EntryInstance>&& source)
        {
            for (EntryInstance& instance : source)
            {
                target->push_back(std::move(instance));
            }
        }
    }

    std::vector<EntryInstance> ProbeEntry(const ProbeContext& context, const EntryDef& entry)
    {
        // templates：本条目的全部已解析模板。
        const std::vector<LocationTemplate> templates = ResolveTemplates(context.locate, entry);
        // 不可检测的条目不做任何访问，直接给“无法检查”。
        if ((entry.flags & flag::Undetectable) != 0)
        {
            return { MakeCannotCheckInstance(entry, templates) };
        }
        // separateRows：空父级条目每个容器单独一行，且只判存在、不统计大小（是否为空交给附加判定）。
        const bool separateRows = entry.validator == ValidatorId::EmptyContainer;
        const bool measure = context.measureSizes && !separateRows;

        // families：按模板首次出现的顺序记录要用的检查方式，第一个方式的汇总行作为合并基准。
        std::vector<TemplateFamily> families;
        for (const LocationTemplate& tmpl : templates)
        {
            const TemplateFamily family = FamilyOf(tmpl, entry);
            if (family == TemplateFamily::Unsupported)
            {
                continue;
            }
            bool seen = false;
            for (const TemplateFamily existing : families)
            {
                seen = seen || existing == family;
            }
            if (!seen)
            {
                families.push_back(family);
            }
        }

        // 逐个检查方式取实例。
        std::vector<EntryInstance> instances;
        for (const TemplateFamily family : families)
        {
            switch (family)
            {
            case TemplateFamily::FileSystem:
                AppendInstances(&instances, ProbeFileSystemTemplates(context, entry, templates, measure, separateRows));
                break;
            case TemplateFamily::Registry:
                AppendInstances(&instances, ProbeRegistryTemplates(context, entry, templates, measure, separateRows));
                break;
            case TemplateFamily::Service:
                AppendInstances(&instances, ProbeServiceEntry(context, entry));
                break;
            case TemplateFamily::Certificate:
                AppendInstances(&instances, ProbeCertificateEntry(context, entry));
                break;
            case TemplateFamily::EtwSession:
                AppendInstances(&instances, ProbeEtwSessionEntry(context, entry));
                break;
            case TemplateFamily::ScheduledTask:
                AppendInstances(&instances, ProbeScheduledTaskEntry(context, entry));
                break;
            case TemplateFamily::Firewall:
                AppendInstances(&instances, ProbeFirewallEntry(context, entry));
                break;
            case TemplateFamily::SystemValue:
                AppendInstances(&instances, ProbeSystemValueEntry(context, entry));
                break;
            case TemplateFamily::Unsupported:
            default:
                break;
            }
        }

        // 合并各方式的汇总行；什么都没有时给一个“未发现”占位实例。
        MergeAggregates(&instances);
        if (instances.empty())
        {
            instances.push_back(MakeNotFoundInstance(entry, templates));
        }
        return instances;
    }

    std::vector<EntryInstance> ProbeFileSystemEntry(const ProbeContext& context, const EntryDef& entry)
    {
        // 只处理文件系统根的模板；不加“未发现”占位（由 ProbeEntry 统一添加）。
        const std::vector<LocationTemplate> templates = ResolveTemplates(context.locate, entry);
        const bool separateRows = entry.validator == ValidatorId::EmptyContainer;
        return ProbeFileSystemTemplates(context, entry, templates, context.measureSizes && !separateRows, separateRows);
    }

    std::vector<EntryInstance> ProbeRegistryEntry(const ProbeContext& context, const EntryDef& entry)
    {
        // 只处理 HKCU / HKLM 模板；不加“未发现”占位。
        const std::vector<LocationTemplate> templates = ResolveTemplates(context.locate, entry);
        const bool separateRows = entry.validator == ValidatorId::EmptyContainer;
        return ProbeRegistryTemplates(context, entry, templates, context.measureSizes && !separateRows, separateRows);
    }

    bool MeasureFileSystemItem(const std::wstring& path, const std::function<bool()>& canceled, ProbeItem* item)
    {
        if (item == nullptr)
        {
            return false;
        }
        // data：根位置的基本属性。
        WIN32_FILE_ATTRIBUTE_DATA data{};
        const std::wstring argument = Win32PathArgument(path);
        if (::GetFileAttributesExW(argument.c_str(), GetFileExInfoStandard, &data) == FALSE)
        {
            item->errorCode = static_cast<std::uint32_t>(::GetLastError());
            return false;
        }
        item->errorCode = 0;
        item->directory = (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        item->lastWriteUnixMs = FileTimeToUnixMs(data.ftLastWriteTime);
        // 文件：直接取大小。
        if (!item->directory)
        {
            item->sizeBytes = CombineFileSize(data.nFileSizeHigh, data.nFileSizeLow);
            item->fileCount = 1;
            return true;
        }
        // 重解析点目录：不进入，大小记 0。
        if ((data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        {
            item->sizeBytes = 0;
            item->fileCount = 0;
            return true;
        }

        // pending：待遍历的目录栈；totalBytes / fileCount / processed：累计值与已处理项数。
        std::vector<std::wstring> pending;
        pending.push_back(path);
        std::int64_t totalBytes = 0;
        std::uint64_t fileCount = 0;
        std::uint64_t processed = 0;
        // incomplete：有子目录读不到或被取消；stop：取消后跳出全部循环。
        bool incomplete = false;
        bool stop = false;
        while (!pending.empty() && !stop)
        {
            const std::wstring directory = std::move(pending.back());
            pending.pop_back();
            WIN32_FIND_DATAW findData{};
            const std::wstring searchPattern = Win32PathArgument(directory + L"\\*");
            const HANDLE findHandle = ::FindFirstFileExW(searchPattern.c_str(), FindExInfoBasic, &findData,
                FindExSearchNameMatch, nullptr, FIND_FIRST_EX_LARGE_FETCH);
            if (findHandle == INVALID_HANDLE_VALUE)
            {
                // 空目录报 ERROR_FILE_NOT_FOUND 属正常；其它错误（权限等）记为不完整。
                if (::GetLastError() != ERROR_FILE_NOT_FOUND)
                {
                    incomplete = true;
                }
                continue;
            }
            // 遍历本目录：子目录（非重解析点）入栈，文件累计大小。
            do
            {
                if (IsDotEntry(findData.cFileName))
                {
                    continue;
                }
                ++processed;
                if (processed % kCancelCheckInterval == 0 && IsCanceled(canceled))
                {
                    incomplete = true;
                    stop = true;
                    break;
                }
                if ((findData.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
                {
                    if ((findData.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0)
                    {
                        pending.push_back(directory + L"\\" + findData.cFileName);
                    }
                    continue;
                }
                totalBytes += CombineFileSize(findData.nFileSizeHigh, findData.nFileSizeLow);
                ++fileCount;
            } while (::FindNextFileW(findHandle, &findData) != FALSE);
            ::FindClose(findHandle);
        }
        // 写出累计结果。
        item->sizeBytes = totalBytes;
        item->fileCount = fileCount;
        item->sizeIncomplete = item->sizeIncomplete || incomplete;
        return true;
    }

    bool MeasureRegistryKey(const std::wstring& location, ProbeItem* item)
    {
        if (item == nullptr)
        {
            return false;
        }
        // key：只读打开的键。
        HKEY key = nullptr;
        const LSTATUS openStatus = OpenRegistryKey(location, KEY_READ, &key);
        if (openStatus != ERROR_SUCCESS)
        {
            item->errorCode = static_cast<std::uint32_t>(openStatus);
            return false;
        }
        // 从零开始递归累计。
        item->location = location;
        item->errorCode = 0;
        item->sizeBytes = 0;
        item->subkeyCount = 0;
        item->valueCount = 0;
        MeasureOpenRegistryKey(key, 0, item);
        ::RegCloseKey(key);
        return true;
    }

    bool IsFileOpenedByOthers(const std::wstring& path, std::uint32_t* errorOut)
    {
        // 只读打开、只允许读共享：别的句柄持有写访问时报共享冲突；不跟随重解析点。
        const std::wstring argument = Win32PathArgument(path);
        const HANDLE file = ::CreateFileW(argument.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
        if (file != INVALID_HANDLE_VALUE)
        {
            ::CloseHandle(file);
            if (errorOut != nullptr)
            {
                *errorOut = 0;
            }
            return false;
        }
        // error：打开失败的原因；只有共享冲突算“被占用”。
        const DWORD error = ::GetLastError();
        if (errorOut != nullptr)
        {
            *errorOut = static_cast<std::uint32_t>(error);
        }
        return error == ERROR_SHARING_VIOLATION;
    }
}
