#pragma once

// ============================================================
// ksword/persist/persist_probe.h
// 命名空间：ks::persist
// 作用：
// - 只读检查清单位置是否存在、大小与子项数，以及进程、服务、证书、ETW、计划任务、防火墙、测试签名；
// - 附加判定（ApplyValidator）按 ValidatorId 改写行的处理方式；
// - 全部只读：注册表只用 RegOpenKeyExW(KEY_READ)，证书存储只读打开，从不创建任何内容。
// 实现：
// - persist_probe.cpp：文件系统与注册表、ProbeEntry 分派；
// - persist_probe_system.cpp：进程快照、dwm.exe 模块、服务、证书、ETW、计划任务、防火墙、测试签名；
// - persist_validators.cpp：ApplyValidator 与各判定。
// ============================================================

#include "persist_locate.h"
#include "persist_types.h"

#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace ks::persist
{
    // ProbeItem：一个具体位置的检查结果。
    struct ProbeItem
    {
        std::wstring location;           // location：规范位置（完整路径、注册表键、服务名、证书 "CurrentUser\My\<指纹>"、会话名、任务路径、规则名）。
        bool directory = false;          // directory：文件系统位置是否为目录。
        bool reparsePoint = false;       // reparsePoint：自身或到根之间的上级是重解析点。
        std::int64_t sizeBytes = -1;     // sizeBytes：字节数（注册表为值名与数据字节之和，证书为编码长度）；-1 表示未知。
        std::uint64_t fileCount = 0;     // fileCount：目录内文件数。
        std::uint64_t subkeyCount = 0;   // subkeyCount：注册表子键数。
        std::uint64_t valueCount = 0;    // valueCount：注册表值数。
        std::uint32_t pidInName = 0;     // pidInName：名称里 {PID} 捕获的进程 ID；0 表示没有。
        std::int64_t lastWriteUnixMs = 0;// lastWriteUnixMs：最后写入时间（UTC 毫秒）；0 表示未知。
        std::uint32_t errorCode = 0;     // errorCode：读取失败的错误码；0 表示读取正常。
        bool sizeIncomplete = false;     // sizeIncomplete：大小统计被取消或部分子项不可读。
    };

    // EntryInstance：清单定义展开后的一个实例（将成为一行）。
    struct EntryInstance
    {
        std::wstring instanceKey;               // instanceKey：实例键；汇总行为空，逐个实例时为该实例的规范位置。
        UnitKind unit = UnitKind::File;         // unit：实例单元（文件系统实例按实际是文件还是目录给出，文件集保持 FileSet）。
        Root root = Root::None;                 // root：实例所属模板的根，用于推断是否需要管理员。
        std::wstring location;                  // location：显示位置（汇总行为第一个模板解析后的位置，未发现时为模板本身）。
        std::wstring instanceLabel;             // instanceLabel：名称后缀数据，可为空。
        std::vector<ProbeItem> items;           // items：存在的具体位置；未发现时为空。
        RowState state = RowState::NotFound;    // state：Exists / NotFound / Unreadable / CannotCheck / IsLink。
        std::uint32_t errorCode = 0;            // errorCode：Unreadable 时的错误码。
    };

    // ProcessInfo：进程快照里的一项。
    struct ProcessInfo
    {
        std::uint32_t pid = 0;        // pid：进程 ID。
        std::wstring imagePath;       // imagePath：QueryFullProcessImageNameW 得到的完整映像路径；无权限时为空。
        std::wstring imageName;       // imageName：映像文件名（来自快照，总是有值）。
    };

    // ProbeContext：检查时共用的只读环境；按值构造，worker 线程内使用。
    struct ProbeContext
    {
        LocateContext locate;                    // locate：根目录集合。
        std::vector<ProcessInfo> processes;      // processes：本次检查开始时的进程快照。
        std::uint32_t selfPid = 0;               // selfPid：当前进程 PID。
        bool elevated = false;                   // elevated：当前进程是否已提权。
        bool measureSizes = true;                // measureSizes：是否统计目录与注册表大小。
        std::function<bool()> canceled;          // canceled：返回 true 表示请求取消；可为空（不取消）。
    };

    // TriState 作用：三态判断结果，用于“可能已载入”这类无法确定的情况。
    enum class TriState : std::uint8_t
    {
        No = 0,   // 确定否
        Yes,      // 确定是
        Unknown   // 无法确定（通常是权限不足），调用方按保守方向处理
    };

    // ---------------- persist_probe.cpp ----------------

    // ProbeEntry 作用：检查一个清单定义，按 UnitKind 与根分派到具体检查函数。
    // 调用方式：Scan 与删除前复核调用；Undetectable 条目直接返回一个 CannotCheck 实例。
    // 传入：context 为环境；entry 为清单定义。
    // 传出：实例列表；没有任何发现时返回一个 NotFound 实例（location 为第一个模板），供“显示未发现的位置”列出。
    std::vector<EntryInstance> ProbeEntry(const ProbeContext& context, const EntryDef& entry);

    // ProbeFileSystemEntry 作用：检查文件、目录、文件集条目（FindFirstFileExW 基本信息、不跟随重解析点）。
    // 规则：无通配模板汇总成一行；带通配模板每个匹配一行；FileSet 把全部匹配汇总成一行。
    std::vector<EntryInstance> ProbeFileSystemEntry(const ProbeContext& context, const EntryDef& entry);

    // ProbeRegistryEntry 作用：检查注册表键或指定值条目（64 位视图，只读打开）。
    // 规则：无通配模板汇总成一行；leaf 带通配时枚举子键，每个匹配一行。
    std::vector<EntryInstance> ProbeRegistryEntry(const ProbeContext& context, const EntryDef& entry);

    // MeasureFileSystemItem 作用：统计一个文件或目录的大小与文件数（不跟随重解析点，每 256 项检查一次取消）。
    // 传入：path 为完整路径；canceled 可为空；item 为输出（填 sizeBytes、fileCount、directory、lastWriteUnixMs、sizeIncomplete）。
    // 传出：位置存在且可读返回 true；不存在或读取失败返回 false 并写 item->errorCode。
    bool MeasureFileSystemItem(const std::wstring& path, const std::function<bool()>& canceled, ProbeItem* item);

    // MeasureRegistryKey 作用：统计注册表键的子键数、值数和值名加数据的字节数（递归子键）。
    // 传入：location 为 "HKCU\..." / "HKLM\..."；item 为输出。传出：键存在且可读返回 true。
    bool MeasureRegistryKey(const std::wstring& location, ProbeItem* item);

    // IsFileOpenedByOthers 作用：用不允许写共享的只读方式打开文件，判断是否被别的句柄写入占用。
    // 传入：path 为文件路径；errorOut 可为 nullptr。传出：打开报共享冲突返回 true；其它情况返回 false。
    bool IsFileOpenedByOthers(const std::wstring& path, std::uint32_t* errorOut);

    // ---------------- persist_probe_system.cpp ----------------

    // SnapshotProcesses 作用：取当前进程快照并尽量补全映像完整路径。
    // 传出：进程列表；快照失败时为空。
    std::vector<ProcessInfo> SnapshotProcesses();

    // IsProcessAlive 作用：判断 PID 对应的进程是否仍在运行（OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) + GetExitCodeProcess）。
    // 传出：仍在运行或因权限无法打开（按存活处理）返回 true；不存在返回 false。
    bool IsProcessAlive(std::uint32_t pid);

    // FindOwnerProcess 作用：按清单 ownerProcesses 在快照里找占用者。
    // 规则：裸文件名只匹配映像位于主程序目录的进程；"*\名称" 匹配任意目录；比较不区分大小写。
    // 传入：context 为环境；ownerProcesses 为分号列表；found 为输出（可为 nullptr）。传出：找到返回 true。
    bool FindOwnerProcess(const ProbeContext& context, const wchar_t* ownerProcesses, ProcessInfo* found);

    // FindProcessUnderDirectory 作用：在快照里找映像位于某目录之下的进程（覆盖被随机改名的副本）。
    // 传入：directory 为完整目录；found 为输出（可为 nullptr）。传出：找到返回 true。
    bool FindProcessUnderDirectory(const ProbeContext& context, const std::wstring& directory, ProcessInfo* found);

    // IsLoadedByDwm 作用：检查 dwm.exe 是否载入了位于某目录下的模块（TH32CS_SNAPMODULE）。
    // 传出：载入 Yes、未载入 No、无权限或失败 Unknown（调用方按“可能已载入”处理）。
    TriState IsLoadedByDwm(const ProbeContext& context, const std::wstring& directory);

    // ProbeServiceEntry 作用：检查服务条目（复用 ks::service::QueryServiceStatus / QueryServiceConfig）。
    std::vector<EntryInstance> ProbeServiceEntry(const ProbeContext& context, const EntryDef& entry);

    // ProbeCertificateEntry 作用：检查证书条目（只读打开 CurrentUser 存储，按友好名或主题匹配，每张证书一行）。
    std::vector<EntryInstance> ProbeCertificateEntry(const ProbeContext& context, const EntryDef& entry);

    // ProbeEtwSessionEntry 作用：检查 ETW 会话条目（QueryAllTracesW 最多 64 个，按名称模式匹配，每个会话一行）。
    std::vector<EntryInstance> ProbeEtwSessionEntry(const ProbeContext& context, const EntryDef& entry);

    // ProbeScheduledTaskEntry 作用：检查计划任务或任务文件夹条目（任务计划程序 COM，只读，自备 COM 套间）。
    std::vector<EntryInstance> ProbeScheduledTaskEntry(const ProbeContext& context, const EntryDef& entry);

    // ProbeFirewallEntry 作用：检查防火墙规则条目（复用 ks::r3::network::EnumerateFirewallRules，按分组筛选，汇总成一行）。
    std::vector<EntryInstance> ProbeFirewallEntry(const ProbeContext& context, const EntryDef& entry);

    // ProbeSystemValueEntry 作用：检查系统值条目（目前只有测试签名，NtQuerySystemInformation 代码完整性选项）。
    std::vector<EntryInstance> ProbeSystemValueEntry(const ProbeContext& context, const EntryDef& entry);

    // ---------------- persist_validators.cpp ----------------

    // ApplyValidator 作用：按 entry.validator 对一行做附加判定，改写 state/handling/reason/ownerKey/items 等字段。
    // 调用方式：Scan 在应用清单默认值与占用检查之后、权限与退出队列标记之前调用。
    // 传入：context 为环境；entry 为清单定义；instance 为检查实例；row 为待改写的行（非空）。
    // 传出：返回 false 表示本行不应列出（例如 IFEO 不指向 KSword、空父级不为空），调用方丢弃该行。
    bool ApplyValidator(const ProbeContext& context, const EntryDef& entry, const EntryInstance& instance, ScanRow* row);
}
