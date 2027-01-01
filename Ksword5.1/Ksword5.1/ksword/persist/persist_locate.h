#pragma once

// ============================================================
// ksword/persist/persist_locate.h
// 命名空间：ks::persist
// 作用：
// - 把清单里的位置模板解析成本机的具体父位置与最后一段模式；
// - 提供最后一段的通配匹配（* 与 {PID}）、允许根判断、重解析点检查与空父级清理；
// - 全部只读：求目录只用 SHGetKnownFolderPath(KF_FLAG_DEFAULT)，从不创建目录或注册表键。
// 实现：persist_locate.cpp。
// ============================================================

#include "persist_types.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace ks::persist
{
    // LocateContext：一次检查或删除所用的根目录集合；构造后只读，可在 worker 线程间按值复制。
    struct LocateContext
    {
        std::wstring exeDir;                     // exeDir：主程序目录（<exe>），不带末尾反斜杠。
        std::wstring accountSid;                 // accountSid：当前进程账户 SID 文本，替换模板里的 {SID}；取不到时为空。
        std::wstring localAppData;               // localAppData：%LOCALAPPDATA%；取不到时为空。
        std::wstring roamingAppData;             // roamingAppData：%APPDATA%；取不到时为空。
        std::wstring temp;                       // temp：%TEMP%（GetTempPathW 去掉末尾反斜杠）；取不到时为空。
        std::wstring systemRoot;                 // systemRoot：%SystemRoot%（GetWindowsDirectoryW）；取不到时为空。
        std::wstring programData;                // programData：%ProgramData%；取不到时为空。
        std::wstring startupFolder;              // startupFolder：%Startup%（当前用户启动文件夹）；取不到时为空。
        std::wstring lightDir;                   // lightDir：<light>，KswordARKLight 所在目录；与主程序同目录或无法确定时为空。
        std::wstring desktop;                    // desktop：%Desktop%，当前用户桌面（已知文件夹，含重定向）；取不到时为空。
        std::wstring userCache;                  // userCache：<usercache>，当前用户主目录下的 .cache（不要求已存在）；取不到主目录时为空。
        std::vector<std::wstring> fixedVolumes;  // fixedVolumes：<volumes>，每个固定卷根（形如 "C:"）。
    };

    // LocationTemplate：一个位置模板解析后的结果。
    struct LocationTemplate
    {
        Root root = Root::None;  // root：模板的根。
        std::wstring text;       // text：原始模板文字（分号拆分后的一段），用于诊断。
        std::wstring parent;     // parent：已解析的父位置（文件系统为完整目录、注册表为 "HKCU\..."、任务为 "\KSword"、无根时为空）。
        std::wstring leaf;       // leaf：最后一段；可含 * 与 {PID}；无根模板时为整段名称或规格。
        bool wildcard = false;   // wildcard：leaf 是否含 * 或 {PID}（需要枚举匹配）。
    };

    // ModuleDirectory 作用：返回当前进程主模块所在目录（不带末尾反斜杠）。
    // 调用方式：退出守卫等没有 QCoreApplication 的场合调用；失败返回空串。
    std::wstring ModuleDirectory();

    // BuildLocateContext 作用：按主程序目录求出全部根目录。
    // 调用方式：LocateContext context = BuildLocateContext(request.exeDir); 可在 worker 线程调用。
    // 传入：exeDir 为主程序目录。传出：填好的上下文；某个根取不到时对应字段为空，相关模板解析时被跳过。
    LocateContext BuildLocateContext(const std::wstring& exeDir);

    // RootPath 作用：返回某个根在本机的路径。
    // 传入：context 为上下文；root 为根（FixedVolumes 与 None 返回空串，Hkcu/Hklm 返回 "HKCU"/"HKLM"，TaskScheduler 返回 "\"）。
    // 传出：根路径；不可用时为空串。
    std::wstring RootPath(const LocateContext& context, Root root);

    // SplitList 作用：按分号拆分清单里的列表字段，去掉首尾空白，跳过空段。
    // 传入：list 可为 nullptr。传出：非空段列表。
    std::vector<std::wstring> SplitList(const wchar_t* list);

    // ResolveTemplates 作用：把条目的 pattern 拆成模板并解析根、替换 {SID}，固定卷模板按卷展开成多个。
    // 传入：context 为上下文；entry 为清单定义。传出：可用的模板列表（根不可用的模板被跳过）。
    std::vector<LocationTemplate> ResolveTemplates(const LocateContext& context, const EntryDef& entry);

    // MatchLeaf 作用：判断名称是否匹配最后一段模式（不区分大小写；* 匹配任意串，{PID} 匹配一段十进制数字）。
    // 传入：pattern 为模式；name 为待比较名称；pidOut 可为 nullptr，匹配成功且模式含 {PID} 时写入捕获的 PID。
    // 传出：匹配返回 true。
    bool MatchLeaf(std::wstring_view pattern, std::wstring_view name, std::uint32_t* pidOut);

    // SameLocation 作用：按不区分大小写的序数比较两个规范位置是否相同。
    bool SameLocation(std::wstring_view left, std::wstring_view right);

    // IsInsideAllowedRoot 作用：判断位置是否严格位于某个已解析根之下（不等于根本身）。
    // 传入：context 为上下文；location 为规范位置（文件系统或注册表）。传出：位于根之下返回 true。
    bool IsInsideAllowedRoot(const LocateContext& context, const std::wstring& location);

    // HasReparsePointOnPath 作用：检查文件系统位置自身及其到所属根之间的每一级上级是否为重解析点。
    // 传入：context 为上下文；path 为完整路径。传出：任一级是重解析点或无法判断时返回 true（按链接处理）。
    bool HasReparsePointOnPath(const LocateContext& context, const std::wstring& path);

    // PinStatus 作用：固定路径各级上级目录的结果。
    enum class PinStatus : std::uint8_t
    {
        Pinned = 0,  // 所属根到上一级的每级目录都已打开并固定
        Missing,     // 某一级不存在
        Link,        // 根之下某一级是重解析点，或路径不在任何已知根之下
        Failed       // 打开失败（共享冲突、权限等），错误码见输出参数
    };

    // DirectoryPins：持有路径上各级目录的句柄，打开时不共享删除。
    // 作用：持有期间这些目录不能被改名、删除或换成链接，按路径重新解析时一定经过检查过的同一批目录。
    // 调用方式：DirectoryPins pins; pins.pinParents(context, path, &error); ...删除...; pins.release();
    //           同一对象可多次 pinParents 累积句柄（同一目录对象只保留一个句柄，stillPlain 的开销只随不同目录数增长）；
    //           析构时自动关闭全部句柄。
    class DirectoryPins final
    {
    public:
        DirectoryPins() = default;
        ~DirectoryPins();
        DirectoryPins(const DirectoryPins&) = delete;
        DirectoryPins& operator=(const DirectoryPins&) = delete;

        // pinParents 作用：从 path 所属的根开始，逐级打开并固定到 path 的上一级为止。
        // 处理：根本身跟随链接打开（根可以是链接）；根之下每一级都不跟随链接打开，经同一句柄确认不是重解析点且是目录。
        // 传入：context 为根目录集合；path 为完整路径（不能是根本身）；errorOut 接收失败时的 Win32 错误码（可为 nullptr）。
        // 传出：固定结果；只有 Pinned 时本次打开的句柄才并入对象；失败时本次打开的句柄立即全部关闭，
        //       对象里只保留此前成功固定的句柄（失败的一级不会让之后的 stillPlain 误判其它路径）。
        PinStatus pinParents(const LocateContext& context, const std::wstring& path, DWORD* errorOut);

        // stillPlain 作用：经已持有的句柄重新读取属性，确认根之下的各级仍是普通目录（没被改成挂载点）。
        // 传出：全部仍是普通目录返回 true；任一级变成重解析点或读取失败返回 false。
        bool stillPlain() const;

        // release 作用：关闭全部句柄；可重复调用。
        void release();

    private:
        // PinnedHandle：一个已固定的目录句柄、是否需要复核重解析点（根本身不复核），以及用于合并重复目录的对象标识。
        struct PinnedHandle
        {
            HANDLE handle = INVALID_HANDLE_VALUE;  // handle：目录句柄（不共享删除）。
            bool checkReparse = true;              // checkReparse：stillPlain 是否复核该级。
            bool hasIdentity = false;              // hasIdentity：是否读到了对象标识（卷序列号与 128 位文件 ID）；读不到时不参与合并。
            std::uint64_t volumeSerial = 0;        // volumeSerial：目录所在卷的序列号。
            std::uint8_t fileId[16] = {};          // fileId：目录的 128 位文件 ID；与 volumeSerial 一起判断两个句柄是否指向同一目录。
        };
        std::vector<PinnedHandle> m_handles;       // m_handles：按打开顺序保存的句柄。
    };

    // EmptyDirectoryRemoval 作用：以句柄删除空目录的结果。
    enum class EmptyDirectoryRemoval : std::uint8_t
    {
        Removed = 0,  // 已删除
        Missing,      // 目录或某一级上级已不存在
        NotEmpty,     // 目录不为空，未删除
        Link,         // 目录或某一级上级是重解析点，未删除
        Failed        // 其它失败，错误码见输出参数
    };

    // RemoveEmptyDirectoryBound 作用：固定上级目录后，不跟随链接打开目录，确认是普通空目录再经同一句柄删除。
    // 调用方式：只对已确认位于允许根之下的目录调用。传入：context 为根目录集合；path 为完整目录；errorOut 可为 nullptr。
    // 传出：删除结果；检查与删除作用在同一个对象上，按路径替换目录或上级不会让删除落到别处。
    // 说明：优先按 POSIX 语义删除（名称立即移除，别的进程开着该目录时上级仍能继续清理）；文件系统不支持时退回旧删除标记。
    EmptyDirectoryRemoval RemoveEmptyDirectoryBound(const LocateContext& context, const std::wstring& path, DWORD* errorOut);

    // RegistryChainStatus 作用：逐级不跟随链接打开注册表键的结果。
    enum class RegistryChainStatus : std::uint8_t
    {
        Opened = 0,  // 已打开，句柄经输出参数返回
        Missing,     // 某一级不存在
        Link,        // 某一级是注册表链接（Software\Classes、SYSTEM\CurrentControlSet 两个系统链接除外）
        Failed       // 打开或读取失败，错误码见输出参数
    };

    // OpenRegistryKeyBound 作用：从根键开始逐级以 REG_OPTION_OPEN_LINK 相对上一级句柄打开，每一级确认不是链接。
    // 调用方式：HKEY key = nullptr; if (OpenRegistryKeyBound(root, subKey, access, &key, &error) == Opened) { ...; RegCloseKey(key); }
    // 传入：root 为 HKEY_CURRENT_USER 或 HKEY_LOCAL_MACHINE；subKey 为子键路径；access 为最后一级的访问权限（总会加上 KEY_QUERY_VALUE）；
    //       keyOut 接收句柄；errorOut 接收失败时的错误码（可为 nullptr）。
    // 传出：打开结果；只有 Opened 时 keyOut 有效，由调用方 RegCloseKey。
    RegistryChainStatus OpenRegistryKeyBound(HKEY root, const std::wstring& subKey, REGSAM access, HKEY* keyOut, LSTATUS* errorOut);

    // IsRegistryLinkKey 作用：判断以 REG_OPTION_OPEN_LINK 打开的键本身是否为注册表链接。
    // 传入：key 为带 KEY_QUERY_VALUE 的句柄；errorOut 接收无法判断时的错误码。
    // 传出：是链接返回 Link，不是链接返回 Opened，无法判断返回 Failed。
    RegistryChainStatus IsRegistryLinkKey(HKEY key, LSTATUS* errorOut);

    // DeleteRegistryKeyByHandle 作用：经已打开并核对过的句柄删除该键本身（键还有子键时失败，从不递归）。
    // 传入：key 为带 DELETE 权限的句柄（删除后仍需 RegCloseKey）。传出：ERROR_SUCCESS 或 Win32 错误码。
    LSTATUS DeleteRegistryKeyByHandle(HKEY key);

    // SplitRegistryLocation 作用：把 "HKCU\..." / "HKLM\..." 拆成根键与子键路径。
    // 传入：location 为规范注册表位置；rootKey、subKey 为输出（可为 nullptr）。传出：格式正确返回 true。
    bool SplitRegistryLocation(const std::wstring& location, HKEY* rootKey, std::wstring* subKey);

    // RemoveEmptyParents 作用：删除成功后，从被删位置的上级开始向上清理确认已空的目录或注册表键。
    // 处理：目录经 RemoveEmptyDirectoryBound 固定上级、以句柄删除（非空即失败）；
    //       注册表键逐级不跟随链接打开，经同一句柄确认子键数与值数都为 0 再删；
    //       止于各已解析根与主程序目录本身，从不越过允许根；
    //       注册表只清理 KSword 自己的厂商键（HKCU\Software 或 HKLM\SOFTWARE 下的 Ksword、KSwordDEV、KswordARK、KswordARKLight，
    //       以及 KswordARK 服务键之下），Classes 等共用键即使为空也不删。
    // 传入：context 为上下文；removedLocation 为刚删除的规范位置。传出：无返回值，清理失败静默停止。
    void RemoveEmptyParents(const LocateContext& context, const std::wstring& removedLocation);
}
