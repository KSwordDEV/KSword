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

    // SplitRegistryLocation 作用：把 "HKCU\..." / "HKLM\..." 拆成根键与子键路径。
    // 传入：location 为规范注册表位置；rootKey、subKey 为输出（可为 nullptr）。传出：格式正确返回 true。
    bool SplitRegistryLocation(const std::wstring& location, HKEY* rootKey, std::wstring* subKey);

    // RemoveEmptyParents 作用：删除成功后，从被删位置的上级开始向上清理确认已空的目录或注册表键。
    // 处理：目录只用 RemoveDirectoryW（非空即失败）；注册表键先 RegQueryInfoKeyW 确认子键数与值数都为 0 再删；
    //       止于 HKCU\Software、HKLM\SOFTWARE、各已解析根与主程序目录本身，从不越过允许根。
    // 传入：context 为上下文；removedLocation 为刚删除的规范位置。传出：无返回值，清理失败静默停止。
    void RemoveEmptyParents(const LocateContext& context, const std::wstring& removedLocation);
}
