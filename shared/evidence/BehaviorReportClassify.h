#pragma once

// ============================================================
// BehaviorReportClassify.h
// 作用：行为分析报告用的纯值分类规则（不依赖 Qt，不调用 Win32），
//       主程序的报告收集器与离线测试共用同一份实现：
// - ClassifyOperation：把 API 分类键、ETW “类型/事件名”、网络流键归入操作类；
//   只按完整词匹配，避免 thread.start 因为含 “read” 被归成读取、ImageUnload 被归成加载；
// - Classify*Activity：判断一次文件、模块、注册表、服务活动是值得关注、常见系统活动，
//   还是 KSword 监控自身产生的记录（报告里排除）；
// - ClassifyIpAddress / LooksLikeHostName：区分本机、内网、公网地址，排除不是域名的值；
// - ClassifyProcessRelation：区分同一进程内的操作与真正的跨进程操作（PID 复用按创建时间区分）。
// 约定：输入都是 UTF-8 文本；比较只对 ASCII 字母做大小写折叠，非 ASCII 字符原样比较。
// 调用方式：直接调用各函数；全部是无状态纯函数，任意线程可用。
// ============================================================

#include <cstdint>
#include <string>
#include <string_view>

namespace ksword::evidence::report
{
    // OperationClass：操作类（稳定键见 OperationClassKey）。
    enum class OperationClass : int
    {
        Other = 0,     // 无法归类。
        Create,        // 新建（文件、注册表键、服务、线程）。
        Write,         // 写入或修改。
        Delete,        // 删除。
        Rename,        // 重命名或移动。
        Copy,          // 复制。
        Open,          // 打开。
        Read,          // 读取内容。
        Query,         // 查询属性或值。
        Enumerate,     // 枚举。
        Close,         // 关闭。
        Start,         // 启动进程或服务。
        Exit,          // 退出。
        Load,          // 加载模块。
        Unload,        // 卸载模块。
        Connect,       // 建立连接。
        Send,          // 发送数据。
        Receive,       // 接收数据。
        Dns,           // 域名解析。
        Request,       // 网络请求（HTTP 等）。
        Control,       // 控制（服务控制码、设备控制）。
        Allocate,      // 分配内存。
        Free,          // 释放内存。
        Protect,       // 修改内存保护。
        Apc,           // 排队 APC。
        Map,           // 映射内存区段。
        Unmap,         // 取消映射。
        Context,       // 读写或恢复线程上下文。
        SuspendResume, // 挂起或恢复线程。
        Hook           // 挂钩。
    };

    // OperationClassKey：操作类转稳定键（如 "write"、"suspend-resume"），供 JSON 与界面翻译表使用。
    // 入参 value：操作类；返回：静态字符串视图，永不为空。
    std::string_view OperationClassKey(OperationClass value);

    // ClassifyOperation：原操作键归入操作类。
    // 入参 operation：API 分类键（如 "file-write"）、ETW “类型/事件名”（如 "file.etw/Create"）、
    //      网络流键（如 "tcp-outbound"）或内核回调键；api：API 导出名，可空，用于细分同一分类里的增删改。
    // 返回：操作类；不认识的键返回 Other，不做子串猜测。
    OperationClass ClassifyOperation(std::string_view operation, std::string_view api = {});

    // IsModifyingOperation：是否为改动类操作（新建、写入、删除、重命名、复制）。
    bool IsModifyingOperation(OperationClass value);

    // Relevance：一次活动在报告里的关注程度。
    enum class Relevance : int
    {
        Notable = 0,        // 值得关注，默认显示。
        Routine = 1,        // 常见系统活动，报告里默认折叠。
        Instrumentation = 2 // KSword 监控自身产生的记录，报告里排除，只计数。
    };

    // RelevanceKey：关注程度转稳定键 notable / routine / instrumentation。
    std::string_view RelevanceKey(Relevance value);

    // RelevanceResult：分类结果；reason 为折叠原因的稳定键（值得关注时为空）。
    struct RelevanceResult
    {
        Relevance relevance = Relevance::Notable; // 关注程度。
        std::string_view reason;                  // 原因键，如 "system-module"、"registry-read"。
    };

    // IsInstrumentationPath：路径是否属于 KSword API 监控自身（KswordApiMon 目录、监控 DLL、监控管道）。
    bool IsInstrumentationPath(std::string_view path);

    // ClassifyFileActivity：文件活动的关注程度。
    // 规则：监控自身 → 排除；命名管道 → 关注；其它设备 → 常见；改动类操作 → 关注；
    //      只读访问 DLL/NLS/MUI 等模块类文件、Windows 目录、Program Files、目录本身 → 常见；其余 → 关注。
    RelevanceResult ClassifyFileActivity(std::string_view path, OperationClass operation);

    // ClassifyModuleActivity：模块加载或查询的关注程度。
    // 规则：监控自身 → 排除；只有文件名的查询 → 常见；Windows 目录与 Program Files 下的模块 → 常见；其余 → 关注。
    RelevanceResult ClassifyModuleActivity(std::string_view path, OperationClass operation);

    // ClassifyRegistryActivity：注册表活动的关注程度。
    // 规则：键路径为空或仍是未解析的句柄（0x2F4\子键）→ 常见；改动类操作 → 关注；只读访问 → 常见。
    RelevanceResult ClassifyRegistryActivity(std::string_view key, OperationClass operation);

    // IsPersistenceRegistryKey：键路径是否属于常见的自启动、服务、劫持类位置（Run、Services、IFEO 等）。
    bool IsPersistenceRegistryKey(std::string_view key);

    // ClassifyMutexActivity：互斥体的关注程度：系统组件给每个进程建的 → 常见；没有名字 → 常见；其余 → 关注。
    RelevanceResult ClassifyMutexActivity(std::string_view name);

    // ClassifyServiceActivity：服务活动的关注程度：新建、删除、启动、控制、改配置 → 关注；打开与查询 → 常见。
    RelevanceResult ClassifyServiceActivity(OperationClass operation);

    // AddressScope：IP 地址范围。
    enum class AddressScope : int
    {
        Invalid = 0,  // 不是 IP 字面量。
        Unspecified,  // 0.0.0.0 或 ::。
        Loopback,     // 127.0.0.0/8 或 ::1。
        Private,      // 10/8、172.16/12、192.168/16、100.64/10、fc00::/7。
        LinkLocal,    // 169.254/16 或 fe80::/10。
        Multicast,    // 组播或广播。
        Public        // 其余地址。
    };

    // AddressScopeKey：地址范围转稳定键 invalid / unspecified / loopback / private / link-local / multicast / public。
    std::string_view AddressScopeKey(AddressScope value);

    // ClassifyIpAddress：解析 IPv4 或 IPv6 字面量（含 ::ffff:a.b.c.d），返回地址范围；不是 IP 返回 Invalid。
    AddressScope ClassifyIpAddress(std::string_view text);

    // LooksLikeHostName：文本是否像主机名或域名（标签合法且至少含一个字母；纯数字、IP 字面量返回 false）。
    bool LooksLikeHostName(std::string_view text);

    // UrlHost：取出网址里的主机，去掉协议、账号、端口与 IPv6 方括号；不带 "://" 时返回空串。
    std::string UrlHost(std::string_view url);

    // IsShareableHost：主机换一个网络后是否仍指同一个地方。公网地址与公共域名返回 true；
    // 内网与本机地址、localhost、没有点的计算机名，以及 .local、.lan 等只在内网使用的后缀返回 false。
    bool IsShareableHost(std::string_view host);

    // ProcessRelation：一次操作的发起进程与目标进程的关系。
    enum class ProcessRelation : int
    {
        Unknown = 0,  // 缺少 PID，无法判断。
        SameProcess,  // 同一个进程实例内的操作。
        OtherProcess  // 目标是另一个进程实例（含 PID 相同、创建时间不同的复用 PID）。
    };

    // ClassifyProcessRelation：按 PID 与创建时间判断发起方和目标是否为同一进程实例。
    // 入参：actorPid/actorCreation 为发起进程，targetPid/targetCreation 为目标进程；创建时间 0 表示未知。
    // 返回：任一 PID 为 0 → Unknown；PID 不同 → OtherProcess；PID 相同且两侧创建时间都已知却不同 → OtherProcess；
    //      其余 → SameProcess。
    ProcessRelation ClassifyProcessRelation(std::uint64_t actorPid, std::uint64_t actorCreation,
        std::uint64_t targetPid, std::uint64_t targetCreation);

    // IsEncodedProtocolText：文本是否为监控内部协议记录（如 "AACR1|0000…"），这类文本不适合直接给人看。
    bool IsEncodedProtocolText(std::string_view text);

    // PathUnderVolume：去掉盘符、\??\、\\?\、\Device\HarddiskVolumeN\ 前缀，返回卷内路径的 ASCII 小写形式；
    // \SystemRoot\ 按 "windows\" 处理。无法识别前缀时返回空串。
    // 例：PathUnderVolume("\\Device\\HarddiskVolume5\\Windows\\System32\\a.dll") == "windows\\system32\\a.dll"。
    std::string PathUnderVolume(std::string_view path);
}
