# KswordCLI 使用文档

对象句柄完成事实：`analyze object-handle capture --project PATH --sample UUID --duration-ms N [--json]` 保存已运行对象回调的有限v4观察；`analyze object-handle read --project PATH --sample UUID --ordinal N --sha256 HEX [--at-ordinal M] [--json]` 独立核验原链。仅证明句柄对象/权限，不证明迁移或执行。前置条件、全部参数与缺口语义见对象句柄完成事实。

本文档按当前命令分发器、内置 help 元数据和 `shared/driver/` 协议核对，覆盖既有 R0 命令及逐项接入的 R3 命令（2026-10-10）。R0 命令通常需要管理员权限及已加载的 KswordARK 驱动；纯 R3 命令按各项文档说明所需权限，不要求驱动。构建与发行目录见 [构建与发布](构建与发布.md)。

`analyze execution-group session --project PATH [--open-project] --auto-save-execution` 在Start冻结自动保存策略，Qt／Light提供同名开关。沿原查询worker、writer与事件去重，正常查询完成条件处理后及步进回读后保存新的执行观察；不自动Continue。`executionArchive.automatic` 保留最近非空批次的原成员回执，`verifiedExecutionSaves` 计唯一成功写段；手动saved独立。首次失败以`autoSaveStopped/automaticError`报告并停止自动尝试，实际写入失败仍保留原坏尾；原控制责任不变。详见执行集合。本扩展源码待验。

映像页写入现支持已识别的 SSE／VEX／非掩码 EVEX 连续存储的实际 16／32／64 字节宽度，协议和原档保留完整前后字节；标量条件不截断向量值。指令范围与尚未覆盖形式见 BehaviorAnalysis映像写入扩展。本段补充下文既有标量说明，构建与实测结论另列。

普通 `analyze api-evidence attach` 的 AMD64 Process 映像写入 owner，通过独立端点同步已观察到的自身 `VirtualProtect`／`VirtualProtectEx`／`NtProtectVirtualMemory` 成功保护变化，无需 `--auto-transfer`。该端点只服务同一来源实例的既有映像 owner，不开启后代自动接续；`transferHandoff.automaticTransfers` 独立报告实际开关。通过 `image-protection-monitoring` 准入、实际范围和首次清退判断同步结果，原 API 返回至原生冻结之间仍有覆盖窗口。源码修复待构建及现场核验；具体状态见 三核心现状。

## Help 查询

设备打开返回 `win32=2` 或 `3` 时会提示启动已安装的 `KswordARK` 服务（`sc start KswordARK`），或以管理员身份运行配套 `Launcher.exe` / `Ksword5.1.exe` 加载驱动；原始错误码保留。仅复制 CLI 文件并不自动安装驱动服务。

```powershell
KswordCLI.exe help
KswordCLI.exe help <family>
KswordCLI.exe help <family> <subcommand>
KswordCLI.exe <family> help
KswordCLI.exe <family> <subcommand> --help
```

维护要求：每新增、删除或调整一个 `KswordCLI` 命令、别名或参数，必须同步更新该命令注册处的内置 help 元数据和本文档。`analyze` 的入口在命令注册表中登记，REPL 帮助与会话能力列表使用同一组方法定义。

顶层 `help` 只展示命令族和简介；业务层只展示直接子节点；具体叶子帮助展示完整参数、输出和限制。已有叶子同时增加子命令时，父级仅展示旧调用入口和直接子节点，不展开叶子的长篇字段说明。
原来的 `help <family> <subcommand>`、`<family> help`、`<command> --help`、`-h`、`/?` 继续有效，新增任意深度路径，例如：

```powershell
KswordCLI.exe help network
KswordCLI.exe help network connections
KswordCLI.exe help network connections close
KswordCLI.exe network connections help
```

## R3 功能与输出

已接入迁移项：01 TCP/UDP 枚举与 IPv4 TCP 关闭；02 Ping；03 路由跟踪；04 DNS 查询；05 防火墙规则读取；06 AFD/NSI 公开端点审计。07 服务枚举、详情和控制；08 注册表浏览和读取；09 注册表搜索；10 注册表修改；11 启动项枚举；12 启动项控制和位置查询；13 当前进程权限查询和作用域执行；14 目录浏览；15 文件操作；16 文件所有权和占用者；17 文件哈希、签名和熵；18 十六进制和 PE 分析；19 R3 进程枚举；20 进程扩展字段；21 进程遥测采样；22 R3 进程控制；23 进程基本信息；24 线程查询和控制；25 模块枚举、卸载和关联线程控制；26 令牌查询与编辑；27 令牌开关；28 PEB、环境／内存区域查询和进程亲和性；29 进程热键候选；30 驱动 R3 枚举与模块元数据；31 硬件设备枚举与详情；32 系统性能采样；33 物理磁盘活动采样；34 USB 拓扑；35 总线设备与资源；36 窗口枚举与管理；37 剪贴板格式与文本读取；38 窗口显示亲和性；39 窗口层级诊断；40 全局热键占用探测；41 ETW 限时采集与筛选；42 系统文件句柄占用；43 事件日志读取；44 Shell 右键菜单注册及启用／禁用；45 系统时间与 W32Time 配置；46 IOCTL 编码解析；47 内核对象命名空间；48 对象目录递归；49 内核符号链接；50 Device／Driver 对象注册；51 全局与会话命名对象；52 命名通信端点；53 R3 对象类型矩阵；54 命名管道枚举与打开验证；55 Atom 与注册剪贴板格式名称；56 安全 NtQuery 预设与导出清单；57 磁盘 PE Hook 基线读取与字节比较；58 CI／WDAC 公开证据；59 VBS／HVCI／SKCI 公开证据；60 Hyper-V／VMBus／HvSocket 公开证据；61 AppLocker／AppID 公开证据；62 BAM／ahcache／Amcache 摘要；63 Bugcheck／VMware 环境证据；64 窗口列表捕获保护适配；65 剪贴板清空与实时所有者；66 进程身份采样。详细语法见 [网络 R3 命令](cli/network.md)、[服务 R3 命令](cli/service.md)、[注册表 R3 命令](cli/registry.md)、[启动项 R3 命令](cli/startup.md)、[权限 R3 命令](cli/privilege.md)、[文件 R3 命令](cli/file.md)、[进程 R3 命令](cli/process.md)、[驱动 R3 命令](cli/driver.md)、[硬件 R3 命令](cli/hardware.md)、[窗口 R3 命令](cli/window.md)、[监控 R3 命令](cli/monitor.md)、[系统工具 R3 命令](cli/system.md)、[内核对象 R3 命令](cli/kernel.md)、[安全证据 R3 命令](cli/security.md)。
66 项对应关系与边界见 [迁移覆盖清单](cli/coverage.md)，可用 `tools/Test-KSwordCliR3Coverage.ps1` 核对全部帮助层级。
网络关闭的 API 状态与回读存在性分别输出；错误 317 不推导为目标消失，详见 [网络文档](cli/network.md)。
`network connections enum [--pid PID] [--protocol all|tcp4|tcp6|udp4|udp6] [--offset N] [--limit N] [--backend r3] [--json]` 支持显示偏移与下一页位置；不同调用是各自的网络快照。
`process memory regions page --pid PID [--creation-time FILETIME] [--start-address ADDRESS] [--limit N] [--json]` 以地址游标分页读取进程的已提交区域；正常页大小限制不代表采集失败。分页快照可能随进程映射变化，详见 [进程文档](cli/process.md)。
`process memory dump` 与 `process module dump` 支持 R3/R0 分块转储并报告来源、身份与完整性；`process thread stack query` 默认捕获受验证线程的用户调用栈，`--backend r0` 仅返回未验证的 KTHREAD 栈线索、不产生调用帧，详见 [进程文档](cli/process.md)。
`process thread layout query [--image PATH] [--profiles DIR] [--json]` 与 `process layout query [--image PATH] [--profiles DIR] [--json]` 按磁盘 PE/RSDS 精确身份读取 `_ETHREAD`／`_EPROCESS` PDB 布局元数据，不读取实时对象。默认使用系统 `ntoskrnl.exe` 和 CLI 同目录下的 `profiles/ark_dyndata_pack_v4.json.qz`；完整布局及版本索引均已内嵌 v4，不再依赖外置 TSV。`--profiles` 仍指定包含该文件的目录，详见 [进程文档](cli/process.md#线程与进程类型布局)。

`process layout sample --pid PID [--creation-time FILETIME] [--profiles DIR] [--json]` 和
`process thread layout sample --pid PID --tid TID [--creation-time FILETIME] [--thread-creation-time FILETIME] [--profiles DIR] [--json]`
通过只读 R0 `0x941` 获取精确内核身份限定的 EPROCESS/ETHREAD 对象体快照。JSON 明确
`source=live_object_body`、`live=true`、`atomic=false`，保留逐字节有效位和全部符号行。
覆盖率分母不删行，严格分子排除 union 解释并去重存储别名；只有现场身份通过且严格覆盖
超过一半才退出 `0`。此处不包含内核栈展开，详见 [实时字段采样](cli/process.md#线程与进程实时字段采样)。

`process thread stack dump --dump PATH --pid PID --tid TID [--creation-time FILETIME] [--thread-creation-time FILETIME] [--symbols PATH] [--limit N] [--json]` 通过本机 x64 Windows 调试工具从指定内核转储展开目标线程的内核栈。PID/TID 指转储内对象；输出不代表实时内核状态。

`process thread stack capture --pid PID --tid TID --creation-time FILETIME --thread-creation-time FILETIME [--limit N] [--timeout-ms N] [--method auto|saved|apc] [--backend r0] [--json]` 通过GUI/CLI共用客户端采集在线目标内核栈。默认 `auto` 首选保存上下文；只有新端点明确不支持才回退至旧APC诊断，不拼接两种来源。保存上下文确实展开到用户态机器帧边界才退出 `0`；部分帧退出 `6`，不支持退出 `5`。当前保存上下文只允许两份精确VM内核，其他版本和跨模块展开限制详见进程文档。
`thread r0` 与 `thread driver` 提供独立的驱动线程控制入口，详见 [R0 线程命令](cli/thread-r0.md)。
`handle close` 对同一目标提供 R3/R0 关闭及独立状态回执，详见 [句柄命令](cli/handle.md)。
`network policy` 提供按各自后端实现的 R0 托管策略与 R3 防火墙策略操作；`network qos` 提供 R3 QoS 操作，详见 [网络命令](cli/network.md)。
`network firewall rule` 提供单项详情与规则增改、启停和删除，按名称和指纹重验；详见 [网络命令](cli/network.md)。
`file metadata` 提供文件属性、时间、命名流、扩展属性和安全描述符的 R3 查询与操作，详见 [文件元数据命令](cli/file-metadata.md)。
`service config set`、`service recovery set`、`service delete` 提供服务配置及删除操作，详见 [服务命令](cli/service.md)。
`startup location query --id` 直接返回对应单项的详细字段，详见 [启动项命令](cli/startup.md)。
`startup enum` 的隐藏项行另有 `hiddenVerdict`／`hiddenVerdictDisplay`：读不了的计划任务为 `cannot-check`（无法检查），只有计划任务缓存 SD 被删且接口确认看不到才是 `hidden`（riskLevel 为 critical），判定表见 [启动项命令](cli/startup.md)。
`r0 traffic-start`、`r0 traffic-stop` 和事件记录读取的行为与清理语义见 [R0 事件命令](cli/r0-events.md)；PiDDB 单项详情与删除见 [PiDDB 命令](cli/piddb.md)。
`r0 kernel-modules` 和 `r0 process-modules` 提供驱动模块快照与进程映像映射视图，详情与来源边界见 [R0 模块命令](cli/r0-modules.md)；窗口热键与 Band 入口见 [窗口命令](cli/window.md)。
`r0 io-timer`、`r0 platform-edit`、`r0 debug-output-control`、`r0 research-topic`、`r0 token-privilege` 和 `r0 process-protect` 控制及查询说明见 [R0 底层命令](../KswordCLI/R0LowlevelCommands.md)。
`file irp submit` 提交文件 IRP，参数和状态见 [文件 IRP 命令](cli/file-irp.md)；`pfn` 提供物理页查询，详见 [PFN 命令](cli/pfn.md)。
虚拟位置与应用控制操作分别见 [虚拟位置命令](cli/location.md) 和 [应用控制命令](cli/application-control.md)；Shadow SSDT 基线和恢复见 [Shadow SSDT 命令](cli/shadow-ssdt.md)。
`debugger session --pid PID --creation-time FILETIME --confirm [--backend r3|r0] --json` 启动逐行交互会话。输入 `wait`、`continue`、`threads`、`context`、`read`、`write`、`break` 或 `detach`；完整参数见 `help debugger session`。仅支持原生 x64 目标和按线程设置的硬件执行断点，不支持 HVM 或软件断点。
`system health [--json]` 只读汇总驱动服务、能力、动态数据和跨视图字段证据；各查询独立报告状态与限制，详见 [系统工具文档](cli/system.md)。
`system time speed` 提供 R0 时间倍率查询、设置与恢复，`system time resync` 使用 R3 时间服务重同步，详见 [时间控制命令](cli/system-time-control.md)。
新增纯 R3 命令默认使用 R3，支持显式 `--backend r3`，不自动切换 R0；既有命令的默认后端和输出保持兼容。

默认输出可读 UTF-8 文本，`--json` 在 stdout 输出一个 JSON 文档：`schemaVersion`（1）、`command`、
`backend`、`status`（success/partial/unsupported/failed）、`data`、`diagnostics`。
参数错误仍返回 1 并提供语法；已识别的 R3 命令在 JSON 模式下同时输出结构化失败。

R3 文件创建可使用 `file create --path PATH [--text TEXT | --hex HEX | --data-file PATH] --confirm` 或 `file directory create --path PATH --confirm` 指定最终名称；原有 `--directory` 自动命名仍可用。R3 注册表 `--type` 支持 `REG_SZ`、`REG_DWORD` 等名称，详见 [文件](cli/file.md)与[注册表](cli/registry.md)命令。
`file signature query` 分别检查嵌入式签名和已安装驱动子系统目录的 SHA256/SHA1 目录签名；来源、验证状态、搜索边界和错误各自输出，详见 [文件命令](cli/file.md)。
`file pe query --path PATH --json` 的 `exportSymbols` 覆盖非零 EAT 槽，包括仅序号导出、多个名称和转发目标；损坏或超过 4096 槽／名称上限时标记 partial，详见 [文件命令](cli/file.md)。

既有 R0 `registry` 命令的 `--key` 使用原生路径，例如 `\Registry\Machine\SOFTWARE`；当前用户配置单元使用 `\Registry\User\<调用者 SID>\...`，可用同一调用者的 `whoami /user` 获取 SID。R3 命令支持 `HKLM`、`HKCU` 等简称；R0 的 `set-value --type` 仍使用数字类型和原始 `--data-file`。
地址和句柄为十六进制字符串，大于安全整数范围的计数为十进制字符串。部分完成返回 6。

## API Monitor 注入监控

`monitor api capture --pid PID --confirm [--duration-ms N] [--json]` 已接入主程序同源的 API Monitor Agent、位数选择、原生注入、会话租约、子进程注入 broker 和覆盖快照协议，默认使用 R3 注入，无需加载 R0 驱动。可显式使用 `--r0-inject 1` 选择现有 R0 注入后端；开启自动子进程时子进程同样使用 R0 注入，失败不会自动回退 R3。目标创建时间在驱动调用前后校验，但现有 PID 协议仍有查找前复用窗口。`injectionBackendRequested` 记录选择，常驻 Agent 复用时不再次注入。默认从 CLI 同目录选择 `APIMonitor_x64.dll`／`APIMonitor_x86.dll`；限时采集结束或 Ctrl+C 后写停止标记，并等待 Hook 移除和管道排空。DLL 保持常驻，可对同一目标再次采集。

API 过滤配置管理沿用 Qt 的 `config/winapi-filter.cfg` v1/v2：`monitor api filter query|validate [--path PATH]` 读取／校验，`monitor api filter import --input PATH [--path PATH]` 校验后导入，`monitor api filter export --output PATH [--path PATH]` 校验后导出。省略 `--path` 使用 CLI 同目录的配置；导入导出保留原文件格式与允许例外，失败不替换目标文件。`query` 返回 `configuration` 原对象；这些命令均支持 `--json`。配置管理不自动启动采集，运行时显式用 `--filter-file PATH` 选择文件。

`analyze api-evidence import --filter-file PATH` 对从已结束 JSONL 中选取的线索应用同一 API 前置规则，原文件与 `sourceRows` 总数保持原义。Qt 行为分析的实时管道默认读取主程序同目录中已存在的 `config/winapi-filter.cfg`；选择配套网络来源时读取已存在的 `config/wireshark.cfg`。缺文件不筛选，也不自动创建配置；配置无效时在创建采样／启动目标之前明确失败。规则在启动时冻结，同次采集不热重载。JSONL 文件跟随完整保存来源原包与连续行号，前置规则仅排除本次派生规则结果，`preFilteredRows` 与 `preFilterMode=derived-only-preserve-source` 单独说明范围，不冒充生产方没有采到该调用；控制、覆盖和原始写入回执仍保留。

`analyze api-evidence capture|attach|launch --filter-file PATH` 在创建采样／启动目标前冻结同一 API 配置，使用 `pre` 规则拒收普通原包入档，根与自动接管目标使用同一规则；控制、覆盖和原生接管责任保持原路径。`analyze api-evidence replay --filter-file PATH` 仅应用 `post` 隐藏规则，仍完整核验原段，不删除归档，也不重新应用 `pre`。模块允许例外只覆盖模块拒收，不能覆盖明确函数拒收。普通 `monitor api capture --filter-file PATH` 继续在自身采集与输出阶段分别应用前／后置规则。

`analyze api-evidence capture|attach|launch --options-file PATH` 显式读取原 `[monitor]` INI 格式，仅导入 `enable_raw_fallback`、`raw_use_default_denylist`、`raw_modules`、`raw_denylist` 四项 Raw 观察配置及 `capture_call_stack` 一项调用栈观察布尔配置。行为分析CLI缺键默认使用专用强类型Hook，关闭全导出Raw兜底和调用栈，智能筛选仍配置为开启；需要泛导出采集时在INI中显式设置 `enable_raw_fallback=1`。本默认不覆盖GUI已有的明确选择或普通API Monitor默认；规则延后求值与批次说明见采集成本调整。`capture_call_stack` 仅接受 `0`（false）或 `1`（true），不接受文字 `true/false`。模块使用共享默认、额外黑名单为空；显式 `raw_use_default_denylist=0`、自定义模块／黑名单及空列表均保留。根请求实际发布该冻结值，Handoff 的全部递归 Agent 继承同一副本，归档 `rawCapture.requestedIniOptions` 同源记录实际发布的五键；该配置声明不冒充已采到栈或调用点快照，智能筛选范围仍仅适用于 Raw。其它 INI 业务选项不导入，缺失文件或非法观察选项值在采样前拒绝；不会自动读取 PID 会话 INI。四项 Raw 值不设固定字符数门槛，合作／附加／PE／PowerShell、普通 API Monitor CLI 和 Agent 读侧共用原 INI 的动态完整读取；仅接受带 BOM 的 UTF-16LE 或系统 ANSI。只从首个 `[monitor]` 分组提取四个 Raw 键及 `capture_call_stack`，同名键以首次出现为准，保留成对引号与外部空白处理的原义。文件读取和发布按平台字段分块，不截断为 4096／16384 字符或把总字节数收窄为 DWORD；分配失败、真实容器容量耗尽、解码／读写失败明确拒绝，不回退默认成功。缺键仍由原入口补默认，显式空列表和 `0` 保留；换行／NUL 与五键白名单校验保持。

Qt 行为分析复用 MonitorDock 原 Raw 开关、智能筛选复选框及模块／额外黑名单编辑器。四项草稿由原控件信号保存到应用本地设置目录的 `api-monitor-view.ini` 的 `raw_capture` 分组，首次默认开启 Raw 与智能筛选；创建采集 owner 时在 GUI 线程优先冻结活控件，WinAPI 页尚未创建时读取同一持久设置。后台只使用冻结值，合作、附加、PE、PowerShell 与全部递归 Agent 一致继承；后续编辑不热改本轮请求，取消启动不回滚独立的 MonitorDock 草稿，也不读取 PID 会话 INI。

流量配置管理复用 Qt `config/wireshark.cfg` 与共享组编译器：`analyze network-filter query|validate [--path PATH]`、`analyze network-filter import --input PATH [--path PATH]`、`analyze network-filter export --output PATH [--path PATH]`。默认位置为 CLI 同目录 `config/wireshark.cfg`；组间 OR、组内不同字段 AND、同字段多个条件 OR，空组／禁用组不参与匹配，全部为空或禁用则不限制。保留进程 PID／名称、IPv4／IPv6 地址、端口和包长原数组，不生成自由表达式或另一格式。

`analyze network-traffic --filter-file PATH` 在本次归档前拒收不匹配包，`preFilteredPackets` 独立报告规则拒收；`analyze network-read --filter-file PATH` 仅隐藏返回行并保留原档，local／remote 按归档方向还原。API 三个实时入口可以同时使用 `--network-traffic raw-socket|existing-wfp --network-filter-file PATH`，把相同流量规则冻结到原采样网络来源，自动接管目标同样适用；未选择网络来源时不接受网络配置选项。流量筛选不修改系统策略，不执行断网／恢复网络，也不改变既有来源可见性及弱 PID 归属。

通过 `--call-stack 0|1` 或 `--options-file` 导入 `[monitor]` 节中的 `capture_call_stack=1` 可选采集强类型调用栈；事件 JSON 的 `callStackAvailable` 与 `callStack` 分别表示是否采到和最多 8 个地址。该栈可能包含监控内部帧，Raw 调用或详情空间不足时可能缺失；命令行选项优先于 INI。

可用 `--filter-file PATH` 导入界面的前后置筛选配置；`--pre-exclude-modules`、`--pre-exclude-apis`、`--post-exclude-modules`、`--post-exclude-apis` 按分号分隔的模块或 `模块!函数` 身份追加排除，优先于导入配置中的允许例外。前置在接收后入缓冲前拒收，后置只隐藏已保留结果；控制和覆盖事件不受影响。模块名不区分大小写，无路径且无扩展名时按 `.dll` 匹配；函数名区分大小写。`--timeline 1` 输出最多 2048 个自适应时间桶，计入前置保留的普通调用（含后置隐藏和缓冲淘汰），不包含丢失或前置拒收事件；详见 [监控命令](cli/monitor.md)。

`monitor etw capture --decode 1` 可按 TDH 读取有界的顶层载荷与原始前缀；`--target-pid` 只匹配明确载荷目标字段，未知目标单独计数，不把事件头 PID 当作目标。解码不完整和事件丢失会返回部分结果；边界和性能说明见 [监控命令](cli/monitor.md)。默认订阅 shared 目录中全部已有 Provider；实际启用失败逐项返回，不代表系统所有 Provider。`--filter-config FILE` 读取原 Qt／Light ETW v1/v2 JSON，前置规则在回调前应用，后置规则只筛选输出（`postFilteredCount` 独立计数）；`--export-filter-config FILE` 按原 v2 格式导出当前规则，目的文件须与输入不同。这两个参数只传递规则，不更改文件格式或从配置文件推断 Provider 订阅范围。

事件中的 `rawAbi` 列出实际采集的 Raw 寄存器和栈槽，不推断参数类型。`--signatures 1` 读取同目录的项目声明文件，只有文件 SHA-256 与 Agent 事件定义哈希一致时才附加声明，并标识项目、SDK 已核对或未核验参考来源；不读取目标指针。

支持 `--agent PATH`、`--duration-ms 100..120000`（1000，从 HooksInstalled 后计时）、`--limit 1..100000`（5000，保留最近事件）、`--categories file,registry,network,process,loader,clipboard,memory,thread,service,security,crypto,com,window,gui`（逗号分隔；gui 默认关闭，包含 GDI、绘图及 DC 调用；窗口生命周期、消息和菜单属于 window）、`--raw 0|1`、`--raw-modules LIST`、`--raw-exclude LIST`、`--raw-default-denylist 0|1`、`--auto-children 0|1`、`--r0-inject 0|1`、`--options-file PATH`、`--startup-timeout-ms 1000..120000`（30000）和 `--stop-timeout-ms 1000..120000`（15000）。Raw 列表以分号分隔，`--raw-modules`／`--raw-exclude` 及同名 INI Raw 值无固定长度门槛；四项 Raw 的文件编码、动态读取和明确失败规则同上，其它业务选项保持原边界。INI 仅导入 `[monitor]` 业务选项，包含主程序 Fake Success／剪贴板规则，拒绝跨行选项，不导入控制端路径、SID、会话或 broker 身份；显式命令行选项覆盖 INI。支持 `--backend r3` 和 `--json`，x64 CLI 为监控宿主。

采集事件的 `returnValueAvailable`、`durationAvailable` 分别表示是否实际采到返回位模式和调用耗时；对应的 `returnValue` 是十六进制字符串、`duration100ns` 是以 100 纳秒为单位的十进制字符串，缺失时为 `null`。旧 Agent 和 Raw 入口不会推断未采集值。详见 [monitor 命令](cli/monitor.md)。

输出事件、异步 operationId、每个 PID 的完整覆盖快照、Hook 安装／移除、Agent 丢包、输出缓冲截断、进程创建身份及清理结果。Raw 的未知返回值为 null。完整无损采集返回 0；部分 Hook、丢包、截断、取消、提前退出或未确认停止返回 6；启动失败 3，参数错误 1，非 x64 宿主 5。仅加载 DLL 不算监控成功，只有 HooksInstalled 才开始计时；只有 HooksRemoved／原目标退出才确认停止。停止标记保留，以防迟到的加载线程重启旧会话。详见 [监控命令](cli/monitor.md)。

`processes.finalCoverageRevision` 声明停止时应收齐的最终覆盖修订；管道正常 EOF 不再误报错误233，缺失最终快照或半包仍标记过期／错误。安装中取消会停止后续 Hook 准备并执行移除。高覆盖量的安装／移除采用批处理，仍逐入口检查真实字节和暂停期间的线程指令指针。

## 原始 IOCTL 调用

`system ioctl call --code N [--input-hex HEX | --input-file PATH] [--output-bytes N] --confirm [--allow-unregistered] [--json]` 通过现有 `ArkDriverClient` 向固定 KSword 控制设备发送一次原始请求。默认先查询驱动 IOCTL 注册表并拒绝未登记的控制码；`--allow-unregistered` 仅用于明确受信的兼容性探测。输入／输出各上限 1 MiB；输出默认 4096 字节，原始内容采用十六进制回执，只保留实际返回长度。所有调用都必须确认，不自动加载驱动、提权或重试。编码及缓冲区 ABI 由配套共享协议定义；传输成功不代替响应中的业务状态。详见 [系统工具命令](cli/system.md)。内置帮助入口为 `help system ioctl call`。

## 参数约定

`r0` 和 Callback Monitor 的 `nt_status=n/a` 表示传输失败且没有返回 NTSTATUS；它不代表内核执行成功。响应解析器取得的实际非零 NTSTATUS 仍按十六进制显示。

IOCTL 失败的 `error:` 原因和其后的 `unsupported / unavailable:` 审计结论统一写入 stderr，保证合并重定向时先原因、后结论；成功数据继续写入 stdout。

退出码沿用既有约定：`0` 成功，`1` 用法/参数错误，`2` 设备打开失败，`3` I/O 调用或响应中的操作失败（包括等待超时），`4` 响应格式错误，`5` 不支持或证据不可用，`6` 部分结果或完整动作尚未确认。即使 DeviceIoControl 成功，响应中的失败 NTSTATUS 也会返回非零退出码；输出保留原始状态。未支持的 IOCTL 传输错误（Win32 1/50/120/127）和响应中的不支持状态返回 `5`。`file hex query`、`driver modules enum` 和 `process module enum` 的 `complete` 表示请求的采集证据完整，`displayTruncated` 表示有意限制的显示内容；仅显示受限返回 0，采集缺失仍返回 6。其他命令的限制与退出码见各自 help，不能假定已全部统一。

若所有只读命令连同 `capability query-driver-capabilities` 都返回 `win32=50`，不能仅凭 IOCTL 名称判断驱动缺少实现。请运行 `preflight query` 和 `r0 ioctl-registry`，核对 `sc qc KswordARK` 的实际加载路径及配套版本。2026-10-01 的旧驱动会在 OS build 高于 26100 时拦截包括能力查询在内的请求；该上限已于 2026-10-03 移除，仍须使用匹配的内核 profile。

- 数值参数支持十进制或 `0x` 前缀十六进制。
- 缺少必填参数会指出参数名，例如 `missing option --pid`；有参数但无值会显示 `missing value for option --pid`。参数错误同时显示该命令的语法及内置 help 的参数说明。
- 未知选项在发送请求前报 `unknown option --name`；`driver detail` 使用 `--driver`，不接受 `--name`。允许的选项与该命令的 help 语法一致。
- `--flags 0xN` 是按位标志；具体含义以 `shared/driver/` 中对应协议头为准。
- `--limit N` 通常限制 CLI 显示行数；`--max-*` 通常控制查询预算。各命令的限制与退出码以对应 help 为准。
- `--hex`/`--*-hex` 接收十六进制字节串；`--data-file`/`--*-file` 从文件读取原始字节；同一 payload 的 hex 和 file 形式互斥。
- `--hexdump` 会把返回字节按十六进制展开打印。

## 命令族总览

| 命令族 | 用途 |
| --- | --- |
| `log` | Read bounded frames from the KswordARK log device. |
| `process` | Inspect and control process visibility, PPL, DKOM, and cross-view state. |
| `memory` | Query, read, write, translate, and audit virtual/physical memory. |
| `file` | Inspect files, filters, storage evidence, and file-monitor runtime state. |
| `kernel` | Inspect SSDT, hooks, driver objects, CPU, physical layout, CID, and IPC state. |
| `security` | Query public R3 security configuration and availability evidence. |
| `system` | Read bounded R3 system tools and configuration evidence. |
| `callback` | Manage callback rules, pending decisions, callback inventory, and bypass PIDs. |
| `dyn` | Query or apply dynamic kernel symbol/profile data. |
| `thread` | Enumerate threads and compare R0/R3 thread evidence. |
| `handle` | Enumerate process handles and inspect object metadata. |
| `driver` | Driver integrity, device stack, and optional global evidence aliases. |
| `hardware` | Device, input, USB, and PnP stack audit views. |
| `hwid` | HWID Dispatch query and guarded control operations. |
| `window` | Win32k、GUI、GPU 审计及 R3 窗口／剪贴板查询与管理。 |
| `clipboard` | `window clipboard` 的 R3 格式／文本读取别名。 |
| `misc` | Security, CI/VBS, Hyper-V, AppLocker/BAM, and driver trust posture. |
| `alpc` | ALPC port diagnostics for a process handle. |
| `section` | Process and file section mapping diagnostics. |
| `trust` | Image trust and signing diagnostics. |
| `safety` | Safety policy query and update controls. |
| `preflight` | Release-readiness and driver capability preflight checks. |
| `registry` | Registry read, enumeration, and mutation helpers. |
| `redirect` | File/registry redirect rules and runtime status. |
| `network` | Network rules, endpoints, WFP/NDIS evidence, and R3 fallbacks. |
| `keyboard` | Keyboard hotkey and hook inventory. |
| `mutation` | Prepare, commit, rollback, and audit bounded mutation transactions. |
| `analyze` | 管理 BehaviorAnalysis 项目，进行限时 R3 ETW 采集或只读内存采样。 |
| `capability` | Unified driver feature capability query. |
| `wsl` | WSL silo and Linux PID/TID diagnostics. |
| `ddma` | 磁盘 DMA 能力探测、拒绝路径自检与物理内存读取。读取过程会临时写入指定暂存扇区。 |
| `r0` | 复用桌面端的 R0 取证查询、证据读取与剪贴板规则控制。 |

## 具体命令语法

### `analyze`

| 命令 | 语法 | 用途 |
| --- | --- | --- |
| `analyze capabilities` | `KswordCLI.exe analyze capabilities [--json] [--backend offline\|r3]` | 查询所选控制器的方法和限制。`--json` 的 `data` 字段为能力对象。 |
| `analyze session` | `KswordCLI.exe analyze session [--input REPL_OR_JSONL] [--output TEXT_OR_JSONL] [--backend offline\|r3]` | 在同一个 CLI 进程内连续收发请求。默认使用 `--input repl --output text --backend offline`。 |
| `analyze memory watch` | `KswordCLI.exe analyze memory watch --pid PID --creation-time FILETIME --address ADDRESS --size BYTES [--samples N] [--interval-ms N] [--backend r3] [--json]` | 对明确内存范围读取有限快照，报告相邻快照的差异区间和读取时段。 |
| `analyze memory track` | `KswordCLI.exe analyze memory track --pid PID --creation-time FILETIME --address ADDRESS --size BYTES --confirm [--samples N] [--interval-ms N] [--observe-threads] [--backend r3] [--json]` | 对明确授权的自有进程逐页追踪映射及内容变化，可选附加只读线程观察。 |
| `analyze memory stream` | `KswordCLI.exe analyze memory stream --pid PID --creation-time FILETIME --address ADDRESS --size BYTES --confirm [--interval-ms N] [--observe-threads] [--output text 或 jsonl] [--backend r3]` | 持续逐轮跟踪明确授权的自有进程，可选附加只读线程观察，接受 `stop`。 |
| `analyze memory snapshot` | `KswordCLI.exe analyze memory snapshot --project PATH [--sample UUID] --pid PID --creation-filetime N --base ADDR --bytes N --confirm [--backend r0\|r3] [--title TEXT] [--json]` | 对选中范围执行单轮真实字节采样，在项目采样的独立 `raw-memory/N` 归档成功页、失败页及收尾；同采样累计段数无固定门槛，追加前核对真实目录连续性及全部已有前链。 R3 is the default; R0 uses the existing verified-identity driver reader without loading a driver or falling back. Both retain a same-user query handle, verify mappings and share raw-memory read/export; plan.readBackend records the actual reader. |
| `analyze memory read` | `KswordCLI.exe analyze memory read --project PATH --sample UUID --ordinal N [--base ADDR --bytes N] [--json]` | 段号为正uint64、无固定段数门槛；核对内存段链、页字节散列和收尾，显示实际坐标、有效长度、采样时钟及缺口，可显式选择内容分析子范围。 |
| `analyze memory export` | `KswordCLI.exe analyze memory export --project PATH --sample UUID --ordinal N --out PATH [--base ADDR --bytes N] [--json]` | 段号为正uint64、无固定段数门槛；导出已核验内存档的全部范围或完整子范围，缺口、坏段和已有输出文件均拒绝。 |
| `analyze file list` | `KswordCLI.exe analyze file list --project PATH --sample UUID [--json]` | 顺序核验独立 `raw-file` 与检查点，列出成功落地观察、已采文件名/大小、源物理坐标及读取完整性；旧采样无文件证据时返回空列表。 |
| `analyze file detail` | `KswordCLI.exe analyze file detail --project PATH --sample UUID --ordinal N [--json]` | 读取文件证据的路径、volume/fileID、采样开始/结束时刻、进程/线程身份可用性、SHA-256和缺口；不重新读取当前同名文件。 |
| `analyze file export` | `KswordCLI.exe analyze file export --project PATH --sample UUID --ordinal N --out ABSOLUTE_PATH [--xor-password ksword] [--json]` | 仅导出已完整采集且可核验的归档字节；可按ASCII `ksword`循环字节XOR后导出，原档不变。输出在同目录暂存、刷盘及摘要核验后原子发布，拒绝已有目标。 |
| `analyze breakpoint session` | `KswordCLI.exe analyze breakpoint session (--exe PATH [--module PATH] (--export NAME 或 --rva RVA) 或 --pid PID --creation-filetime N --address ADDR [--range-bytes N [--image-write-pages]]) --confirm --disposition resume-detach [--input repl\|jsonl] [--condition EXPR] [--project PATH [--sample UUID]] [--watch-write-bytes N [--watch-pointer-export] 或 --execute-pointer-export 或 --cooperative-pair]` | 控制本 CLI 启动的自有 AMD64 子进程，或显式附加已有强实例。默认地址用于私有内存；`--image-write-pages` 改为映像页写前控制，与私有NX执行互斥。执行和映像页写事实分别显式保存。 |
| `analyze execution read` | `KswordCLI.exe analyze execution read --project PATH --sample UUID [--ordinal N] [--current-stack-rules] [--json]` | 从第 1 段依次核验至指定 `raw-native` 段，返回执行、映像页写、逐异常或继续回执的原始历史文档、SHA-256 和归档端点；段号默认 1，须为正 uint64，无固定总段数门槛。 |
| `analyze execution history` | `KswordCLI.exe analyze execution history --project PATH --sample UUID [--after N --limit N] [--current-stack-rules] [--json]` | 不依赖 API 流列出原生历史摘要；从首段核验至请求页、只保留本页正文，无固定总段数门槛；`after` 为已消费的uint64段号、默认0，`limit` 默认32、最多128。返回原坐标、散列、原文类型及 `nextAfter/hasMore/totalRecords/verifiedRecords`；成功时 `historyLimited=false/firstUnreadOrdinal=0`。完整文档使用 `execution read`。 |
| `analyze execution store-history` | `KswordCLI.exe analyze execution store-history --project PATH --sample UUID [--json]` | 一次原strict全链读取，输出全部有序store分析、原native正文、物理坐标、完整operand字节与实际RPM窗；不受history页或512条显示窗口限制，不访问目标。 |
| `analyze execution draft` | `KswordCLI.exe analyze execution draft --project PATH --sample UUID [--ordinal N] [--range] [--sites-only] [--json]` | 从已核验v3/v4/v5执行历史准备新站点；`--ordinal`为正uint64、无固定段数门槛；默认实际指令单地址，`--range`选择原已纳入且包含该指令的NX范围。`--sites-only --json`输出原`--sites`接受的`{schemaVersion:1,sites:[...]}`，不附加目标。 |
| `analyze execution correlate` | `KswordCLI.exe analyze execution correlate --project PATH --sample UUID --api-ordinal N --native-ordinal N [--after N --limit N] [--json]` | 核验 API 图页与原生段链，按目标进程、线程代次及实际写入半开范围输出一致性候选；APC 另要求实际指令起点等于请求例程入口。API 段号保留当前图读取器的128段能力限制；原生段号为正uint64，无固定总段数门槛；分页默认100、最多4096行。 |
| `analyze execution memory` | `KswordCLI.exe analyze execution memory --project PATH --sample UUID --native-ordinal N --memory-ordinal N [--bytes N] [--json]` | 分别核验原生执行与内存段链，匹配同一历史停点后，取执行指令起点处已归档的字节。两个段号均为正uint64，无固定总段数门槛；字节数默认1、范围1..15。 |
| `analyze execution image-content` | `KswordCLI.exe analyze execution image-content --project PATH --sample UUID --baseline-native-ordinal N --baseline-memory-ordinal N --changed-native-ordinal N --changed-memory-ordinal N --entry-native-ordinal N [--json]` | 两份原 held 映像快照的实际差异与随后原入口读取比较；保留完整来源、读取窗口、loader 原事件和交集覆盖。只读历史，不授连续写前、内容版本或恶意结论。 |
| `analyze execution map` | `KswordCLI.exe analyze execution map --project PATH --sample UUID --api-ordinal N --native-ordinal N [--after N --limit N] [--json]` | 核验 API 与原生两路链，按目标 PID＋创建 FILETIME 及实际映射半开范围输出指令一致性候选，不要求写入。API段保留当前图读取器128段能力限制；原生段为正uint64，无固定总段数门槛；分页默认100、最多4096条API观察。 |
| `analyze execution entry` | `KswordCLI.exe analyze execution entry --project PATH --sample UUID --api-ordinal N --native-ordinal N [--after N --limit N] [--json]` | 无需前置写入，核对线程创建／APC／AMD64上下文／恢复线程／AACR1（kind5）／AACB1（kind6）观察与独立原生事件的精确进程、线程创建代次和入口地址；原生段为正uint64、无固定总段数门槛；API当前128段能力及分页与map一致，不提供活控制。 |
| `analyze process-group session` | `KswordCLI.exe analyze process-group session --targets PID:CREATION,PID:CREATION --confirm --disposition resume-detach [--input repl\|jsonl] [--project PATH [--sample UUID]]` | 配置一个或多个明确授权的 AMD64 进程实例，无固定成员额度，按全集或明确子集控制；可绑定项目，显式读取并保存已显示的内存快照。 |
| `analyze api-evidence import` | `KswordCLI.exe analyze api-evidence import --archive EVENTS_JSONL --project PATH --title TITLE [--json]` | 从已关闭的 WinAPI 原始归档筛选线索，写入已存在项目的新采样。 |
| `analyze api-evidence capture` | `KswordCLI.exe analyze api-evidence capture --project PATH --title TITLE --pid PID --creation-filetime VALUE --confirm [--auto-transfer] [--transfer-control PATH] [--target-control FILE] [--network-traffic raw-socket\|existing-wfp] [--agent-etw 0\|1] [--etw-filter-file FILE] [--duration-ms MS] [--options-file PATH] [--startup-progress 1] [--capture-progress 1] [--json]` | 从自有合作目标进程中已经装载的产品 Agent 采集普通 WinAPI 原包，分段写入已存在项目的新采样。 |
| `analyze api-evidence attach` | `KswordCLI.exe analyze api-evidence attach --project PATH --title TITLE --confirm [--pid PID --creation-filetime VALUE] [--target-kind process\|thread\|shellcode] [--tid TID --thread-creation-filetime N] [--address ADDR] [--shellcode-file FILE] [--whole-process] [--hold-at-start] [--auto-transfer] [--transfer-control PATH] [--target-control FILE] [--network-traffic raw-socket\|existing-wfp] [--agent-etw 0\|1] [--etw-filter-file FILE] [--duration-ms MS] [--options-file PATH] [--startup-progress 1] [--capture-progress 1] [--json]` | 精确进程附加、已有线程或用户 shellcode 起点；同一采样归档，只支持 R3。 |
| `analyze api-evidence launch` | `KswordCLI.exe analyze api-evidence launch --project PATH --title TITLE [--exe PATH \| --powershell-command TEXT] [--arguments TEXT] [--administrator] [--explorer-parent] [--hold-at-start] --confirm [--rva RVA] [--auto-transfer] [--transfer-control PATH] [--target-control FILE] [--network-traffic raw-socket\|existing-wfp] [--agent-etw 0\|1] [--etw-filter-file FILE] [--duration-ms MS] [--options-file PATH] [--startup-progress 1] [--capture-progress 1] [--json]` | 普通 AMD64 EXE 或系统 PowerShell 自动挂起创建、入口断点交接，真实 Agent Ready 后按选项释放或保持本次主线程挂起并采集。 |
| `analyze api-evidence add-target` | `KswordCLI.exe analyze api-evidence add-target [--target-control FILE \| --transfer-control FILE] --sample UUID --request-id N --target-kind process\|thread\|shellcode\|image\|powershell --confirm [--pid PID --creation-filetime N] [--tid TID --thread-creation-filetime N] [--address ADDR] [--shellcode-file FILE] [--whole-process] [--exe PATH] [--powershell-command TEXT] [--arguments TEXT] [--administrator] [--explorer-parent] [--rva RVA] [--hold-at-start] [--json]` | 向运行中原采样发布显式追加目标；现场纳入由原 worker 的 SubmitTarget 完成。 |
| `analyze api-evidence release-target` | `KswordCLI.exe analyze api-evidence release-target [--target-control FILE \| --transfer-control FILE] --sample UUID --request-id N --confirm [--json]` | 请求原 worker 明确放行已 Ready 且 heldForUser 的自有目标。 |
| `analyze api-evidence replay` | `KswordCLI.exe analyze api-evidence replay --project PATH --sample UUID [--after SEQUENCE] [--limit N] [--packet 1] [--coverage 1] [--json]` | 重开采样并核对原始段与收尾记录。按原始序号分页并可选返回原包。 |
| `analyze api-rule-catalog` | `KswordCLI.exe analyze api-rule-catalog [--rules PATH] [--json]` | 只读校验并列出指定 JSON 或正式 `profiles/behavior_analysis_api_rules.json` 中的 API 行为预置、条件、字段及证据口径，给出实际解析原字节的 `sourceSha256`。 |
| `analyze condition-fields` | `KswordCLI.exe analyze condition-fields [--context stop\|api] [--json]` | 列出三端共用条件变量、规范字段、声明类型、当前来源的可绑定性和定义；默认 `stop`，不读取目标或采样。 |
| `analyze replay-api-rules` | `KswordCLI.exe analyze replay-api-rules --project PATH --sample UUID [--profile grouped\|by-category] [--rows clues\|calls] [--offset N] [--limit N] [--json]` | 对指定项目和采样的已核验 API 线索应用外置规则文件中的预置，返回规则 ID 和原包坐标；`sourceSha256` 为当前规则字节摘要，`recordedSourceSha256` 为采集计划摘要，`matchesRecordedRules` 表明两者是否一致，旧档没有记录摘要时为 `null`。规则配置或求值失败时仍返回已核验 `coverage` 与可知的当前/采集规则身份，不发布部分匹配结果；当前规则加载失败时当前 preset/SHA 与比较结果为 `null`，诊断在 `configError` 和 `error` 中保留。 |
| `analyze network-capture` | `KswordCLI.exe analyze network-capture --project PATH --pid PID --create-time FILETIME --duration-ms MS --authorize-loopback yes [--json]` | 采集一个授权进程的回环网络元数据，写入项目的新采样并回查记录坐标。 |
| `analyze network-traffic` | `KswordCLI.exe analyze network-traffic --project PATH --sample UUID --pid PID --create-time FILETIME --duration-ms MS --source raw-socket\|existing-wfp --json` | 复用现有流量监控后端，将真实报文字节追加到原采样的 `raw-network`。 |
| `analyze network-read` | `KswordCLI.exe analyze network-read --project PATH --sample UUID --ordinal N [--record-sequence N] --json` | 核验网络检查点与原段；默认逐条预览64字节，指定记录时返回实际保留的完整正文。 |
| `analyze network-export` | `KswordCLI.exe analyze network-export --project PATH --sample UUID --ordinal N --record-sequence N --format pcap\|jsonl --output PATH --json` | 导出精确历史记录全部保留字节；核验整段后保存新文件并返回摘要。PCAP采用DLT_RAW且要求真实IP字节及可换算的FILETIME；JSONL保留原时钟、归属、捕获状态、损失和归档坐标。拒绝覆盖已有文件，不读取活PID或补齐缺失字节。 |
| `analyze network-summary` | `KswordCLI.exe analyze network-summary --project PATH --sample UUID [--offset N] [--limit N] --json` | 把采样里的全部网络报文归并成会话，给出进程、端点、双向字节、连接结果、HTTP 请求与响应、TLS 服务器名与 JA3/JA4、DNS 应答，并用当前规则库求值。逐段核验，遇到损坏的段停止并返回退出码 `6`，前面已核验的内容仍然返回。`--limit` 默认 200，范围 1–20000。 |
| `analyze network-pcap` | `KswordCLI.exe analyze network-pcap --project PATH --sample UUID --output PATH [--format pcapng\|pcap] --json` | 把采样里的全部 IP 报文导出成一个抓包文件，可以用 Wireshark 打开。默认 `pcapng`，时间精度为 100 纳秒，每个报文带方向和所属进程的注释；`pcap` 为经典格式，时间精度为微秒。不覆盖已有文件，没有可导出的报文时不创建文件并返回退出码 `6`。截断的报文保留原长度，不补数据。 |
| `analyze file summary` | `KswordCLI.exe analyze file summary --project PATH --sample UUID --json` | 列出采样里的落地文件，同一进程多次写同一路径合并成一项，取最后一份完整内容，`versions` 为保存过的份数。每项给出 MD5、SHA-1、SHA-256、类型、熵与 PE 静态信息。内容只取自归档，超过 128 MiB 的文件只保留归档时的 SHA-256 并报告 `skipped=too-large`。 |
| `analyze file static` | `KswordCLI.exe analyze file static --path PATH --json` | 对磁盘上的一个文件做静态分析：三种哈希、按内容识别的类型、熵，以及 PE 的架构、节表、导入表哈希、能力与结构异常。不运行文件，不联网。 |
| `analyze screenshot list` | `KswordCLI.exe analyze screenshot list --project PATH --sample UUID --json` | 列出采集期间保存的窗口截图：时间、进程、窗口标题、尺寸和 SHA-256。只有采集时加了 `--screenshots 1` 才有。 |
| `analyze screenshot export` | `KswordCLI.exe analyze screenshot export --project PATH --sample UUID --ordinal N --output PATH --json` | 核对摘要后把一张截图存成 PNG 文件，不覆盖已有文件。 |

入口帮助可用 `KswordCLI.exe help analyze`、`KswordCLI.exe help analyze session` 或 `KswordCLI.exe analyze session --help`。两个后端均支持协议协商、项目读写、采样描述和 Stored 归档段检查。`--backend r3` 另提供持续或显式限时的被动 ETW 采样。调用方进程监视状态为 `not-monitored`。

`api-evidence import` 接受主程序「监控 → WinAPI」生成的 `events.jsonl`，输入上限 32 MiB。导入从 `packetBase64` 重新判定五类线索：内存写、线程创建、APC 排队、线程上下文和节映射。原始行号与 Stored 记录序号分别保存。文件完整、线索非空时创建新采样。源文件损坏退出 `4`，项目或写入错误退出 `3`，输入没有匹配项时返回 `no-clues`。`replay` 仅在完整段和导入收尾记录均通过校验后输出结果。把 `nextAfter` 传给下一次的 `--after`。每页默认 25 条，上限 100 条。`--packet 1` 返回完整原包的十六进制。源覆盖、目标进程身份、实际写入范围、执行与归因保持未知。

`api-evidence attach` 不要求目标预先合作装载 Agent。先核对 PID 与创建 FILETIME，再用 `--confirm` 明确确认本轮附加；控制器只从正式 CLI 同目录选择匹配位数的 `APIMonitor_x64.dll`／`APIMonitor_x86.dll`。普通全进程附加默认同时建立原生只观察根 owner，采集后续应用异常并沿原栈行为分析归档；不要求 `--target-kind process`、地址、源码、重编目标、重启目标或 `--auto-transfer`。API Hook仍观察原调用，不启用 Fake Success、剪贴板改写或自动附加后代。`--backend r0`、R0 注入参数均拒绝，不回退后端。`attachmentIdentityVerified`、`agentLoadAttempted`、`agentModuleVerified` 分别报告实例准入、装载尝试和模块核验；`agentReady` 还要求同会话的 `SessionReady`、成功 `HooksInstalled` 以及对应或更新的完整覆盖快照内存在活动观察 Hook。完整快照不表示所有 API 均已安装，实际缺口由 `partialHooks`、覆盖及丢失字段分别报告。时长、持续模式、分段回放和清退与合作入口相同。`hooksRemoved`、`cleanPipeEof`、`cleanupComplete` 独立报告；Agent 使用既有 PIN 常驻策略，停止不等于 DLL 卸载。归档仍使用既有 `cooperative-pipe` 管道封装，冻结计划另存 `captureMode=explicit-r3-attachment` 区分准入方式。

文件落地只承认原强类型API成功复制或已明确完成非零字节的写入，不从打开文件或失败请求推断。文件内容是原采样writer后台的只读快照，保留采样读取时刻和固定对象身份，不宣称等于API返回瞬间的内容。WriteFile同步成功且完成字节数已知时，原Hook通过本次文件句柄的GetFinalPathNameByHandleW采完整路径，并在可取得且详情容量允许时附带FileIdInfo的volume/fileID；原返回及LastError不变，异步未知不采为完成。字段使用原详情槽扩展（pathChars与end=1限定完整性），不改变包大小或线协议版本；该扩展不受普通摘要截断配置影响。旧包、查询失败或超出详情容量的路径保持`path-unavailable`，不按当前同名文件猜测。Qt/CLI共用file.path、file.volumeSerial、file.fileId投影；事件只采到对象ID时，其大小/时间为null，writer读取前须比对volume/fileID。CopyFile复用原目标路径投影。单文件2MiB、单采样累计32MiB、最多1024条；不可读、变更、过大和预算耗尽保留明确不完整，detail/export退出码6表示不完整证据。现有Kernel-File归档的WriteRequest及独立OperationEnd未提供可直接关联到完整路径与强身份的完成文件事实，因此本批未据此生成文件快照；原worker以后可将已核验的真实完成事实接入同一FileArtifactWriter::AcceptCompleted，不启动ETW或新采集旁路。

导入后的采样可在 Qt「监控 → 行为分析 → 项目与采样」和 Light「监控 → BehaviorAnalysis」中打开。Qt 总览可勾选 `API` 筛选并查看来源坐标。CLI 的 `--packet 1` 可取回完整包，桌面详情提供有界前缀。

三个实时 API 入口默认开启 ETW，等价于 `--agent-etw 1`；`--agent-etw 0` 可明确关闭。默认在根 Agent Ready 前订阅原 ETW 页面支持的 Provider 目录及 KSword 自有生命周期 Provider，使用原项目写者向同一采样的 `raw-etw`、`records-etw` 和 `checkpoints-etw` 写入，逐 Provider 保留实际启用结果。与 `--auto-transfer` 同用时，强实例准入后的目标报头 PID 在调用前 ACK 之前追加到同一 ETW 来源，不重启会话、不丢弃已入队记录；根退出后沿原 API 整链生命周期清退。计划和来源回执中的 `headerPidFilters` 保存实际筛选目录；原 `headerPid/processCreationFileTime` 仍描述根请求，不能套用为每条子来源事件的创建身份。旧单 PID 计划继续按原规则读取。追加或来源失败由 ETW 独立结果报告，不撤销原生接管。

三个实时 API 入口可选 `--etw-filter-file FILE`，ETW 默认开启时无需另外传参；该文件与 `--agent-etw 0` 互斥。FILE 使用 Qt ETW v1/v2 同格式 JSON，由 shared `ParseEtwFilterConfig` 与 `ValidateEtwFilterConfig` 在启动或附加前完整解析并冻结；采集回调复用 `DecodeEtwRecordSnapshot` 和 `EventMatchesEtwConfig(..., false)`，只将 `pre` 规则用于入档拒收，`post` 规则不改变原始采集。省略 FILE 时使用 shared `EtwFilterModel` 默认状态，默认接受全部 Provider 和事件；坏文件、无法读取或不匹配参数会在产生采集副作用前拒绝。

配套 ETW 在原队列移出后还核对授权范围：原准入句柄在唯一 worker 冻结 PID／进程创建代次、可选 TID／线程创建代次及实际授权起止／已确认寿命。显式线程在真实 Ready 后放行前授权，自动接续在成功 ACK 前授权；追加 Process 不回补此前队列范围，普通根及既有 Process 与 Thread 取并集。段计划 `targetScopeSnapshot` 保存同版本纯值历史，原段读侧按它复核，不查询当前 PID。`scopeFiltered`、`scopeUnknown`、`scopeRejected` 和 `scopeIdentityFailures` 独立于原来源损失；未知身份／时间不入档并阻止完整范围结论。终态以已归档观察数加范围拒收数对账原 `source.enqueued`，live 轮次预算按原移出条数扣减。此新增整合仍待构建与有限验证，旧二进制结果不自动覆盖。

同采样网络使用同一授权历史，但原来源没有 TID 时只能接受全进程窗口；线程专属流量为 Unknown 并排除，不能借同采样关系推定线程归属。毫秒来源要求整个时间桶落窗，WFP 保留原 100ns FILETIME。检查点保存范围快照、分辨率和累计过滤／未知数，`network-read` 按原检查点核验。此筛选不改变 `endpoint-table-hint/native-pid-hint` 及缺失事件时创建时间的原语义，不添加采集来源、解密或实时控制权。

默认附加、显式起点与同采样追加：`attach --pid PID --creation-filetime N` 和显式 `--target-kind process` 使用同一个原Process请求，无地址时由 `observationOnly` 根owner观察后续应用异常。`attach --tid TID` 从真实线程句柄解析所属进程与双创建代次，可用 `--pid`、`--creation-filetime`、`--thread-creation-filetime` 进一步核对。`--address ADDR` 为进程/线程的可选执行点，不选时保留无断点观察。`attach --shellcode-file FILE --pid PID --creation-filetime N` 读取用户提供的原始字节（1字节至1MiB），默认只监控新建线程；`--whole-process` 才扩为进程范围，`--hold-at-start` 在 Agent/owner Ready 后保留本次创建挂起。每次attach仅生成一个初始目标；显式线程、shellcode或地址目标替换默认解析，不叠加全进程owner或扩大原授权范围。初始目标通过 `initialTarget` 在根 Agent Ready 后提交，requestId 固定为1，追加请求从2开始。初始 PE/PowerShell 继续使用原 `launch`，同样保留根 requestId 1；根状态关联原bootstrap的一次主线程挂起，不再次创建进程或owner。

`api-evidence capture`、`attach`、`launch` 加 `--screenshots 1` 时保存目标窗口的截图，默认关闭。只截目标进程自己的、没有被遮挡的可见窗口，不截半透明窗口和整个桌面，也不向目标发送消息。画面有变化才保存，同一窗口至少间隔一秒，每次采样最多 60 张。回执的 `screenshots` 给出保存数、跳过数和错误；截图失败不影响其它证据。会话接口的 `apiCapture.captureScreenshots` 为同一开关。

普通附加的栈异常观察以 `transferHandoff.explicitTargets` 中requestId=1的真实 `ownerReady` 和 `agentReady` 为准，分别查看 `error`、`stage` 和 `cleanupComplete`。Agent Ready只表示原API来源就绪，不替代原生附加成功；调试占用、权限不足、目标退出或观察owner未Ready不会静默报告完整成功，沿原Handoff不完整状态及CLI失败/partial退出码传播。异常事实、实际Continue与前序关联复用同采样 `raw-native`、正式栈规则、strict回读、精确队首ACK和原清退；用 `analyze execution history/read` 查看 `native.stackBehavior`／`document.stackBehavior`。首次 `transferHandoff` 保留原结果，当前恢复看 `cleanup.handoff`；未结恢复或归档债继续持有原owner和writer。仅在原生owner实际附加后观察事件，不能回溯附加前异常，也不因单次异常、合法栈切换或不精确定位宣称栈破坏、任意对象边界或近全覆盖。合作驻留capture与bound native的既有owner语义不变。

异常现场调用栈在原DEBUG_EVENT尚未Continue时采集，保留Receive核验并复制的同一线程句柄、原CONTEXT和原持有进程句柄；不枚举PID重开、不挂起后来线程、不扫描猜测返回地址。AMD64复用目标内存PE展开元数据及既有DbgHelp回调，只读取已核验映像和原TEB提交范围中的同一私有栈分配；JIT动态表、缺页、坏元数据、未知架构或缺可信栈界明确partial/unsupported。预算为256帧、累计256KiB请求读取、50ms协作检查，锁忙立即partial；单次同步Windows/DbgHelp调用仍须自然返回，预算不是硬实时保证。外部Close中断后续采样，原Continue/恢复/归档债不改变。WOW64本批仅保存其真实32位原CONTEXT首帧并报告unsupported，不借AMD64现场或EBP/扫描回退声称调用链。`execution read` 的 `document.stack.unwind` 保存架构、采样QPC区间、可信前缀数、实际请求/返回字节、stopReason和截断；history的 `native.stackBehavior.unwind` 保留同回执。首帧本身不算成功unwind，至少一个实际调用者才使 `sameEventUnwind=true`。可信前缀中四次相同PC可给出 `recursivePattern=true`，前缀未重复仍Unknown，只有完整自然结束且未截断才允许False；这些值不证明耗尽根因、真实越界、恶意或返回地址完整性，成功回溯不能反向认证栈未破坏。

采集中追加目标时，启动 `capture/attach/launch` 时提供 `--target-control FILE`，或复用已有的 `--auto-transfer --transfer-control FILE`。两个显式文件参数须指向不同文件；省略 `--target-control` 时，原 transfer-control 文件也接纳目标命令。`add-target` 选择其中一个文件，携带活动采样的实际 `--sample UUID`、唯一非零 `--request-id N` 与 `--target-kind`；初始目标已占用1时，追加从2开始。process/thread/shellcode 的参数同上；image 使用 `--exe PATH` 及可选 `--arguments TEXT`、`--administrator`、`--explorer-parent`、`--rva RVA`、`--hold-at-start`；powershell 使用 `--powershell-command TEXT` 及可选管理员、Explorer父进程和挂起选项，不能混入 EXE/arguments/RVA。追加映像由原 worker 的 LaunchImage/PowerShell 请求负责，仍归同一 sample、writer 与 owner。

同一强进程实例的请求按提交顺序推进，等待前序请求不消耗后续请求的安装时限。结束采样时，未完成请求先撤销 `active` 资格，再与原调试集合共用关闭预算结清自有资源。`active=false` 不等于清退完成，应同时查看 `stage` 和 `cleanupComplete`；尚未结清时保留 `CleanupPending`，已有失败不被后来的取消覆盖。本次自建且未放行的映像须由原进程句柄确认退出才完成清理；既有进程和既有线程不会因此被终止。

命令原子写入单个 JSON 槽位；发布返回 `target-command-published` 仅表示文件已写入。每次等 `--capture-progress 1` 的 `transferHandoff.explicitTargets` 出现相应 requestId 后，再发布下一条；错误与最终接纳数另见 `targetControlInput`。worker 检查 sampleId，拒绝换采样、重复 requestId 的不同输入；重放相同请求不会再次注入。显式目标文档上限3MiB，原全局/成员控制文档仍限4KiB。该文件的命令发布会替换上一文档，但不会撤销已经接受的全局或成员意图；不要同时从多个发布者改写该槽位。

初始或追加的 PE/PowerShell、初始或追加的 shellcode，均可在 `active=true`、`ownerReady=true`、`agentReady=true`、`heldForUser=true` 后，用 `release-target --sample UUID --request-id N --target-control FILE --confirm`（或 `--transfer-control FILE`）请求原 `ReleaseTarget` 明确继续。初始 PE/PowerShell 用 `launch --hold-at-start --target-control FILE`，再对实际采样执行 `release-target --target-control FILE --sample UUID --request-id 1 --confirm`，无需启用 `--auto-transfer`。原bootstrap只归还自己持有的一次主线程挂起，ReleaseTarget不会清除全局或根成员的暂停意图；这些暂停仍存在时，放行意图保留到各自恢复后执行。结束或取消仍由原bootstrap清退未放行的创建对象。初始launch兼容原 `--auto-transfer --transfer-control FILE` 的更高全局 revision、`paused=false` 作为Continue入口；追加PE/PowerShell及shellcode的用户挂起仍须用release-target放行。

三个实时 API 入口可加 `--transfer-control PATH`，但必须同时启用 `--auto-transfer`，否则参数错误退出 `1`。CLI 在启动／附加前读取一次，此后约每 100ms 读取同一个 UTF-8 JSON 控制文件（可带 BOM，上限 4 KiB），本轮仅一个 reader，采集结束即停止并回收。既有全局格式继续可用：`{"revision":1,"paused":true}` 请求统一暂停，恢复写入 `{"revision":"2","paused":false}`。新增成员格式为 `{"members":[{"pid":1234,"creationFileTime":"133700000000000000","revision":1,"action":"Pause"}]}`；每项必须保留 `pid`、`creationFileTime`、`revision`、`action`，动作支持 `Pause`、`Resume`、`StopTracking`、`ResumeTracking`，成员修订按 PID＋创建 FILETIME 独立递增。一个文档可以同时包含全局字段和 `members` 数组。各修订必须是非零 uint64 正整数或十进制字符串；全局修订及同一成员实例修订严格递增，只有完全相同的文件内容会按轮询去重。`paused` 必须是真正的 JSON 布尔值；不要写 `"false"` 或 `0` 代替。建议先写旁边临时文件，再原子替换正式文件，避免读取半份 JSON。

未出现文件或尚未发布有效命令时不请求暂停；删除文件也不会自动撤销已经发布的意图，恢复必须用更高修订明确发布全局 `paused=false` 或成员 `Resume`。未变化的文件不重复发布；非法 JSON、缺字段、零／倒退／重复修订、重复成员身份、未知动作、超限文档或读取故障保留上次有效意图，最终 `transferControlInput.invalidChanges/lastError/lastWin32Error` 给出明确诊断，`publishedRevision` 与 `publishedMembers` 只表示输入被控制对象接纳，未接纳为 `null`。发生非法变化会使原本成功的采集返回部分结果 `6`，其它采集或存储失败仍保留原错误码。实际暂停／恢复／清退必须核对 worker 输出的 `transferHandoff.controlRevision`、`appliedControlRevision`（字符串）、`memberControls[]` 和 `targets[]`，不能把文件写入成功、`publishedRevision` 或 `publishedMembers` 当作原生动作已生效。成员 `targets[]` 分别报告 `held`、`heldComplete`、`controlRetained` 和 `pausePending`：实际持有、完整成员持有、用户保留和原生暂停在途不是同一状态；只有全部仍活动成员完整持有时才确认暂停修订。恢复真实执行停点前先保存该原生事件并核对目标 Agent Ready，保存失败不放行。

统一恢复归还的是用户暂停保留，不会提前消费追加私有范围或重设 NX 正在使用的内部暂停票据。若全局暂停发生于交接安装中，恢复后仍由同一原 owner 完成该次安装、完整范围核验和内部暂停归还，再发送该请求的成功 ACK。因此 `pauseRequested=false`、`controlRetained=false` 时仍可短暂存在内部 Held；这不是用户暂停尚未撤销，也不应为了消除 Held 而另发 Continue。取消或结束采集始终由原 owner 清退，不沿恢复动作继续推进安装。

同一个 `--transfer-control` 文档现在也接纳 `threads` 数组，与全局字段、`members` 共用原4KiB上限。例如：

首次线程请求前，从本轮 `--capture-progress 1` 的 `transferHandoff.targets[]` 选择同一条仍在追踪的成员记录，完整复制 `sampleId/sessionId/epoch/backendInstanceId`，并将该行 `targetPid/targetCreationFileTime` 映射为请求的 `pid/processCreation`；`tid/threadCreation` 必须来自该强进程实例内已核验的同一线程。四字段直接投影原成员owner，运行态不依赖存在Held停点；缺字段时等待或拒绝请求，不从当前PID、Agent会话、外层控制器会话或另一行补值。原生执行集合的 `control.query` 已在 `members[].owner` 和 `members[].sessionToken.owner` 返回各成员自己的完整身份；它不替代另一个API采集的owner。`explicitTargets` 表示目标准入状态，`memberControls` 表示进程意图回执，不能用来拼接线程owner；`retiredTargets` 保留原退役owner的四字段供历史解释，不授予当前控制资格。原 `threads` 文档及reader逐字段准入保持不变；StopTracking／ResumeTracking复用这份完整身份，重新接管形成新owner后须重新取得整行身份，不迁移旧修订。

```json
{"threads":[{"sampleId":"当前采样UUID","sessionId":"原owner会话","epoch":"原owner代次","backendInstanceId":"原owner实例","pid":1234,"processCreation":"133700000000000000","tid":5678,"threadCreation":"133700000000000001","revision":1,"action":"Query"}]}
```

八字段身份必须来自本轮真实采样、成员owner及已采强线程，不能按裸TID或历史图节点补齐当前owner。`Query` 请求原worker核验初始线程状态；后续动作支持 `Pause`、`Resume`、`StopTracking`、`ResumeTracking`，同一完整线程／owner身份的 `revision` 独立递增。`transferControlInput.publishedThreads` 只表示该文件reader已投递成功；实际结果看 `transferHandoff.threadControls[]` 的 `requestRevision/appliedRevision`、`trackingRequestRevision/trackingAppliedRevision`、`trackingRequested/tracking/trackingExcluded`、`trackingError/trackingStage` 和 `can*`。`tracking` 同时要求当前正向授权、未排除和原来源Ready；未就绪与实际取消分开显示。线程暂停和追踪范围分别保存意图与应用修订，后来的查询或暂停不能确认尚未应用的范围请求。文件先预检后逐项发布，并非原子批次；关闭竞争可能使后项拒绝，已接纳项仍保留在输入回执中。

`StopTracking` 在原worker范围账中为该 PID＋进程创建代次＋TID＋线程创建代次开启带时间边界的排除窗口；它优先于完整进程授权，撤销该线程后续自动handoff资格，并拒绝仍未完成的来源请求。归档、其它线程／进程授权和用户停点保留。`ResumeTracking` 重新核验同一存活强线程及原Agent来源实际Ready后才关闭排除窗口，不回补停止期间数据，不创建第二采样或owner，也不隐式Continue用户停点。原请求引入的内部暂停仍沿原账归还，不借范围取消丢弃责任。

同一 `--transfer-control` 文件还接受**独立 execution 文档**，上限64KiB；它不能与 `members`、`threads`、全局暂停或目标准入字段混装。普通全局／成员／线程文档仍限4KiB。以下为形状示意，`TOKEN` 必须替换为本轮一条当前 `transferHandoff.targets[].sessionToken` 的完整对象，不能手工补齐或沿用历史停点：

```text
{"execution":{"revision":1,"action":"BindImage","sessionToken":TOKEN,"modulePath":"C:\\owned\\target.exe","exactExport":"TrackedEntry"}}
{"execution":{"revision":2,"action":"Resume","sessionToken":LATEST_HELD_TOKEN}}
```

`BindImage` 的 `modulePath` 指向目标实例已加载的普通映像，`rva`（非零uint32）与区分大小写的 `exactExport` 二选一。请求冻结原owner及显示快照；显示事件在入队前被自动追踪放行时，只要仍为同一活进程实例、原owner及原绑定，可继续受理本次绑定。原capture worker必要时在同一owner内提交一次Pause，再以新回读的完整Held绑定普通 `MEM_IMAGE` 函数，并保持Held；历史票据不参与此接续。继续和步进仍核对原事件、停止组及修订，不沿用绑定的会话接续规则。不会另开目标、采样或owner，也不扩大既有强线程范围。`Resume` 仅接受 `revision/action/sessionToken`，必须使用绑定后或新停点的最新完整Held票据；归档该真实执行事件、确认原来源Ready后才继续。过期票据或仍有独立暂停责任时拒绝；根bootstrap用户保留的主线程挂起仍须走原 `release-target` 入口。

执行修订按原 `backendInstanceId` 递增，同一backend同时只接纳一条未完成请求，原Running步进的匹配 `CancelStep` 除外。`transferControlInput.publishedExecutions` 只表示文件reader已发布；实际结果看 `transferHandoff.executionControls[]` 的 `revision/action/completed/error/stage`，当前完整票据仍从 `targets[].sessionToken` 读取。成功绑定后，后续函数停点先沿同sample归档，再等待用户显式Resume；自动Observe及普通全局／成员Resume不会消费这些停点。停止采集立即撤销新动作资格、取消未完成请求并清空当前entries，原owner清退责任保留。

桌面端共用同一个 `ApiTransferControl`：`ReadExecutionEntries()` 读取原worker每轮发布的真实拥有型快照，`ReadExecutionStates()` 读取动作回执，`PublishExecution(ExecutionRequest)` 冻结entry与revision提交；`PublishExecutionEntries(vector<ExecutionGroupSessionEntry>)` 只由原worker发布。以上均为纯内存接口，端侧不从CLI JSON或历史目录补造执行资格。

采集会话执行控制还支持 `StepInto`、`StepOver`（原生 `OverCall`）、`StepOut`、`CancelStep`；与 `Resume` 一样只接收 `revision/action/sessionToken` 三字段，不接收模块位置、地址或线程参数：

```text
{"execution":{"revision":3,"action":"StepInto","sessionToken":LATEST_HELD_TOKEN}}
{"execution":{"revision":4,"action":"CancelStep","sessionToken":LATEST_STEP_TOKEN}}
```

三种步进使用点击时冻结的完整Held票据，沿原 `OwnedExecutionGroup::Step` 在同capture、同owner内执行；不增加目标或扩大线程范围。`StepOver` 映射 `OverCall`，`StepOut` 沿现有 `canStepOut` 判据，映像写前停点不能步出；ManualPause及独立暂停责任不借步进放行。Held用 `Matches` 核对；Running步进的取消用 `MatchesStep` 核对原step request，Held取消还须完整Held匹配。新原生停点继续由原worker的Observe分类并沿同sample归档，不以函数返回边界或取消助手停点冒充单条指令完成证据。

执行修订仍按 `backendInstanceId` 递增；未完成动作排斥其它动作，唯一例外是对已提交同一Running步进的 `CancelStep`。该例外保留原步进及取消动作两份修订回执，`ReadExecutionStates()`／`transferHandoff.executionControls[]` 可分别回读；取消被拒绝后原步进仍在运行时，可用新的完整票据和更高修订重新取消，不能借此发另一笔步进。

`ExecutionState.step`、`executionControls[].step` 及 `targets[].step` 来自原owner真实 `NativeStepReceipt`，保留请求ID、模式、状态、观察事件、停止组及 `resourcesRestored`。受理／Running仅表示原机制已启动，`completed=false`；原机制终态、资源已恢复、真实新完整Held及可归档执行事件已保存后才结清本动作。`Completed`、`Cancelled`、`Interrupted`、`Exited`、`RecoveryRequired` 分别呈现，不把受理、取消或异常当作步进完成；原步进因取消结束时回报取消而非成功。长调用Running不在15秒后伪造完成，用户可显式CancelStep或停止采集。新停点保持显式控制，不由自动Observe或普通全局／成员Resume消费；Close沿原清退路径撤销entries资格，并将两份未完成修订标为取消终态。步进回执随原 `transferHandoff` 写入采集终段；不另建采样、owner或归档旁路。



自有handoff协议v5在原调用首次连接前冻结 `requestedUtc`，Pending重连保持不变；原worker拒绝早于最近一次排除结束的请求，避免旧队列因恢复追踪重新获得准入。回执 `admissions[].requestUtc` 保留这个原时刻。v2/v3旧布局及v4强线程布局继续可读；旧版本缺少原调用UTC，发生过对应线程排除后不能证明请求跨间隙资格，恢复自动handoff需要配套v5 Agent。此限制不影响已归档数据回放，也不创建另一来源来补采。

API线程范围沿原Agent会话配置下发，以进程创建代次及TID＋线程创建代次匹配；线程起点的首份配置即限制发送范围，取消追踪同时阻止该线程的业务包入队及调用前自动交接，内部控制、覆盖和清退包保留。原writer继续按历史窗口核对尾包。范围变更只有收到同一认证管道的`ThreadScopeApplied`应用修订后才确认；配置已写入不代表Agent已应用。原生单地址执行／数据DR0绑定由同一个owner逐线程恢复原槽值或重新登记，后续覆盖跳过已排除的强线程；不清外部DR、不循环归还其它来源的挂起。既有用户停点不自动放行；Agent被该停点冻结时，范围确认保持等待，用户仍须显式Continue／Close。进程级NX／映像页保护不能逐线程撤销，仍保留共享设防并以`sourceScopeIncomplete=true`和`thread-tracking-agent-applied-native-page-scope-retained`说明部分能力；进行中的原生单步先等待原责任结清。取消后保留的单步／断点可显式Continue；要在已撤槽的该线程继续Step，先恢复追踪并完成重新登记。ETW／网络无TID且与排除窗口重叠时仍为范围Unknown并拒收，有TID的事件继续核对历史窗口，恢复追踪不补采停止期间的数据或改写旧部分结果。发送范围配置少于30,000个UTF-16代码单元，单个包含／排除列表各至多1,024项，超限拒绝而不截断放宽。上述为源码实现，尚未构建或运行验证。

API采集终态由三端共用的 `CooperativeApiReceipt::Incomplete()` 汇总：就绪、清退、最后已核验归档段、收取／归档包数一致性，以及规则和配套ETW缺口均进入同一次结果。最后一批原包和规则处理完成后才发布最终活动快照。API原错误码不被覆盖；底层采集成功但这些责任未完成时为部分结果 `6`，CLI仍优先报告实际项目、归档或ETW写入失败。用户主动停止不单独判失败，能否完整结束取决于该次真实排空与归档结果。

API 终段的 `agentEtw` 保存同次 ETW 的 setup、来源、清退、归档及检查点结果；先完成 ETW 清退封段，再发布 API 终段。Qt／Win32 活采详情与此字段使用同一文档投影，历史回放无需查询当前进程。未启用时为 `null`，旧归档缺少该字段不推定已启用或已成功。

配套 ETW 在原 API worker 中按队列阈值或约一秒排空，每段最多512条，有限和持续采集均分段；计划 `segmented=true` 与原 `durationMs` 分别保存分段方式和请求时长。各段沿原 `raw-etw/records-etw/checkpoints-etw` 及连续序号发布，终段仅在来源停止并排空后写入。`agentEtw.segmentOrdinal/archivedObservations/finalSegment` 保留最后已发布段、累计观察与封段事实，写入失败保留原前缀并独立报告不完整。历史单段和旧持续计划继续读取。

`QueueUserAPC2` 的调用前接管沿 AAAP1 保存请求例程、data 和独立 `queueFlags`。原包回放及入口关联 JSON 仅在调度标志有效位存在时返回 `queueFlags`，因此旧 Agent 未采集的值为 `null`，新 Agent 明确传入的零仍为 `0`。解码兼容原14字段、含 Reserve 的15字段及追加调度标志的16字段布局；入队成功仍不表示已投递或执行。

直接调用 `ntdll!NtQueueApcThreadEx2` 也沿同一 APC 调用前屏障接管，不依赖调用先经过 `QueueUserAPC2`。原始 Reserve、ULONG flags、例程及三个参数在 AAAP1 中保留，返回按 NTSTATUS 判断而非 BOOL；flags 有效位包括显式零。CLI 原包、写入到 APC 候选和 `analyze execution entry`，以及 Qt/Light 现有 APC 字段详情、候选树和入口一致性匹配均复用此记录。API 导出是否可用由当前系统实际 Hook 覆盖报告决定；缺导出不代表已经接管。此新增入口尚待构建及真实调用验收，不沿用旧 APC2 或三目标链的通过结论。

`api-evidence capture` 要求自有目标主动装载正式 Agent，并用 `--confirm` 确认本轮授权。用 `process detail basic query --pid PID --json` 核对创建 FILETIME。命令核对已装载的产品模块、进程实例和本次回传管道，分别报告 `residentVerified`、`connected`、`agentReady` 和 `cleanupComplete`。采集时长从就绪后计，默认 3,000 毫秒，可设 1,000–120,000 毫秒；`--duration-ms 0` 持续到控制台取消（Ctrl+C／Ctrl+Break）或该目标实例退出，启动就绪及停止清退仍受各自超时约束。持续模式的 `completedInterval` 始终为 `false`，明确停止或目标退出沿用部分采样退出码 `6`，分别以 `cancelled`、`targetExited` 和独立清退回执说明实际结果。普通 `monitor api capture` 仍只接受原有有限时范围。普通 API 原包在采集中分段写入，每段核验后发布检查点。`ordinaryPackets` 为收到的普通包数，`archivedPackets` 为已提交的普通包数，`omittedClues` 为收到但未提交的分类线索数。`archive` 给出已核验段数和最多一条已回查线索；零线索也可有归档回执。归档失败时返回 `archiveError`，已有检查点仍可按原采样回读。

目标和 CLI 须通过 `KSWORD_APIMON_COOPERATIVE_SESSION_V1` 使用同一个绝对路径，目录名为 `KswordApiMonCooperative`。该目录由本轮发起者准备，访问仅限当前用户和 SYSTEM；目录不合格时拒绝发布配置，不回退到共享目录。`configPublished`、`sessionReady`、`hooksInstalled` 分别表示配置已发布、收到同会话就绪回执、收到安装回执。收到安装回执不代表全部 Hook 成功，仍须看 `partialHooks`。

CLI 收到同一会话的安装回执后，会等待读回完整且有效的覆盖快照。快照修订达到或超过 Agent 声明的安装修订，且至少包含一个已生效的观测 Hook 时，`agentReady` 才为 `true`，采集时长从此刻起算。`readyCoverageRevision` 记录启动时实际核验的修订，未就绪时为 `null`。旧 Agent 的安装回执缺少覆盖修订时，命令以 `capture-failed` 和退出码 `3` 返回，并尝试清退本轮会话。

`elapsedMs` 包含启动、采集和清退。`readyAfterMs` 为等待就绪时长，`intervalElapsedMs` 只计就绪后的采集。未就绪时后二者为 `null`。

`termination` 单独记录结束依据和单进程清退终态：`basis=hooks-removed-ack` 只在收到成功卸钩 ACK 后成立；没有 ACK 但原进程对象已确认退出时为 `process-exit`，其余为 `unconfirmed`。`hooksInactive` 表示 ACK 或原对象退出已证明本会话不再有活动 Hook，不补造 `hooksRemoved=true`。`pipeDisconnected` 包括正常 EOF 和读错；`cleanPipeEof` 仍只表示包边界 EOF。`cleanupSettled` 要求成功卸钩 ACK 加正常 EOF，或原对象退出加已连接管道结束（未连接则无排空责任）。停止标记写入失败后，原对象随后确认退出且管道结束仍可结清责任，原写入错误继续保留；未建立 reader 的 broker 原对象须确认退出。读错和截断仍保留原错误、partial 及覆盖状态；进程退出不保证成功送达最终覆盖修订。CLI、Qt、Light、显式恢复和传播来源使用同一后端文档，终段归档及历史回放保留该文档；旧档缺项返回未知，不查询现场补值。

`api-evidence attach` 与 `capture` 可加 `--startup-progress 1`，在 stderr 按实际前进阶段输出 JSON 行，stdout 仍只输出最终结果。阶段依次为 `identity-verified`、`agent-resolved`、`config-published`、按需出现的 `agent-load-started`、`agent-module-verified`、`pipe-connected`、`session-ready`、`hooks-installed`、`ready`。复用已驻留模块时不产生装载开始阶段。每行保留原 PID、创建 FILETIME、阶段耗时及当时已确认的事实；会话仅在管道服务端核验后提供，覆盖修订仅在完整 Ready 核验后提供。

三个采集入口还可加 `--capture-progress 1`，在采样尚未结束时向 stderr 输出 UTF-8 JSONL；stdout 保持最终单份结果。`type=api-capture-progress` 每行含本轮真实 `projectId`、`sampleId`、`revisionId` 及十进制字符串 `progressSequence`。`kind=api-checkpoint` 只在原写者发布并回读检查点后出现，`payload` 保留段号、原始记录水位、来源水位、SHA-256、终段标志及累计规则数；`latestRule` 带其自己的段号、两套序号、API 与中英文行为释义，本段无命中不会把旧释义改挂到新段。开启自动接管时，`kind=transfer-handoff` 发布原控制器的活动 `transferHandoff`（Ready、停点、清退等实际状态），复用原有变化检测及500ms节流，不新增查询目标或第二套控制循环。活动快照不是采集终态或可用于继续目标的令牌。

未启用自动接管时仍可订阅采集进度：检查点通知保留创建、APC、上下文三类累计候选数，后续 `kind=api-transfer-candidates` 只表示已提交 API 原包的范围一致性候选，不包含原生执行确认。候选通知早于首个检查点通知时先保留计数，由首个检查点携带，不凭命令行草稿补造采样身份。

原生单目标和执行集合长程会话的有限 `api-capture` 也复用此有界 stderr 输出队列：REPL `[progress]`／JSONL `startupProgress:true` 保留原启动字段；新增 REPL `[capture-progress]`／JSONL `captureProgress:true` 独立订阅同格式 `api-checkpoint` 和 `api-transfer-candidates` 运行帧。两个选项可独立或并用，重复或未知 REPL 选项拒绝；JSONL 两个字段都必须为 bool。采样、项目、修订及规则坐标来自原 writer 的已提交值；不启用自动接管。正常采集响应附加 `captureProgress` 交付摘要。它们仍不支持零时长，在同步采集返回前不处理其它控制命令；旁路输出不负责继续、关闭或保存原生停点，stderr消费者停读不会卡住原控制线程。

Qt「监控 → 行为分析 → 执行断点集合」和 Light「监控 → BehaviorAnalysis → 执行断点集合」的同采样 API 采集同步接收已提交检查点与规则通知，在原字段/文本详情显示采样、`raw/段 #序号`、SHA256、规则命中及最近释义的原坐标；Qt 复用 `ParameterWorkspace` 与 `StructuredFieldView`，Light 复用原工作区与字段/文本详情，不另开采集器或 UI 读盘。首段发布之前不凭启动 Ready 伪造水位，新一轮请求清除上轮在途通知，关闭后的只读展示仍保留原结果。该接线尚待必要构建，GUI 按既定顺序后置。

`ResumeThread`／`NtResumeThread` 的原调用回传现在独立归入 `thread-resume`，三端共用分类、返回投影及预置成功/失败释义。Win32 返回值是旧挂起计数，`0` 为有效成功、仅 `0xffffffff` 为失败；直接 NT 返回按 `NT_SUCCESS` 解释，并核对原包状态与返回位一致。行为规则字段 `thread.previousSuspendCount` 只来自成功 `ResumeThread` 的显式返回槽，直接 NT 的可选输出未投影，不能从文本零值补造。此类原包与调用前 kind6 接管、实际 `entryObservation` 分别保留，恢复调用成功不证明目标执行、解除全部挂起或具备目标强身份。

`NtQueryInformationProcess` 的 Strong 原包归入 `process-query`，行为字段目录包含 `process.informationClass`，只发布完整 `process/class/size` 布局中的请求信息类。返回位与状态一致时按 NTSTATUS 判断，零状态成功；仅对调试端口（7）、调试对象句柄（30）和调试标志（31），Hook在成功且输入长度足够后用安全读回尝试保存输出标量。`process.debugQueryOutputValid` 区分未采集与成功读回，`process.debugQueryOutputBits` 标注调用端 ABI 指针位数或 32 位 ULONG，`process.debugQueryOutput` 只在有效位为 1 时出现，真实零值不与缺失混淆。旧摘要及其它信息类不补造输出字段。正式双语规则分别解释输出缺失、7/30零/非零值、31零/非零值及查询成功/失败；不提供 `debuggerPresent`，不据此判断调试器存在、反调试成功或恶意意图，也不从进程句柄补目标身份。`api-rule-catalog` 的 `typedFields.source` 说明同一来源边界，CLI／Qt／Light 共享 `ReadApiPresetEvidence()`。目前生产声明没有 IsDebuggerPresent／CheckRemoteDebuggerPresent 的强类型 Hook，未为它们创建伪字段或不可触发模板。本批产品源码已接入，运行验收待外包验证。

`capture-progress` 的候选通知现通过 `payload.candidates` 提供最近线程创建、APC 和上下文候选，各保留至多32条及双方 `segmentOrdinal/rawSequence/sourceSequence`、进程和线程代次、实际写入范围及请求地址。累计数、窗口截断与实际执行分别显示；未采集的执行／投递状态保持 `null`。首个检查点提交前暂缺采样身份的通知只保留最近窗口，取得真实身份后交付，不另外读取归档。原生 `api-capture` 的最终响应 `transfers` 使用同一文档，原有计数字段保留。

原生 `api-capture` 最终响应的 `rules.latest` 同时给出最近命中的原段、记录序号、来源序号、API、规则ID及 `behavior.summary/summaryZh/evidence`，与运行进度使用同一命中投影。没有命中时为 `null`，不要求开启进度选项，也不额外重跑规则。

配套网络或 Agent ETW 开启时，`capture-progress` 还会沿原采集 worker 发布 `api-source-progress`：`payload.networkTraffic` 和 `payload.agentEtw` 分别保留该来源已发布的独立段号、字节／观察数、损失及清退状态。自动接管同时启用时，这两个字段随 `transfer-handoff` 一起交付。没有 API 包也可收到来源状态变化；来源快照通知不额外采集、不新开 writer，最多每 500ms 检查一次已有值，仅变化时发送。清退终态在各原来源停止并封段后交付，未启用的来源字段为 `null`。

上述三个采集入口开启 `--capture-progress 1` 时，还会输出独立的 `kind=source-rule-preview` 帧，`payload.sourceRulePreview.etw/network` 按各自已发布定位变化，只从**最新已提交段的首至多8条观察**求值原文规则；不追补之前所有段，也不遍历全部事件求值。原读侧仍验证所读段的完整性，ETW仅解码这一页，网络仅保留8条流元字段。`windowRows/windowLimit=8`、`windowSelection`、`fullCoverage=false`、`segmentObservations`、`unpreviewedSegmentRows` 和 `skippedSegments.first/last` 明确本段窗口及跨段跳过范围；跳过范围按此前已尝试段号计算，失败段另保留本次错误，不代表已成功求值。它不是全程规则累计或完整覆盖，不改变原始归档。

每条预览行保留独立 `lane/sampleId/ordinal/rawSequence`、已发布 `sourceSha256`、真实 `rulesSha256`、`behaviors` 与 `ruleDiagnostics`；lane根部另有读侧实际核验的 `verifiedSourceSha256`。ETW／Network坐标不进入API `latestRule`或API raw段空间。数据库只共享本次API worker已经准备的不可变结果：首API规则回调前为 `rules-not-prepared`，不自行加载profile；配置失败、无原文规则、缺少发布字段、读失败、SHA不符及无解码输入分别诊断，规则缺输入的Unknown仍由原引擎表达，不补现场。该旁路不阻断原来源快照、采集或清退；最终stdout暂不附带预览。仅startup-progress不启用此读侧预览，原生同采样有限api-capture入口也不因此新增配套来源预览。

两类来源的 `published` 仅在检查点成功发布后出现：包含各自的 `stream`（`raw-network`／`raw-etw`）、`segmentOrdinal`、`lastRawSequence`、`endOffset` 和 `sha256`，ETW 另有 `firstRawSequence` 及 `finalSegment`。没有已发布段时为 `null`，后续失败仍保留最近成功段的原身份。按进度包的项目／采样身份和此坐标读取对应附属流，不把 API 主流序号或当前列表行号当作网络／ETW坐标。

独立持续 ETW 会话的 `archive.published` 复用相同投影；单一 ETW 主流的 `stream` 为 `raw`，混采的 ETW 附属流为 `raw-etw`。这只是已发布游标的查询，不额外采集、刷盘或改变停止语义。

配套网络的 `requestedBackend` 在启动之前就保留原显式选择（`raw-socket`／`existing-wfp`），与实际 `sourceReady` 独立；成功段的 `published.sourceId`／`clockId` 来自该段原来源绑定。请求来源不是覆盖证明，不能因当前来源失败静默改换后端。`trafficObserved` 只在本次已有包及真实字节提交成功时为 true；`sourceReady` 只表示初始化成功。显式请求网络而最终没有观察到包字节时，API 采集沿现有部分结果路径返回6，已归档的API证据保留。`sourceLossUnquantified=true` 表示来源损失仍未完全量化，抓到字节也不提升为完整覆盖。原来源诊断 `raw-socket-loopback-not-guaranteed` 表示 raw-socket 不保证回环可见，`no-packet-bytes-observed` 表示就绪后未归档到包字节，不表示目标没有通信。

网络的 `published.loss` 与正式 `network-read` 的 `loss` 使用同一已核验段结果，包含 `queueDropped`、`sourceLost`、`sourceLossUnquantified` 及两个计数饱和位。这里的损失数是该段增量，根级 `queueDropped`／`sourceGap` 仍为采集来源累计；发布失败不把未归档的计数移进最近成功段。两桌面端在同采样来源详情中显示该段损失和覆盖状态。旧回执缺失损失对象时显示未知，不能由缺口计数为零推断完整覆盖。

Qt／Light 的原调试会话与执行集合详情在采集结束后仍保留最近行为释义、规则 ID 和命中的原 `raw/段 #序号`，不因最终回执替换运行进度而只剩计数。运行和最终详情复用各端同一字段投影，仍由原共享详情文档负责搜索、复制和导出；没有命中时不补造释义。

运行检查点的 `payload.rules` 与原生最终响应的 `rules` 同时保留 `behaviorMatches`、`recentBehaviors` 和 `behaviorWindowTruncated`：仅具有行为释义的命中进入最近 32 条窗口，每条含自身段号、原序号、来源序号和双语释义；普通分类命中不挤掉这个窗口。累计数大于窗口长度时截断标志为真，完整历史仍按原坐标从归档读取。旧 `latest`／`latestRule` 保持兼容。Qt／Light 同采样详情同步显示该有界窗口，不把最近普通调用当作整轮唯一行为。

`analyze api-evidence replay` 的每条 `rows[].rule` 保留 `ruleId`、`behavior` 和 `observedFields` 这组稳定字段：成功分类时 `ruleId` 为当前分类 ID；行为释义为对象或 `null`；规则配置/求值失败时分类 ID 与行为释义均为 `null`，但原包仍按同一生产字段投影器输出已采字段。原始 `rawSegment/rawSequence/sourceSequence` 坐标不变。顶层 `ruleProfile` 标明本次冻结的规则文件 SHA-256，并从已核验采集计划回读 `recordedPresetSet/recordedSourceSha256`；两份内容身份都可用时，`matchesRecordedRules` 显示是否相同。关闭 JSONL 导入档及未记录规则身份的旧档没有 recorded identity；规则库加载失败时当前版本和 SHA-256 为 `null`，不得用空字符串或零代替未知。这是用当前规则重新解释原包，不能冒充采集时的规则版本。规则错误单独呈现，已核验原包仍可读取，分页方式不变。

同一 `rows[].rule.observedFields` 列出本条原包可解释的规则输入，每项为 `id/type/value`。`bool` 使用 JSON 布尔，`text` 使用 UTF-8 文本，`u64` 使用十进制字符串保留完整精度；注册表路径、请求长度、实际返回等只在原包支持时出现。未出现的字段表示未投影，不能按零、false 或空字符串处理。这里与行为谓词使用同一字段投影器；规则配置损坏或求值失败仍保留这些已采事实，便于沿原坐标检查命中依据。

独立 `analyze api-evidence capture`／`launch`／`attach` 的最终 `rules` 也投影同一行为窗口，保留原 `profile`、`coverage`、`state` 及 `latest` 外壳；未订阅 stderr 进度仍可读取最近释义及原坐标。

本地 API JSONL 跟随的 `rules` 也使用相同的累计与有界行为窗口字段；其中 `sourceSequence` 是原文件来源行，活管道的该字段则是原普通包流水号，二者不得混用。Qt／Light 的主采集、调试会话与执行集合详情均消费对应采样的冻结规则结果，切换显示语言仅选择原双语释义，完整行为历史仍由归档回放读取。窗口没有命中与规则加载／求值失败分别保留状态。

配套 ETW 的零观察窗口不单独视作失败：仍须成功启动、清退、发布终段，原生处理成功、损失统计已知且无损失，已入队观察全部归档。空归档只表示此来源在该区间没有交付观察，不证明目标未产生活动；`incomplete` 在运行中仍包含待清退／封段责任，须结合来源阶段读取，不能当成即时失败标记。

自有 WFP 抓包在原 IPPACKET 路径之外，增加仅匹配回环的 IPv4／IPv6 入站 TRANSPORT 观察；只有能够回退并核对真实 IP、TCP／UDP 头及端点时才保留报文字节，缺头不拼造 IP 包。记录仍使用原 `ip-packet` 捕获层和原 ring 协议，既有客户端可读；此路径只表示入站观察，不承诺双向完整覆盖。`existing-wfp` 仍只读取已经启用的抓包来源，不自动加载新驱动或改换来源；`raw-socket` 的回环能力不因这项改动而改变。

线程恢复的预置释义按成功 `ResumeThread` 的旧挂起计数区分：`0` 为调用时没有挂起计数，`1` 为本次解除最后一层计数，`>1` 为本次递减后仍有挂起计数。这里描述调用返回的计数变化，不以此替代实际执行观察；直接 `NtResumeThread` 未投影可选旧计数时沿用成功／失败释义。

文件写入的行为字段 `file.requestedBytes`／`file.transferredBytes` 仅来自成功 `WriteFile` 的完整 `handle/request/transferred` 数值布局，分别保留请求与完成字节数；仅接受短于现有生产配置最小摘要限制64字符的布局，达到该长度及更长时保留未知，避免最终数字被截短而误判。现有 Agent 仅在非 OVERLAPPED 成功调用且安全读回输出时记录完成数字；失败、异步成功及不可读输出保持未知，不补零。预置释义在原通用返回规则前按 `zero-completed`（完成为零，含零请求）、`partial`（完成大于零且小于请求）、`full`（完成等于正数请求）首条命中；缺计数或其它关系沿用原 fallback。计数不确认文件路径、内容或持久落盘，也不关联后续异步完成。

进度为旁路通知：有界输出队列满、stderr断开或单帧超限时丢弃该通知，不阻塞接管、保护恢复或原归档。序号缺口及最终 `captureProgress.droppedFrames` 可识别未接纳的帧；启动进度通道后即使采样创建、Agent 路径或启动交接失败，错误响应也保留交付摘要。`enqueuedFrames` 只表示进队，`outputDrained` 才表示队列已写完，均不等于下游已处理。采集清退结束后最多沿传输层五秒等待排空，交付失败不改变采集退出码；最终 `transferHandoff` 和正式归档仍是回查依据。与 `--startup-progress 1` 同用时，启动原文和运行快照共用同一队列，避免两条JSON互相穿插。两种进度选项均不提供时不增加 `captureProgress` 字段，保留原输出行为。

`--auto-transfer` 明确开启本轮跨进程私有执行接管：已覆盖的 `CreateRemoteThread`、`CreateRemoteThreadEx`、`NtCreateThreadEx`、APC 和上下文 Hook 在原调用前向目标外 owner 同步请求，自动查询请求入口所在完整已提交可执行 `MEM_PRIVATE` 或普通 `MEM_MAPPED` 区域（X／RX／RWX，mapped COW明确拒绝），在原执行集合新增目标或范围。成功 ACK 表示原范围已完成 NX 设防及回读，不再等待下一目标 Agent Ready；真实执行停点先写入原生档并刷盘、回读成功后，才发布该次实际线程的强身份授权，Agent Ready及有效覆盖仍由后续真实回执确认。下一目标继续使用同一交接端点，后续多跳不需要手填私有地址。正在安装的请求返回 Pending 使管道可以服务其它来源，Hook 仍等待最终结果。命中由原 owner 生成真实执行停点，保存到同一 sample 的 `raw-native` 后才沿原 TF／重设防路径自动继续；保存失败保留停点。各来源原包共用原 `raw/checkpoints`，每包分别保存实际 PID、创建 FILETIME 和 session，源序号在整流连续。根进程退出后，已接管来源持续到原根 Ready 起算的时长到期、用户停止或整条链退出；结束先停止并排空各来源再发布终段。`transferHandoff.sources` 分别报告实例、Ready、会话、启动、丢失、结束和清退事实；每条 `admissions` 另报告当前 `nativeOwnerStage`／`nativeOwnerError` 与可用的 `nativeRecoveryFailureStage`／`nativeRecoveryFailureError`，用于区分原生 owner 故障和接管准入错误。拒绝、超时和未完成清退会令本轮为部分结果；交接失败后原 API 仍执行，参数和返回语义保留。源码新增独立 `NtCreateThread` 来源：仅从同 ABI 的 CONTROL 上下文获取请求初始 IP，不将 CONTEXT 指针本身视为入口；该新增来源尚未完成构建或现场验收。此路径尚不能承诺全部入口和任意多跳零窗口；已有 NX 范围可复用，未知目标仍重新核验 PID＋创建时间及内存。Qt／Light 使用同名选项，开始时冻结。

每条准入的 `handoffKind` 保留原请求类型。`entryObservation` 只有在同一目标 PID＋创建时间、实际 `instructionAddress` 精确等于该请求入口，且 `raw-native` 已封段核验成功后才填写；包含实际线程 TID＋创建时间、观察阶段、段号、记录序号及 SHA256。未观察到入口时为 `null`，不能拿 `armed` 或范围目录替代执行。它表示入口一致性，不证明该 API 导致执行。`nativePageAdvanceScope=target-owner-latest` 明确原 `nativePageAdvance` 是目标 owner 最后状态，不是每条准入各自的执行线程；同进程第二范围不能借此改写首范围的 `entryObservation`。此共享回执同时供 CLI、Qt 和 Light 使用。

内存操作完成后发现的 `handoffKind=4` 与写前请求设防的 `handoffKind=5` 都没有调度入口，`entryObservation` 保持 `null`；其 `rangeObservation` 独立记录同一目标强实例、已登记半开范围内首个已核验归档的实际指令观察，使用与入口观察相同的线程身份、阶段和原始坐标字段。没有观察时为 `null`。它只说明该范围内观察到执行，不证明写入字节已执行或该 API 导致了执行。`handoffPhase` 分别为 `after-memory-operation-before-return`／`before-memory-write`，原调度入口仍为 `before-execution-dispatch`。Qt／Light 接管详情分别显示范围观察与入口观察，不把目标 owner 最近一步当成每个范围的执行证据。

`requestOperationId` 区分同一来源向同一地址发起的不同交接；同一次 Pending 重连沿用原编号。Agent 的 `BehaviorAnalysis!TransferHandoff` 原包在结构化 `operationId` 中保存该编号，关联时同时核对来源 PID、创建时间和会话，不能只按裸编号跨来源匹配。一次内存操作覆盖多个私有执行区域时可产生多个交接编号。已有范围被改回执行保护时仍由原 owner 恢复 NX；在 Held 事件内恢复保护不释放该事件，也不消费继续或单步令牌。扫描以每次 ACK 的实际范围终点重新查询未覆盖尾部，避免系统合并区域后跳过相邻的新执行页。

自动接管中的来源随后通过 `CreateThread`、同进程 `NtCreateThreadEx`、APC 或上下文入口调度私有代码时，也复用同一调用前屏障自动追加范围。普通模块入口不发同进程交接请求；已有 NX 私有入口不因当前 X 位被去掉而漏掉复用。来源 Agent 保留原会话，真实新线程仍由原 debug owner 的创建事件纳入覆盖与恢复账。此接续仅覆盖已 Hook 的调度入口，不代表任意 CPU 写入产生的新区域都能自动发现。

`ResumeThread` 与直接 `NtResumeThread` 在恢复远程线程前，若原句柄允许读取当前 ABI 的控制上下文且强线程身份前后稳定，会检查实际 IP 所在私有执行区域，并以 `handoffKind=6` 走同一接管屏障。不依赖此前一定采集过 `SetThreadContext`，也不新增挂起计数。普通模块 IP、缺上下文权限或身份无法核实时保持原恢复调用；已被原 owner 设为 NX 的范围继续由该 owner 监控。上下文快照不证明线程原来已挂起、恢复已成功或该 IP 已执行；实际执行仍看 `entryObservation` 的真实归档坐标，不猜测 WOW64 的另一套寄存器。交接失败仍保留原恢复参数与返回值。本新增入口待对应 Agent 构建与本机实测。

远程分配、改保护成功后的新执行区域沿同一同步端点自动接管。`WriteProcessMemory` 和直接 `NtWriteVirtualMemory` 在原写入前先检查请求覆盖的现存 `MEM_PRIVATE` 或普通 `MEM_MAPPED` 执行区域（mapped COW明确拒绝），并等待该范围已 NX 设防及回读的成功 ACK，再调用原 API；该 ACK 不等于 Agent Ready，线程授权仍须在真实原生执行观察刷盘、回读后发布，减少已有目标线程在写入后、接管前执行新字节的机会。该调用前设防是对写入请求的观察，原写入失败也不会撤销已经建立的范围监控，不能据此认定写入成功。成功后仍只用安全读回的实际写入前缀补查当前执行页，不以请求范围补造实际写入。目标身份不稳定、缺实际完成长度、零长度或超出请求长度时不生成成功写入范围；本地内存写入不走此发现入口。调用前交接失败仍保存独立交接错误，原 API 按原参数继续执行。分配／改保护仍是操作成功后、Hook 返回前设防，尚不能承诺任意并发执行零窗口。本次写前屏障需对应 Agent 构建与实测覆盖，旧写后回执不自动适用。

同一目标的前一个 NX 事件正在内部单步时，下一范围保持 Pending，等待原 owner 关回保护并恢复同伴；不因暂时不能暂停而立即拒绝。追加范围引入的主动暂停须真实归还后才允许成功 ACK。用户停止后只保存已持有的执行停点，再撤销原调试／保护责任，不再自动开启下一次单步。最终清退成功不会掩盖采集中已报告的原生恢复失败，该次仍为部分结果。

原 owner 已报告 `firstRecoveryFailure` 时，即使该目标 Agent 仍 Ready，也会在该实例的在途准入结束后停止其递归采集，并沿原成员恢复账执行单成员清退。该实例本轮不再接纳新交接；其它实例继续采集。`failedTargetRecoveryRequested` 表示已请求恢复，最终是否归还资源仍以该目标的 `clean` 和原生恢复错误为准。

同采样网络归档的 `processAttribution` 区分已核验实例、端口表 PID 线索及原生 PID 线索。Qt／Light 网络记录详情显示这一归属等级及原来源绑定，Raw Socket／WFP 不再因缺少 ETW 描述符而显示为未知来源。PID 线索没有事件时创建时间时显示未知，不把保留零值或采集目标窗口当作强实例证据；CLI 的 `analyze network-read` 保留原字段供同口径对账。

项目历史查询的采集回执在已有 API／ETW 内容旁附加 `network`：顺序核验同 sample 的网络检查点链，输出独立 `status`、`lastVerifiedOrdinal`、`verifiedRecords`、`failedOrdinal`、`detail` 及最近256个包的 `rows`。网络段号不随主流查询段号改变；单次最多读取128个已发布网络段，达到预算标记 `verified-prefix-only`。没有网络检查点时省略该对象，成功空网络段仍返回独立回执。每条记录保留 `raw-network`、原段号、序号、偏移和PID归属等级，端点的 `addressNetworkHex` 为网络字节序十六进制地址；完整通信字节仍通过 `analyze network-read` 的精确记录读取。Qt／Light 事件总览复用同一网络链读侧，按来源保留近期窗口，不把跨来源记录序号或未校准时间当作全局顺序。

自动转移监控在登记范围首次产生真实执行停点时，会在原 owner 放行前提取该范围的内存载荷。调用原集合的内存快照能力，将实际范围写入同 sample 的 `raw-memory`，不再按固定64页拆段；`transferHandoff.memoryPayloads` 保存范围、强实例、对应 `raw-native` 停点坐标、各内存段 ordinal/hash、实际读取字节和失败状态。该结果仅表示执行范围内实际读得的字节，不表示已经识别为 shellcode。部分读取、读取失败、取消及归档失败均保留真实状态，并进入采样不完整回执；原 owner 继续按原恢复责任收尾。已有内存读回与导出入口可使用目录中各段 ordinal，不将多段自动合并为一个无来源文件。

映像写事务和转换后的执行绑定分别保留来源：`breakpoint.imageWrite` 继续返回原写观察，CLI 切换到执行模式（页写模式为 `false`）也不删除该只读事实。转换回执保留原停止组及写事务来源；转换本身不产生执行证据，同一 Held 中转换前的写后 TF 不能据此投影为新的执行命中。Qt 最近写事务与最近执行停点独立保留。可用的只读条件字段及 Unknown 规则见原生映像写入条件；映像页写模式的自动 `--condition` 仍不支持，字段接线不表示已开放条件自动继续。上述源码能力尚待本轮必要构建与完整实链覆盖。

精确映像入口转换后的首次真实执行停点同样复用该通道，范围为入口所在页与绑定时冻结映像区域的交集，不自动扩到整个模块。`policy=first-execution-stop-per-image-binding`、`rangeOrigin=image-entry-page-within-bound-region` 和 `imageBindingRevision` 说明原owner的映像绑定来源；原私有NX范围仍为 `first-execution-stop-per-registered-range`。`contentObservation=execution-stop-snapshot` 明确字节采于停点，不代表写API缓冲区或写入时的完整内容。`WriteProcessMemory`／`NtWriteVirtualMemory` 的原包另存调用、请求及可读的完成范围等事实；当前没有逐次保存全部写入缓冲区，未触发执行停点的写入及被覆盖的中间版本不由该策略保留。

单目标与执行集合的活回执在 `breakpoint.imageExecution` 中复用 `raw-native` 的精确映像绑定文档：绑定代次、冻结区域和保护、线程范围、有限入口字节，以及 `mappingContinuity=visible-attributes-only`。没有精确映像转换时为 `null`；单目标的 `siteKind=image-exact-address-execution` 区分原普通模块／RVA的 `image-execution`。这些字段只说明原owner已发布的绑定，不是新控制令牌，也不代表运行期连续映射或内容版本保证。

原硬件断点准入因已有DR槽或TF拒绝时，`breakpoint.debugConflict` 保留拒绝当时的原线程TID／创建时间、DR0至DR3、DR6／DR7及EFlags，`hardwareSlotsEnabled`／`trapFlagSet` 分别说明原检查命中哪种状态。自动接续回执的准入及目标目录同步发布 `nativeDebugConflict`。这些值来自原安装事件中的同一次上下文读取，不额外暂停、不清除外部调试状态、不自动重试，也不据此认定状态由哪个调试器产生；旧失败缺少这些值时仍保持未知。

`analyze network-read` 的记录同时输出 `captureLayer`、`payloadState`、`producerCapturedLength`、`sourceTruncated`：分别表示实际捕获层、内容状态、生产端保留长度及来源截断，不从当前预览长度推断完整捕获。来源时钟另有 `sourceTimeDomain`（`filetime`／`qpc`）和 `sourceClockId`。网络归档的损失记录将本地采集邮箱丢弃写入 `queueDropped`、来源游标缺口写入 `sourceLost`，各段只提交尚未归档的增量；不再合并成一个来源丢失数。旧档既有计数保持原样，不凭历史总数拆分。

返回窗口的每条报文用同记录流元字段求值原文行为规则：`behaviors` 保留全部确定命中及依据，`ruleDiagnostics` 保留Unknown、不支持声明和预算原因。根部 `rulePresetSet`、`ruleSourceSha256` 标明当前规则身份；`ruleConfigError` 非空仍可读取已核验原报文。规则不从字节猜域名、不解密HTTPS，也不把PID线索升级为强实例。`archive inspect ... raw-etw ORDINAL graph` 的ETW观察同样返回 `observedFields`、`behaviors` 和 `ruleDiagnostics`，并以 `etwDecode` 独立报告元字段、载荷、扩展项及布局完整性；旧档字段缺失时只发布已知报头，不用截断载荷重新解码。API活采、原生会话和桌面共享回执中的 `rules.latest`／`rules.recentBehaviors` 同样在原记录下保留 `ruleDiagnostics`；未知诊断不作为确定命中，行为窗口也不代表全部采集事件。

CLI 网络回读的 `loss` 返回本段正文中已核验的队列丢弃、来源损失、未量化标志及计数饱和标志；Qt／Light 的网络检查点详情同步呈现损失。成功回读只表示材料完整可读，不等于来源没有丢包。旧段使用相同正文格式回读，不新增或改写历史检查点文件。

网络采集在原进程句柄核验成功时保存可选 `processImage`（PID、创建 FILETIME、路径与名称），随同段 `targetWindows` 归档。`network-read`、API 回放和统一历史事件只在原强实例或唯一匹配的已采时间窗口内返回 `processName`、`processImage` 和 `processNameStatus=recorded-target-window`；缺失资料的旧档保持 `not-collected`，不查询当前同 PID 进程。名称只是已采目标资料，报文的 `processAttribution`／`identityStatus` 保留原强度；弱 PID 线索不会因此取得强实例归属或实时控制资格。

普通 EXE 可用 `analyze breakpoint session --exe PATH --launch-suspended --confirm --disposition resume-detach --input jsonl` 启动并停在入口；可选 `--rva RVA`，省略时使用 PE `AddressOfEntryPoint`。不要求合作导出。原主线程创建时挂起，原 owner 在 `CREATE_PROCESS_DEBUG_EVENT` 核验实例并设置入口 DR0、登记线程，回读 Armed 后才释放一次初始挂起。`control.launch` 区分创建挂起、所有者附加、入口武装、初始挂起释放和诊断；`earliestTlsCovered=false`、`apiAgentReady=null`。此入口不覆盖此前 TLS／loader，Agent部署与Ready须看独立API回执。失败仅撤销本次尚未释放初始挂起的自有启动，不操作已有实例。

`analyze api-evidence launch` 的起点可使用 `--exe PATH` 或 `--powershell-command TEXT` 二选一；PowerShell 模式自动选择系统 `powershell.exe`，首次和追加均接受最多10,000个UTF-16代码单元且不含NUL的原脚本。固定短启动器以UTF-16LE Base64传给`-EncodedCommand`，从仅本次子进程环境中的`KSWORD_BEHAVIOR_ANALYSIS_SCRIPT`读取原文，解析后移除该键再调用脚本，避免`CreateProcessWithTokenW`的1,024字符命令行上限；不修改宿主环境、不写临时脚本、不改执行策略。启动映像以只读句柄固定，允许系统映像的合法硬链接，并保持实际路径核对及禁止写入／删除共享；项目文档和归档仍采用原单链接约束。`--arguments TEXT` 直接作为目标参数（包含空格时整体加引号，允许以 `--` 开头），`--administrator` 请求实际提升令牌，`--explorer-parent` 使用 Explorer 原生父进程属性，`--hold-at-start` 在 Agent Ready 后继续保持入口主线程挂起。未指定 `--administrator` 时，即使 KSwordCLI 以管理员运行，也会主动取得普通令牌降权启动；无法取得普通令牌时明确失败，不继承宿主管理员身份。该规则也适用于不带其它选项的 `--exe` 调用及同采样追加映像。三个布尔选项默认关闭；`--exe` 与 `--powershell-command` 互斥，PowerShell 模式不能同时提供 `--arguments`。

需要自动进入 API 采集时使用 `analyze api-evidence launch`，不必另查 PID 或手动附加。后端先沿上述普通 EXE 入口停止，在真实原主线程入口额外持有一次挂起，再由原调试 owner 恢复断点并脱离；显式装载同目录正式 Agent，确认 SessionReady、HooksInstalled 和有效覆盖后才归还本次额外挂起。`launch` 回执分别保留实际实例、`entryHeld`、`agentReadyBeforeMainResume`、`initialMainSuspendReleased`、`bootstrapClean` 及失败阶段；这仍是入口之后的覆盖，不包括更早 TLS／loader。入口交接或 Ready 失败只撤销本次自有启动，未完整步骤不会显示为完成。可与 `--auto-transfer` 同时使用，最终原包仍由同一采样的 `api-evidence replay` 读取。

三个实时 API 入口可加 `--network-traffic raw-socket|existing-wfp`，直接使用既有“网络→流量监控”的原始抓包服务或已开启 WFP ring。网络来源在配置发布前启动；普通 EXE 路径先开网络源，再由 Ready 屏障恢复主线程。网络邮箱由原 API worker 轮询，串行写入同一项目、同一 sample 的 `raw-network/checkpoints-network`，不申请第二 writer。启用 `--auto-transfer` 后，私有执行目标通过强实例准入时即加入同一网络来源，早于调用前成功 ACK；根进程退出后继续采集已登记目标，整条 API 链结束时统一清退。`networkTraffic` 回执包含实际包数、保留字节、段号、源状态、清退、丢失及 `targets` 采集窗口；窗口的创建时间与起止时间只说明筛选范围，报文仍为 PID 归属线索，不声称事件时强实例，也不解密 HTTPS。`analyze network-read --project PATH --sample UUID` 可在停止后回读正文及检查点目标窗口。权限或来源失败独立进入部分结果。省略选项不启动抓包，`existing-wfp` 不擅自开启或关闭全局抓包。Qt／Light 在原 API 参数区选择同样来源并冻结到本轮请求。`elapsedMs` 包含各来源清退及封段，`intervalElapsedMs` 保留原根 Ready 起算的采集区间。

`network-traffic` 复用“网络 → 流量监控”的 `TrafficMonitorService`／已有 WFP ring。`raw-socket` 沿用接口可见性及4096字节正文上限，不保证本机回环可见；`existing-wfp` 只读已经启用的来源，不启停或重置全局捕获。报文按现有 PID 线索筛选，`endpoint-table-hint/native-pid-hint` 是弱归属，创建时间保持0、对象ID留空；请求目标的强实例单独保留。检查点记录来源就绪、包数／字节、丢失、端点、来源时间／序号、flags、截断和正文散列。归档仍用原项目唯一writer，同一sample不得并发写入。退出0要求已归档真实包字节、正常结束、清退完成且已知损失计数为零；3为项目／归档错误，5为来源不可用，6为未观察到包字节、中止或部分结果。`trafficObserved=false` 的空结果即使 `sourceReady=true` 也返回6，不推断目标没有通信。覆盖率始终为 `unknown`，`sourceLossUnquantified=true`，HTTPS解密后置。`reason` 始终记录生命周期责任：未调用启动为 `not-started`，参数／项目／目标校验失败分别为 `invalid-plan`、`project-not-open`／`project-read-only`、`target-open-failed`／`target-identity-failed`，已有网络尾部或来源身份失败分别为 `network-tail-failed`／`source-identity-failed`；来源启动失败为 `source-unavailable`，归档失败为 `archive-failed`，不会留空。

CLI的 `api-evidence capture/attach/launch` 三捕获入口在启动前登记稳定的拥有型receipt；正常返回和异常展开都须等原receipt的 `CleanupComplete()` 确认，才归还原项目writer和写租约。等待不自动重试失败磁盘事务；新一次Ctrl+C／Ctrl+Break只触发一次显式 `RetryCleanup()`。当前 `cleanup`（进度订阅时另有 `api-capture-cleanup`）独立报告恢复状态，其中handoff是当前冻结值，不改首次采集终态、首次transferHandoff或已封API终段。Handoff的Seal只断开外部回调，仍保留原writer以补完pending的raw-native异常事务；不重新Open项目、不新建sample。源码说明与后续构建、运行结论分别记录。

最终 `startup` 保存最后真实到达阶段及其 `elapsedMs`，失败或取消不把最后阶段改成 Ready，清退期晚到的安装包也不追认启动成功。原生同采样 `control.api.capture` 的 `capture.startup` 使用同一投影。已连接采样的终段保存 `startup` 供历史回查，不授予新控制资格。Qt／Light 在原采样回执刷新内显示同一启动事实；本次扩展尚未构建或运行。

CLI 的 `lifecycle` 将请求的 PID＋creation、`identityVerified`、最后启动事实、`failureStage/failureError` 和清退事实分别保存。`outcome` 区分 `cancelled-before-start`、`cancelled-before-ready`、`cancelled-after-ready`、`agent-load-failed`、`ready-failed`、`target-exited-before-ready`／`target-exited`、`worker-exception`、项目或准入失败及正常时长结束。创建／采集前已收到取消时不启动目标、Agent或配套来源；如果 sample 已登记，仍返回原 sampleId。回调异常会退出业务轮询并沿原控制器停止、排空，不在清退轮询中反复调用失败业务。附加已有进程只清退本轮观察责任，不终止该进程。已连接 API 终段保存当时的 `lifecycle`；缺终段或旧档没有的事实保持未知。

启动路径单独用 `launch` 判断对象处置：创建前取消不会产生目标；创建后尚未归还入口交接挂起时，取消、Agent／Ready 失败及异常均终止原创建句柄所指对象，并等待原对象退出。Ready 关闭回调不能自动放行未交付主线程，结束 `--hold-at-start` 也不等于用户继续。`initialMainSuspendReleased=true` 后停止观察只恢复／脱离，不终止目标。`identityVerified` 表示从保留创建对象核对了 PID＋creation；`terminationRequested`、`terminationSucceeded` 和 `processExited` 分别表示本层终止请求、系统接受与原对象退出确认；若原 owner 已先行撤销未完成启动，前两项不补造本层调用。`exitCode/exitQueryError` 保留退出查询结果，`cleanupAttempted/cleanupComplete/cleanupError` 独立于启动首错 `stage/error`，也不替代 API 的停钩与排空事实。

重开归档后，`sample status SAMPLE_ID capture ORDINAL` 或 `sample.query` 启用 `includeCapture` 并选择终段时，`captureArchive.terminal.startup` 返回已核验终段里的原快照；旧档没有该字段时为 `null`。Qt 的归档记录详情和 Light 原有详情文本保留同一历史启动回执，复制与导出沿原详情来源。快照只随完整终段发布，缺标记或坏尾不能从未提交内容补出启动成功；回放不查询当前同PID进程，也不恢复控制权。

清退时，`stopMarkerWritten` 表示控制端已发布停止标记。`hooksRemoved` 表示收到本会话的停钩回执，`cleanPipeEof` 表示管道在原包边界正常结束。未建立连接时后两项为 `null`。目标退出后，CLI 仍会在清退时限内读取已连接的管道，并保留异常读取或截断末包的 `pipeError`。不能单凭 `cleanupComplete` 判定 Agent 确认停钩。`coverageRevision` 是最近完整读回的覆盖快照修订，`requiredFinalCoverageRevision` 仅在停钩回执声明时有值；`coverageSnapshotCurrent` 为真也不意味着所有 Hook 均安装成功。

`targetExit` 保存同一原进程对象的退出事实：`pid`、`creationFileTime`、`exited`、`exitCode` 和 `queryError`。仅确认原句柄已终止后才读取退出码；尚未退出或读取失败时 `exitCode` 为 `null`，成功读到的 `0` 与 `259` 都保留为实际码值。退出码不说明自然退出、外部强退或异常责任。三端共用后端，并将相同 `processExit` 文档保存到 API 终段 `source`；传播来源的进程回执另保留 `exitCode`／`exitCodeError`。历史回放只读当时已归档的值，旧归档缺字段保持未知。此字段不替代 `hooksRemoved`、管道排空或采集完整性。

`api-evidence replay` 的 `targetExit` 来自同一个通过身份、原包前缀和摘要核验的终段；读端再次核对原 PID／创建代次、退出布尔值和 DWORD 码值，拒绝身份冲突或“读码成功与失败同时成立”的损坏回执。尚未封终段的前缀及旧归档返回 `null`，不查询当前进程补值。

`analyze api-evidence replay --coverage 1` 读取同采样的独立 `raw-api-coverage/` 与 `coverage-checkpoints/`，使用该流自己的 `--after` Stored 游标，`--limit 1..100` 与 `--packet 1` 沿用原分页语义。读侧核验原段、SHA、前序、来源 PID／创建代次／会话及原包；返回所有覆盖事件类型的行，不执行分类规则，禁止与 `--filter-file` 同用。行保留真实 `eventKind`、`snapshotRevision`、`snapshotIndex`、`snapshotCount`、`hookKind`、`coverageState` 和可选完整原包。旧采样没有该流时返回 `coverage-unavailable`／退出5，不从终档布尔值或live模型重建。新采集经 CLI、Qt、Light 共用writer原样保存已收到的 CoverageBegin／Item／End，独立归档失败使采集不完整而不改普通API原包。`finalSegment` 只证明归档已封终段；某一来源／revision是否完整仍须按原Begin、全部Items、End核对，不能由此推定Hook成功、排除原因、递归覆盖或噪声下降比例。

`api-evidence replay` 和 `replay-api-rules` 的 `archiveSource` 区分关闭文件导入（`closed-jsonl`）、合作管道采集（`cooperative-pipe`）及未记录来源的旧档（`legacy-unspecified`）；规则回放的文件跟随为 `jsonl-follow`。合作管道的 `sourceSequence` 是普通 API 包流水号。合作分段归档按全采样的 `rawSequence` 分页，每条线索另有 `rawSegment`。未见终段时返回 `readback-prefix`；后续段损坏时保留此前已核验的页，退出 `4` 并返回 `failedSegment`。来源字段来自已核验的归档声明，覆盖范围仍为 `unknown`。正式 `analyze api-replay`（`api-evidence replay`）的成功及有效前缀回执另附 `network`，复用同采样网络附属流的独立 `status/rows/watermarks`；未发布为 `null`，坏网络段保留 `readback-failed`，不覆盖 API 水位或改变 API 返回码。

合作采集在每段检查点发布后运行五类基础预置。`capture` 结束回执的 `rules` 给出预置版本、累计 `matchedRows` 和最近命中的 `segmentOrdinal`、`rawSequence`、`sourceSequence`。没有检查点时 `rules` 为空；规则求值失败时保留此前的匹配和已提交原包。`replay-api-rules` 的 `presetSet` 是实际回放版本，`recordedPresetSet` 是已核验的采集计划版本，旧档未声明时为空。规则命中只解释同一已核验原包的字段，来源覆盖仍为 `unknown`。

合作采集同时持续计算 `apiTransfers`，仅消费逐字节回读并发布检查点后的原包。四种专用 API 的结构字段用于关联同一来源会话、源/目标创建代次、稳定目标句柄身份及严格先写后创建的 QPC 顺序；请求线程入口须落在来源报告的实际成功写入半开区间内。`candidateCount` 为累计候选数，`recent` 保留最近 32 条、各自的写入与创建请求 `raw` 坐标及普通包流水号。`windowTruncated` 表示候选显示窗口已滚动，`evictedWrites` 独立报告至多 1,024 次最近写入的状态淘汰数。失败归档批次不产生候选，规则配置失败不影响此独立关联。`execution` 保持 `unknown`，创建请求和范围重合不证明实际执行或跨事件因果归因。Qt、Light 活采详情使用同一已提交回执，归档重开通过 `archive inspect ... graph` 回查各段的 `apiTransferCandidates`。

`apiApcTransfers` 使用同一已提交写入窗口，独立累计 `QueueUserAPC`、`QueueUserAPC2`、`NtQueueApcThread` 与 `NtQueueApcThreadEx` 的 AAAP1 请求返回。只有同来源会话、源／目标创建代次、稳定目标线程代次一致、写入返回 QPC 严格早于入队调用，且请求例程落在实际完成写入的半开范围，才保留候选。其 `recent` 同样最多 32 条，不挤占线程创建候选；`queueOutcome=accepted` 仅表示原接口接受入队，`delivery`、`execution` 均为 `null`。归档图页以 `apiApc` 显示原字段，以 `apiApcTransferCandidates` 显示分页中的候选及双方 raw 坐标。

`apiContextTransfers` 同样只消费已提交原包，并与前两类共用 1,024 次实际写入状态，独立保留最近 32 条上下文请求候选。`SetThreadContext`／`NtSetContextThread` 的 AACT1 必须报告完整目标线程代次、安全读取的 CONTROL 请求和接受返回；同来源写入严格早于设置请求，且请求 IP 落在实际完成写入范围，才记录双方 raw 坐标。`contextApplied`、`execution` 均为 `null`。归档图页的 `apiContext` 保留请求 IP／SP／flags／ABI，以 `apiContextTransferCandidates` 输出独立候选窗口；`apiSectionMap` 则分列请求与实际映射范围、原节偏移和输入句柄，不以句柄原位关联共享别名。新增部分均仅源码接入，待构建与实测。

`analyze condition-fields [--context stop|api] --json` 查询三端共用的静态条件变量目录，默认 `stop` 为原生停点，`api` 为同一归档 API 观察。不打开项目、目标或规则文件，返回变量名、真实规范字段、标量类型、可绑定性、双语定义及来源；不可用成员的规范字段与类型为 `null`。可绑定不表示每次事件都已采得值，缺失保持 Unknown。v3 支持 `$root.member`、`//` 和 `/* */` 注释，保存原文并保留 UTF-8 诊断偏移。表达式准备与求值在宿主 EXE 中进行。

v3正则可写 `Regex.IsMatch(api.name, "Write(File|ProcessMemory)")`，已采名称集合可写 `Regex.AnyMatch($stack.Symbols, "System")`。同义的有限C#集合写法为 `$stack.Frames.Any(frame => Regex.IsMatch(frame.Symbol, "System"))`；成员 `FunctionName` 等同 `Symbol`，`ModuleName` 等同 `Module`，只开放这一个lambda形态。栈深度可组合为 `$stack.Depth > 10UL && Regex.AnyMatch($stack.Symbols, "System")`。三端共用解析器、类型准备和求值。API仅在同记录有匹配原包、进程创建代次及会话的 `stackNames` 时取得名称输入；活采由EXE复用原R3本地解析缓存，Agent不解析符号，`stack.resolvedTime`是独立解析观察时间。旧档没有名称时不查询当前同PID补造；逐帧缺名或栈范围不完整且无命中时保持Unknown。

模式限1024字节ASCII，支持字面量、`.`、`^/$`、`\b/\B`、分组 `(...)` 与 `(?:...)`、`|`、字符类及范围、`* + ? {n} {n,} {n,m}` 及其懒惰写法、转义标点和 `\d/\w/\s`，单字符环视 `(?=x) (?!x) (?<=x) (?<!x)`，以及模式开头的并列条件 `(?=.*甲)(?=.*乙)`。不支持的Unicode模式、回溯引用、多字符环视和占有量词在准备时返回 `expression-invalid-regex`，不静默改变模式。匹配采用区分大小写的搜索语义；非ASCII输入保持Unknown。程序准备一次并共享，匹配无堆分配，消耗原谓词工作预算；耗尽仍为原 `budget` 故障。同快照任意已知帧命中即可为真；没有命中但缺符号、展开失败或截断时保持Unknown，只有完整且各帧名称均已知时才能判假。

`analyze api-rule-catalog --rules PATH --json` 可在应用前只读验证编辑或导入的同格式JSON，返回指定文件的实际目录和原字节摘要。它与Qt／Win32管理器共用解析器；文件大小、规则条数及求值输入行数不设固定准入门槛，容量按实际原字节及平台可表示范围推导，实际分配失败、溢出与谓词工作预算分别报告；无效文件返回退出码4及`configError`，不回退到正式配置，也不改写任何配置或活动采样。省略`--rules`继续读取EXE同目录的正式profile。成功回执另有 `warnings` 数组，列出不影响运行的提示，例如 `rules-profile-ambiguous-family/<分组>/<分类>`：同一分类被多条分类规则同时匹配时，求值按文件里先出现的一条处理，不拒绝整份规则。`displayText` 与 `severityOverrides` 里没有对应规则或写错的条目同样只记提示（`rules-profile-invalid-sandbox-display-text/<ID>`、`rules-profile-invalid-sandbox-severity/<ID>`），该规则沿用来源原文。

规则选择：规则文件根对象可写 `"disabledRules": [规则ID, ...]` 与 `"disabledSources": [来源ID, ...]`（来源ID如 `sigma`、`ksword-sandbox`）。停用的规则仍出现在目录里，条目带 `enabled: false`，求值时跳过；来源规则包里的 Sigma/YARA 规则同样按规则ID或来源ID停用。回执的 `disabledRules`、`disabledSources` 列出实际生效的停用项，`disabledRuleCount` 是不运行的规则条数（含来源规则包）。分类规则决定每条调用归到哪一类，不能停用，写进列表时忽略并提示 `rules-profile-disable-classification/<ID>`；找不到对应规则的ID提示 `rules-profile-disabled-rule-unknown/<ID>` 或 `rules-profile-disabled-source-unknown/<ID>`，列表类型写错提示 `rules-profile-invalid-disabled-list/<键名>`。这些都只记提示，不拒绝整份规则。

API 栈变量的 `count` 表示实际保存的帧地址数；`depth` 仅在预算已知、采集成功且未截断时为已知值。旧 KST1 栈缺少完整性元数据，不能把前8帧当作完整深度。栈模块名、函数名、集合遍历及正则函数当前尚未提供。增加条件不会让目录查询采集或解析符号；目录中的不可用条目仍须补足真实输入后才能使用。

规则目录、合作采集和 JSONL 跟随的规则回执另有 `sourceSha256`，对应本轮实际解析的文件原始字节。采集计划保存 `ruleSourceSha256`，后续各段沿用同一冻结计划。`replay-api-rules` 返回当前 `sourceSha256`、归档中的 `recordedSourceSha256` 和 `matchesRecordedRules`；相同版本名但内容改变时匹配值为 `false`，旧档没有摘要时后两者为 `null`。规则加载失败时摘要为空，不中止独立的原包归档；文件修改仅影响下一轮加载。

`api-rule-catalog --json` 不需要项目。程序从自身目录下的 `profiles/behavior_analysis_api_rules.json` 加载规则，`profiles` 分别列出 `grouped` 和 `by-category` 的分类预置，`behaviorRules` 列出共用的附加释义，`sandboxRules` 保留六条兼容转换的 `api.call` 分支。`sandboxOriginalRules` 的 `title/titleZh/summary/summaryZh` 使用产品显示文案，`originalRule` 保留601条来源原声明、原名称和原释义，来源身份及逐条准备诊断同时保留。可选 `sandboxOriginalRules.displayText` 按来源原ID覆盖这四项显示文本，不参与条件求值；未知ID或缺少任一非空文本使校验失败。原条件及来源 `fileSha256` 保持，整个配置的 `sourceSha256` 随文案变化。原条件不逐条翻译，同一来源原ID由原文引擎优先。目录同时给出 `expressionProfile`、兼容字段名列表 `fields` 及字段类型、来源、缺值质量的 `typedFields`。缺失、超限、JSON损坏、版本不符或表达式字段不匹配时返回 `rule-profile-unavailable`，不使用替代规则。声明可装载不代表输入齐全：API、ETW和网络只提交同记录已采字段，未采字段、不支持语法和预算耗尽保持Unknown，只有确定True进入 `behaviors`。数值边界保留JSON十进制token，不改为字符串或舍入整数。旧转换支持目录仅描述六条兼容转换，不代表原文引擎的新支持范围；字段及限制见[规则模块说明](../KswordCLI/BehaviorAnalysis/Rules/README.md)。

来源旁包另由目录的 `sourceRules` 返回完整准备目录、包 SHA、`loadError` 及 `inventoryUnsupportedRules`，后者是未转换库存，不算每个事件的求值失败。Sigma 仅接真实已核验 `process.start / ksword-etw-v1`；API 创建请求不代替它。`analyze memory read` 的 `sourceRuleAnalysis` 与 Qt 历史内存技术报告共用自有 YARA IR 内容判断，仅分析实际选中且完整的归档范围，缺页、预算和取消保持 Unknown；内容命中不表示执行。缓存每次读取两份文件原字节，旁包变化不会复用旧成功。详见来源规则接入。

v4 规则按 `all-known-true` 求值：`matches[].behaviors`、原包 `rows[].rule.behaviors`、采集进度和终态 `rules.latest.behaviors`／`rules.recentBehaviors[].behaviors` 保留同一原包的全部确定真命中，旧 `behavior` 继续保存首条兼容摘要。每条导入命中的 `source` 给出 `id/version/ruleId/fileSha256/scope`，并保留原摘要和支持／未支持事件范围等来源元数据。现有 `behaviorMatches` 仍按带行为的原包行计数，最近32行窗口内部的规则命中不另行裁剪。`sandbox.api/operation/operationName` 为本次 Strong 业务返回的精确导出名 ASCII 小写，`sandbox.details` 为截断质量前缀，缺失或不完整条件保持 Unknown；不跨事件补字段，也不由规则标题推断注入、规避、执行或样本归属。系统 ETW 未支持，自有 Agent 生命周期不替代它。

文件为 UTF-8 JSON。每套分类须为一条已核验 API 观测给出唯一命中；返回释义按文件顺序取第一条匹配。修改条件时更新 `presetSet`，新版在下一次采集或回放生效。正在进行的采集继续使用启动时读入的版本。规则配置加载失败时，合作采集和 JSONL 跟随仍归档原包，并在 `rules.configError` 报告诊断。源码构建会将发布配置复制到目标目录。

`replay-api-rules` 支持单段导入及最多 128 个连续已提交的 API 跟随段。默认使用 `grouped` 两组预置，可用 `by-category` 切为五类细分。`--rows` 默认为 `clues`，只评估归档线索；`calls` 另外评估业务目录能识别的其它调用，包括文件删除与改名、注册表键创建与删除、网络连接、互斥体和 COM 创建，返回的 `rows` 字段标明本页范围。`--offset` 是所选范围内从零开始的偏移，`--limit` 默认为 25，范围 1–100。使用上一页的 `nextOffset` 继续。返回段号、块号、原始序号、记录及原包偏移。后续段无法核验时返回 `verified-prefix-only` 和退出码 `6`。报告将采集覆盖标为 `unknown`。

匹配行可附带 `behavior`（规则 ID、证据级别和释义），沿用该行原包坐标。例如明确记录 `WriteProcessMemory` 返回失败且状态为 `ERROR_ACCESS_DENIED` 时，证据级别为 `reported-api-return`，仅解释 API 报告的访问拒绝，不确认目标实例、写入量或调用意图。缺返回字段或状态不匹配时省略 `behavior`。

`network-capture` 用 `process identity query --pid PID --json` 返回的创建 FILETIME 锁定已授权的本机进程。采样时长为 100–60,000 毫秒，最多保存 256 条回环流元数据。系统必须接受指定 PID 和事件的 ETW 筛选。归档核验完成后，用 `records` 返回的 `recordSequence`、`recordOffset` 及采样 ID 调用 `archive inspect SAMPLE_ID raw 1 network SEQUENCE RECORD_OFFSET`。记录的 `payloadState` 为 `metadata-only`，`bytesHex` 为空，采集覆盖为 `unknown`。

`memory watch` 单次运行只持有目标进程的查询、读取和等待权限。请用 `process detail basic query --pid PID --json` 核对 `creation-time`。单次可读 1–65536 字节、2–64 份快照。相邻读取至少间隔 10–1000 毫秒，默认采样 20 次、间隔 100 毫秒。身份不匹配、读取失败或发现映射变化时结束观测。返回的区间为相对起始地址的字节偏移，未显示的区间另计数量。写入来源与执行状态为未知。同属性重建或在两次读取之间写入并复原的内容可能漏过。命令无需驱动或目标 Agent。

每轮的 `threadObservation` 单独记录线程枚举时间窗。可核对身份时保留 TID 和线程创建时间；`newly-observed` 指首次观察到该实例，只有原线程句柄确认终止才报告 `exited`。身份无法确认报告 `unknown`；每轮最多检查 64 个线程，超出时标记 `limited`。这不是停点，线程观测和字节差异不构成写入归因。

`memory track` 的 `--size` 接受正64位字节长度；`--samples` 为至少2轮、可由无符号32位整数表示的有限轮数，默认20轮；间隔仍为10–1000毫秒，默认100毫秒。不设固定页数、64轮或16条差异区间额度，保留全部实际差异。页数无法由既有无符号32位字段表示、地址或容器表示能力溢出时明确报错，不截断；实际内存分配失败报告 `ERROR_NOT_ENOUGH_MEMORY`，轮内失败保留已完成页前缀。取消在逐页之间合作生效，不打断原生读取。有限命令按实际轮数增长输出，超过32位的累计计数使用十进制字符串无损输出。按页返回映射观测代次、实际读取的范围和 SHA-256、QPC 读取窗口、绝对地址差异区间和覆盖缺口。`--confirm` 确认目标为明确授权的自有进程；后端拒绝跨用户或会话。无法读到的页不作为零或无变化；完整读取退出 `0`，有部分观测退出 `6`，原生失败且无观测退出 `3`。这是一条独立 CLI 命令，不修改项目或目标；执行未采集，写入者未知。两次采样之间短暂变化或相同属性重映射可能漏过。

`memory stream` 使用同一只读范围和身份检查持续交付结果，不设固定页数或差异区间额度，轮数保持无限（`rounds=nullopt`）。单帧传输字节预算仍适用，帧超出预算会停止采样并报告 `memory-stream-output-unavailable`。`stop`、输入结束、目标退出或来源错误都会结束采样。`summary.inputIssue` 保存输入诊断和可用的字节偏移。输出暂时阻塞时保留一帧，并继续接收停止指令。stdout 断开或写入超时会停止采样，并在 stderr 输出 `memory-stream-output-unavailable`，进程退出码为 `3`。`--interval-ms` 设定两轮之间的最短等待，归档由调用方负责。

`memory snapshot` 要求已有项目，使用 PID 与 `--creation-filetime` 冻结同一真实进程句柄，不设固定页数额度，只读一次，不暂停目标；地址／字段表示能力、真实资源和归档格式预算仍须满足。没有 `--sample` 时按项目当前修订新建采样；指定已有采样时只追加新的 `raw-memory` 段，不覆盖 API/ETW 的 `raw` 主流；不设4096段累计门槛，追加前枚举真实目录，拒绝缺段或非法段名，再逐段核验全部已有段的SHA和序号链。只保留当前段及水位，不复制整档；真实uint64下一段号溢出或前链读取资源／容器容量失败明确报错，不跳过缺口。`--title` 只用于新采样。各页保存读前后映射、QPC 窗口、实际成功原字节及 SHA-256；失败或取消保留部分结果，缺失范围不填零。完整范围退出 `0`，部分范围退出 `6`，身份或存储错误退出 `3`。`plan.target.machineId/bootId` 为单次采集 UUID 作用域标签，不表示跨采集验证的系统身份。读取属于 live 非原子快照，不表示停点或完整进程 Dump。

`memory read` 与 `memory export` 的 `--ordinal` 均接受正uint64，无固定总段数门槛；到达请求段立即退出，不在UINT64_MAX之后回绕。`memory read` 在安全项目路径内从第一段到指定段核对连续序号、完整段封装、计划、页次序、字节散列及尾记，只保留当前快照；前链读取失败、资源或容器容量失败均返回错误，不发布部分成功快照，返回 `raw-memory` 段号与每页 `recordSequence/recordOffset`、`validLength`、失败页数量、QPC、整段 `sha256` 和 `completeRange`。`memory export` 只从同样已核验的归档取字节；默认导出完整所选范围，也可同时提供 `--base/--bytes` 导出被完整覆盖的子范围。跨不可读页或尚未访问页的范围直接拒绝，且不创建输出。输出父目录必须已存在，文件以新建方式打开，已有文件不覆盖；结果给出有效长度、导出文件 SHA-256 及来源段 SHA-256。

这里的 CRC／SHA-256 核验只证明归档内容完整及本次读取一致，不能认证外来文件的历史生产者。历史 `plan` 中的身份仅作证据说明，不能据此取得活进程句柄、停点令牌或控制权。存储格式见 [显式选中内存采样 v1](../schemas/behavior_analysis/selected-memory-v1.md)。

回读同时兼容原始计划与带可选 `readContext` 的计划，原样保留读取来源、阶段、错误及前后停点历史身份。`heldAtBothChecks` 与字节范围的 `completeRange` 分别报告；历史持有停点失效不会被改写成实时读取。带上下文的实时读取不允许携带停点令牌；声明两次均持有时，前后完整令牌必须相同且目标匹配计划。

两条命令的 `--observe-threads` 默认关闭。`track` 的 `data` 以及 `stream` 的 `start.data`、`summary.data` 用 `threadObservationEnabled` 报告是否启用。启用后，一轮内至少有一个页产生已核验的 `content`，才会使用原进程句柄附加 `round.threadObservation`（JSONL 中为 `round` 帧的 `data.threadObservation`）。部分读取、读后映射变化或散列失败时，`returnedBytes` 仍可用于诊断，不能代替 `content`。线程观察字段与 `watch` 相同。关闭、无已核验内容或轮次被终止时该字段为 `null`；正常完成的末轮仍按采样处理。停止、取消、退出和背压期间仅检查状态时，不补采线程。线程快照有独立时间窗，可能漏掉短命线程；不装载驱动、不修改或挂起目标，也不证明谁写入、哪个线程曾执行或命中停点。

`round.previousThreadObservationRound` 是前一次实际尝试线程快照的内存轮号，与 `ordinal` 编码一致。首次、关闭或本轮未尝试时为 `null`。前一次快照可能有读取缺口，须查看所指轮次的 `snapshotStatus`；跳过的内存轮不更新这个编号。枚举失败而目标仍在运行时，保留已有线程句柄供后续确认退出，但失败轮不作为判断新线程的完整基准。

`breakpoint session` 是独立活会话。启动模式接受明确授权的 EXE 和可选已加载模块的完整路径；默认模块是 EXE，只接受一个区分大小写的非转发导出名或由调用方确认的指令边界 RVA。子进程不继承 CLI 的输入输出。附加模式接受已运行目标的精确 PID、创建 FILETIME 与明确私有地址。最初的 `hello` 只报告启动或附加提交回执；用 `status` 等待 `breakpoint.state=armed`，或读取 `held`、命中线程和停止令牌。`continue STOP_ID STATE_REVISION` 继续该原生事件并保留断点，`quit` 或 EOF 先清退自有断点再解除附加，不代为终止目标。武装前的执行不在覆盖内。均不支持 WOW64、PDB 或 R0，异常退出后不保证恢复。

已有进程的私有地址及模块执行入口：

多实例执行集合的正式命令、站点格式和完整成员票据见执行断点集合。AAIM1 内存生命周期的只读范围目录、分页和显式草稿见私有执行范围候选。

集合 `--sites` 的 `schemaVersion:1` 站点对象新增可选 JSON 布尔值 `imageWritePages`。例如 `{"schemaVersion":1,"sites":[{"pid":7440,"creationFileTime":"134085245678901237","address":"140698833653760","rangeBytes":"4096","imageWritePages":true}]}`（全部实例及地址须替换为真实输入）。`true` 只允许 `address/rangeBytes` 整页范围：两者为规范正十进制字符串，起点和非零长度均须4096对齐且不溢出，与 `module/rva/exactExport/imageSha256/definitionId` 互斥；原成员owner核验实际 `MEM_IMAGE` RW／RWX页。地址站点省略该字段或为 `false` 时保持原私有单地址DR0／NX范围语义。Start和 `members-append`／`control.members.append` 共用 `ReadSites`，追加仍沿原采样及原成员身份，不新增命令。

集合映像页写前／写后事实可用原 `execution-save` 手动保存，或开启原 `--auto-save-execution` 后在原查询／步进回读时自动保存；两路复用原owner、原journal和同一 `raw-native` writer，严格写为 `native-image-write-v1`，不冒充执行进入或用户指令完成。要保留两阶段，先保存写前，再推进并保存新完成Held；两个event／stop独立，同owner写事务sequence关联，不补造错过的事件或未知字节。已支持单内存目标1／2／4／8字节MOV、整数读改写、交换及1字节SETcc；未知指令保持停止，真实TF完成并重新设防后新Held，再Continue才运行，写前不可Out。不覆盖任意指令、COW或目标改保护协调，不保证跨核无窗口期。完整schema及归档语义见执行断点集合；本批仅同步产品说明，控制在途构建不追建。

集合成员报告的 `control.breakpoint.imageWritePages` 给出原owner实际映像页写模式，`control.breakpoint.imageWrite` 保留原写前／写后观察，不作为执行观察。完整 `stopToken.breakpoint` 携带 `imageWritePages`、可空的完整 `imageWrite`、`explicitImageAddress`、`imageBindingRevision` 和 `imageEntryBytes`（最多16项的JSON UInt字节数组），保留映像转换后的真实绑定基线，供Continue／Save核对。`imageWrite` 原样往返事务序号、指令／故障／写入地址、实际线程TID／创建时间、before／after字节、推进支持、完成状态及解码错误；集合逐字段比较当前owner观察，并保留事件、责任、停止组、修订与冻结线程强身份核验。写后Follow-image把绑定改为执行用途时，原已完成写观察仍属于同一个Held事件，后续须用新绑定票据Continue；只有另一次真实执行命中才形成执行证据。REPL应复制当前回执的完整新 `replToken`，JSONL应携带当前完整新停止票据。旧形状仍可解析，但不补造缺失写观察或绑定基线，对需要这些字段的映像停点仍拒绝；可解析不等于可控制，不把旧令牌迁移到新绑定。字段同步不代表新增运行通过结论。

执行集合的模块站点尚未加载时，原成员 owner 可等待首次加载。`control.breakpoint.waitingForModule=true` 与 `installing` 表示尚无该站点执行覆盖；实际 `LOAD_DLL` 到达后完成精确路径、PE 位置、可选事件文件散列及现存线程登记才 Armed。关闭取消等待，已激活模块卸载后清退，不自动重绑；单目标入口默认行为保持。三端共用核心，本扩展源码待验。

保存的断点定义可带 `condition:{"expressionProfile":"predicate-expr-v3","source":"stop.tid != 0u64"}`。通过原 `project.save` 完整settings提交后，单目标 `--definition` 和集合 `definitionId` 从本轮采样冻结配置准备条件；省略手填继承，非空须与冻结原文相同，冲突或无效规则在附加前拒绝。无条件定义省略该字段，旧五字段形状保持。详见项目断点定义。

活执行集合新增 `members-append execution/N SITES_PATH confirm COLLECTION_ID`／JSONL `control.members.append`。JSONL携带当前session、`params:{sites:PATH,confirm:true}` 与 `expected:{collectionId}`；新文件使用原站点schema，无固定成员额度，同一采样内保留原成员、停点和writer，同一PID只能登记一次。新成员附加部分失败逐项保留，不替换已有PID或自动接纳后代；原128条重放流水也覆盖本命令。Qt／Light对应“追加表单目标到本轮集合”，详见上述专项文档。

`analyze execution-group session --hold-peers-on-hit` 在Start冻结“成员命中后暂停其他成员”。新断点经条件处理仍持有时，原查询逐项请求其它运行成员暂停；假条件继续，未知条件保持。主动暂停和步进停止不触发，同一事件只请求一次；所选继续不被同一旧事件撤销。`peerHold` 独立保留触发身份和逐成员暂停回执，当前Held须另读成员状态；不保证同时冻结。Qt／Light复用原执行集合参数页同名开关，默认关闭。源码已接，运行待验。

`analyze execution memory-range --project PATH --sample UUID --api-ordinal N --native-ordinal N [--after N --limit N] [--json]` 关联同采样AAIM1分配／保护成功输出与独立原生指令观察。两路从首段核验，API保留当前图读取器128段能力限制，原生段为正uint64、无固定总段数门槛；只保留请求的API观察页，分页默认100、最多4096，零匹配仍保留原`nextAfter`。真实资源或容器容量失败返回错误，不输出部分成功候选。要求源创建时间、稳定目标PID＋创建FILETIME及完整实际输出范围，实际指令起点落入该半开范围；Free／Unmap、失败及缺输出不匹配。输出保留两路坐标、散列和各自原时钟，不宣称调用导致执行、区域/内容版本、当前仍分配或MEM_PRIVATE。Qt／Light原生一致性树的“内存范围（映射／分配／保护）”使用同一核心，最近128条范围输入共享窗口、最多512个匹配结果；独立原生历史不受是否匹配影响。原`analyze execution map`仍只查询节映射；本扩展源码待验。

`analyze execution entry` 独立接受成功的AAIP1 `CreateThread/CreateRemoteThread/CreateRemoteThreadEx/NtCreateThread/NtCreateThreadEx/RtlCreateUserThread`；旧版 `NtCreateThread` 仅从同 ABI 的 CONTROL 上下文获取请求初始 IP，不将 CONTEXT 指针本身视为入口、已接受的AAAP1 `QueueUserAPC/QueueUserAPC2/NtQueueApcThread/NtQueueApcThreadEx/NtQueueApcThreadEx2`、已接受且含AMD64 CONTROL请求的AACT1 `SetThreadContext/NtSetContextThread`。`QueueUserAPC2` 在原调用前同步交接私有范围，特殊APC也不等原调用返回后才布防。要求来源创建代次、稳定目标PID＋创建FILETIME、目标TID＋创建FILETIME完整，且原生实际指令起点**精确等于**请求入口／例程／IP；不要求先捕获写入，也不退化为仅同进程、同页或仅地址匹配。本地请求还要求来源与目标创建代次相同，`CreateThread` 仅接受本地目标；`sameProcess=true` 明确区分本地新线程/APC/上下文接续，不将其计作跨进程转移。失败、缺字段、WOW64上下文及错误线程代次不匹配。原生进入尝试与单条完成保持原阶段，不把API接受或同地址观察解释为APC投递、上下文已生效、共同源时钟或因果。输出保留两路坐标、段散列、原时钟及请求字段；`writeObserved=false` 只表示本候选未绑定写入，不能解释为没有发生写入。

`analyze execution entry` 另接受 AMD64 AACR1 上下文恢复调用前请求（候选 kind5）及 AACB1 `CallbackPreEntry` 回调进入前观察（候选 kind6）；这是历史匹配类别号，不是 handoff 协议种类或 GUI 内部节点编号。AACB1 分别保留原注册者和本次 entry 的两套强身份（PID＋进程创建 FILETIME、TID＋线程创建 FILETIME）、各自 operation／UTC，以及本次 entry 的 `enterQpc`；两者须属于同一强进程、同一非零会话，允许不同线程或同 TID 的不同创建代次，不要求后来创建的 entry 线程早于注册 UTC。AACB1 的零 `enterQpc` 合法并原值保留。独立原生一致性只匹配本次 entry 的强进程、强线程及精确原用户 callback 地址，不用注册线程代替 entry 线程，也不比较跨源 QPC 先后。AACR1 的调用结果、耗时和最终恢复 IP，以及 AACB1 的实际执行、返回结果和耗时均保持 Unknown；匹配到独立 native 也不回填这些原始结果，不证明调用因果或授予 scope／实时控制。合法 32 位 AACB1 仍可在原 API 详情查看，不与 AMD64 原生执行匹配。

Qt／Light沿原归档后台读任务保存最近128条完整入口请求，独立于最近128条范围请求窗口；整段核验后才赋予API段摘要并发布。原生一致性树沿用线程创建／APC／上下文三个根，已有完整写入链匹配的同一请求/原生事件不另加无写入副本，其他精确入口匹配以空写入、原请求和完整原生文档呈现。三端不新增owner或采集循环；桌面总候选仍最多512条，状态中的“请求输入淘汰”包含两个窗口的淘汰数。`execution correlate/map/memory-range` 的既有判据不改变。此扩展仅源码接线，未构建、实测或GUI验收。

`analyze execution entry` 还接受 AATR1 `ResumeThread/NtResumeThread`。原包分别保存原恢复前读取的 IP、控制寄存器 ABI、原输入句柄、进程/线程创建代次、前后稳定有效位和原调用计数；读取 IP 不增加挂起，也不把读到的 IP 称为已执行。只有原调用成功、完整稳定身份、AMD64 可读 IP 且 `previousSuspendCount=1` 才参与精确入口一致性匹配：计数 0 表示调用前没有挂起，计数大于 1 表示成功后仍有挂起，缺计数或读 IP 失败保持未知。原生 `instructionAddress` 必须等于该恢复前 IP，线程创建代次也必须完全相同；不以目标 PID、同页或最后一次停点代替。候选 `candidateType=thread-resume`、`addressMeaning=pre-resume-observed-ip`，并独立输出 `observedIp`、`resumeContextArchitecture` 和 `previousSuspendCount`；兼容的 `requestedAddress` 在这一分类中只承担匹配地址，不是设置上下文的请求。Qt／Light 在原模型增加独立的恢复线程分类，保留旧根与网络/历史节点身份。旧包仍按原返回语义展示，不补造 AATR1 字段或关联。原调用消减最后一次挂起不证明目标已执行，历史精确一致性也不证明恢复导致取指；仅源码接线，待同批必要整合验收。

项目会话的 `api detail SAMPLE_ID ORDINAL RECORD_SEQUENCE [EXPECTED_SHA256]` 和 `archive inspect SAMPLE_ID raw ORDINAL graph` 还原样提供 `apiThreadResume` 规范字段文档，不要求先匹配任何原生执行。缺有效位的身份、IP 或计数为 `null`，`resumeOutcome` 独立保留原接口结果；所有 64 位数均为无损十进制字符串。恢复线程在原 API 线索树中独立归类，不混入普通上下文记录，不因此生成强对象关系或执行结论。

同一详情、图页与统一历史表的原包文档还提供 `apiProcessCreate`：仅通过 `ReadApiProcessCreateFields(packet)` 读取 CreateProcessA/W 同包 APC1，保留 `flags`、`creationFlags`、调用方及子进程创建 FILETIME、初始线程 TID／创建 FILETIME、原 `inputProcessHandle/inputThreadHandle` 位模式和独立 `succeeded`。数值为无损十进制字符串，缺身份有效位的字段为 `null`；旧包或损坏 APC1 的原包文档字段为 `null`，不从 PID 或摘要补造。`ready=null`、`execution=null`、`causalityConfirmed=false` 不因创建成功改变。Qt 传播图（kind5）与 Light 关系树／画布将成功且双方进程身份完整的同包记录独立显示为“进程创建”，初始线程仅表示子进程归属，不进入远程线程创建或现有五类执行关联；没有完整身份仍保留原包详情。此处为源码接线说明，构建及实机覆盖单独记录。

同一原包详情与图观察的 `apiCategory` 使用核验后的真实业务类别：`memory/thread/registry/process/loader/file/service/network`，不会把注册表或进程查询误归线程。可严格解码返回的记录另提供 `apiReturnObservation`：`succeeded`、原始 `returnBits`、`statusDomain`、可空 `status` 和具名 `parameters`。这些参数与正式规则读侧同源，不从当前现场或摘要推断；没有可解码返回时不发布该对象。`returnBits` 及无符号参数为无损十进制字符串，文本参数保留字符串，缺错误源时 `status=null`；`IsDebuggerPresent` 返回0仍为查询成功，AATR1恢复失败也保留具体Win32或NTSTATUS，不只保留失败布尔值。

原生单目标、双目标及执行集合条件共用 `stop.thread.enrolledAfterStop` 与 `stop.thread.enrolledThreads`（u64）：只取同一事件实际线程强实例对应的冻结原owner登记账。前者为登记时owner已发生的停点数，`0`是已知的首次停点前登记，不等于缺失；后者为该事件建组时绑定已登记线程数。来源缺失或实例不一致保持Unknown。可用 `isKnown(stop.thread.enrolledAfterStop) && stop.thread.enrolledAfterStop > 0u64` 选择首次停点后才纳入监控的线程；这不单独证明线程刚创建，也不把原绑定中的线程数解释为系统全部线程数。原数据写入字段 `stop.data.enrolledAfterStop` 保留原义，执行停点仍不补造数据写入字段。新接线源码待必要合并构建与定向验收，既有旧场景不覆盖该增量。

单目标、双目标和执行集合的活控制回执另提供可空 `threadEnrollment` 与 `stack`，与历史共用规范文档生成函数。登记保留原事件线程完整实例、`enrolledAfterStop`和`enrolledThreads`；栈保留同停点实际帧、可用模块/函数名和完整性诊断。两者仅是只读来源，不进入`stopToken/nativeSnapshot`固定控制票据，不会因复制或修改获得Continue或Step资格。

执行集合可用 `--project PATH` 新建项目，或 `--project PATH --open-project` 打开已有项目；两者都在附加前创建本轮新采样。REPL `execution-save execution/N TOKENHEX`、JSONL `control.execution.save`（空 params，expected 携 collectionId 和唯一完整 stopToken）显式保存当前成员执行观察到同采样 `raw-native`，不继续任何成员。`executionArchive` 分别报告真实项目/采样、事件、段号、written/flushed/verified、去重和首次追加失败；ManualPause 不构成执行证据。Qt 和 Light 执行集合入口同步提供项目草稿、保存动作及同源详情。新增接线尚未构建或实测。

执行集合的模块 RVA 站点支持可选 `definitionId`。它引用本轮采样冻结的启用 RVA 定义，要求项目、模块名及 RVA 一致，并继承定义的映像 SHA256；冲突或缺失在任何附加前拒绝。Qt/Light 提供相同字段；手工导出和私有站点不发送隐藏定义草稿。完整全局定义自动激活及 PDB 符号解析仍未实现。

执行集合的同采样API入口为 REPL `api-capture execution/N PID FILETIME DURATION confirm REPLSESSIONTOKEN [progress] [capture-progress]` 或 JSONL `control.api.capture`。JSONL params沿用明确 `sourcePid/sourceCreationFileTime/durationMs/confirm` 及可选 bool `startupProgress`、`captureProgress`；expected为 `{collectionId,sessions:[唯一完整sessionToken]}`。来源必须在集合全部成员以外，复用原项目writer和sample，Ready后采集1000–10000毫秒，CLI返回后再处理排队控制。`apiCapture/apiOwner` 保留采集、归档、清退及原目标前后回读；不Continue同伴、不自动保存执行事件。Qt/Light同步提供参数、确认、阶段、完整详情及关闭取消。新增接线未构建、未实测。

执行集合内存入口为 `memory-read execution/N ADDRESS BYTES TOKENHEX`／`control.memory.read`（params含十进制字符串address/bytes，expected含collectionId及唯一完整stopToken），以及 `memory-save execution/N TRACKING_EPOCH`／`control.memory.save`（空params，expected含collectionId/trackingEpoch）。读取沿原成员会话核对读前后停点，允许主动暂停；保存冻结原字节到本轮sample独立raw-memory，切换选择不改来源。结果独立保留逐页诊断、字节预览、savedSource及写入/刷盘/核验，同读取重复保存返回原段，真实追加失败停止后续写入。Qt/Light原参数页和worker同步接入，新增源码未构建、未实测。

执行集合的模块站点可选 `imageSha256`（64个小写十六进制字符），支持精确导出及RVA。每个原成员owner对实际模块基址对应的调试装载事件文件核验后才武装DR0；期望值在 `site.imageSha256`，实测成功值在 `control.breakpoint.imageSha256`，私有地址禁止该字段。不能取得原事件文件或散列不符只清退对应成员，成功成员继续保留。该新增集合约束仍待构建和运行。

执行集合也支持单成员 `control.execution.range.add`：`params:{address,bytes}` 用规范正十进制字符串，`expected:{collectionId,stops:[完整当前NX停点票据]}`。REPL为 `execution-range-add execution/N ADDRESS BYTES TOKENHEX`。它沿原成员owner追加明确整页范围，保留原停点和初始站点，无固定总页数额度，不继续目标；ManualPause允许追加。对齐、地址溢出、实际分配及系统资源失败分别检查。`canAddRange`、实际 `executionRanges` 和独立 `executionRange` 回执分列。该新增入口尚未实测。

集合单成员另可使用 REPL `rearm execution/N TOKENHEX`／JSONL `control.execution.rearm`（`params:{}`），以及 `follow-image execution/N ADDRESS TOKENHEX`／`control.execution.follow-image`（`params:{address:"规范正十进制uint64字符串"}`）。两者携带当前hello的session、递增 `execution/N` 和 `expected:{collectionId,stops:[唯一完整当前Held stopToken]}`，REPL复制完整当前 `replToken`；不接受裸PID、旧绑定或混合操作用的 `expected.sessions`。Rearm沿原owner恢复已有私有NX页保护，仍保持Held；Follow-image沿同一个Held成员owner转换到用户明确选择的可执行MEM_IMAGE精确地址，真实映射、线程、第二活动site和回滚仍由原owner核验。`imageWritePages` 是写监控，不能冒充NX或精确映像执行。两者均不Continue／Step、不求同伴条件、不自动保存原事件；转换不改变原写入观察的含义，后续另行Continue并真实命中才形成执行停点。使用回执中的新完整票据及映像绑定基线提交后续动作；同ID只重放原结果，拒绝和清退保持原语义。完整例子见执行断点集合，本次仅源码接线，未新增运行结论。

执行集合另支持 `pause execution/N all|selected TOKENHEX[,TOKENHEX...]`／JSONL `control.pause`：在各成员原执行 owner 内主动暂停，冻结完整 `pauseToken`，全部预核对后逐项提交；独立保留暂停回执。精确 `ManualPause` Held 可继续，本批拒绝步进，不能以创建执行绑定冒充主动暂停。参数及完整包络见上述执行集合文档。

执行集合的全体／所选暂停和继续支持 Held／Armed 混合状态。新 JSONL `expected.sessions` 携带完整 `{owner,control}` 成员表，兼容旧 `expected.stops` 完整令牌列表；REPL新增可回传的 `replSessionToken`。全批身份先核验，Pause保留精确Held并记`already-held`，Continue跳过明确运行成员并记`already-running`；每项单列 `actionAttempted`／`disposition` 和原回执，未知或恢复失败拒绝且不清账。

```text
KswordCLI.exe analyze breakpoint session --pid PID --creation-filetime FILETIME --address 0xADDRESS --confirm --disposition resume-detach --input repl
KswordCLI.exe analyze breakpoint session --pid PID --creation-filetime FILETIME --address 0xPAGEBASE --range-bytes 4096 --confirm --disposition resume-detach --input repl
KswordCLI.exe analyze breakpoint session --pid PID --creation-filetime FILETIME --address 0xIMAGEPAGEBASE --range-bytes 4096 --image-write-pages --project PROJECT --confirm --disposition resume-detach --input repl
KswordCLI.exe analyze breakpoint session --pid PID --creation-filetime FILETIME --attach-image --module C:\Target\module.dll --rva 0xRVA --confirm --disposition resume-detach --input repl
KswordCLI.exe analyze breakpoint session --pid PID --creation-filetime FILETIME --address 0xADDRESS --watch-write-bytes 8 --project PROJECT --confirm --disposition resume-detach --input jsonl
```

`--attach-image` 是无值开关，用于已有进程的普通模块执行断点；开关后不填写值，直接继续 `--module` 等选项。提供绝对 `--module` 路径，以及二选一的 `--export` 精确PE导出或非零 `--rva`。该模式核验实际实例和已加载映像位置，不创建目标或合作Gate，不修改页保护，不能与私有地址、NX范围或写关注混用。命中后沿原owner执行条件、继续、步进、内存及执行归档，`targetMode=attached-image-execution`；没有PDB符号解析。Qt／Light写入停点页的“已有模块导出执行关注／已有模块RVA执行关注”使用同一路径。

已保存定义可使用 `--attach-image --module PATH --definition UUID --project PATH`，与 `--rva`、`--export` 互斥。定义来自本轮真实采样的冻结配置，须已启用、使用非零 RVA，且模块文件名匹配。可选 `imageSha256` 传给原生owner，在DR0武装前核对实际解析模块基址对应的 `CREATE_PROCESS`／`LOAD_DLL` 调试事件文件；缺文件、不能完整读取或散列不符均拒绝。新回执 `control.breakpoint.imageSha256` 是实测文件散列，不能据此证明目标映像内存页未被改写。当前仍不接PDB调试符号。`hello.executionArchive.breakpointDefinitionId` 保留实际定义来源。Qt与Light同样从原sample解析约束，并显示实测散列；读取旧项目定义只准备新活会话，不导入历史停止令牌。固定映像散列新增接线尚未构建或实测。

已经武装且正在运行的单目标会话支持 `pause PID CREATION_FILETIME`；JSONL 使用 `control.pause`，带当前 `session`、独立连续 `pause/1` 起的 `requestId` 和 `params:{"targetPid":123,"targetCreationFileTime":"..."}`，不带 `expected`。沿同一个原生 owner 请求中断，不创建第二个调试附加。接受请求只表示等待事件；`armedPause.state` 区分 `pending`、`held`、`preempted`、拒绝和恢复失败。`pause-status pause/N` 或 `control.pause.query` 的 `params:{"requestId":"pause/N"}` 查询原暂停回执。该查询使用普通查询ID，不占 `pause/` 空间。

实际主动停止显示 `stopReason=manual-pause`，保留当前停止组和完整票据，用原 `continue STOP_ID STATE_REVISION` 恢复。手动暂停不应用断点条件、不生成执行证据，本批不提供在中断线程上的单步；完整 Held 可读内存，关闭仍清退原绑定。真实断点抢先时保留真实命中及暂停请求的独立状态，不将它改名为手动暂停。该新增链路未构建、未实测。

NX执行会话持有当前完整停点后，可用 `execution-range-add ADDRESS BYTES STOP_ID STATE_REVISION` 显式纳入新范围。四项均冻结于请求，地址、长度及修订使用规范正十进制；地址与长度按4096字节对齐，单段来自同一已提交MEM_PRIVATE或普通MEM_MAPPED分配（mapped COW明确拒绝），允许多段不连续或属于不同分配，无固定总页数额度，重叠拒绝。操作保留原停点，不自动继续，也不改写初始 `binding.address/rangeBytes`。`binding.executionRanges` 列出成功范围，`control.executionRange` 保留新增、回滚、阶段和错误回执。`rangeProtocol.maximumTotalPages:null` 表示取消固定业务额度；执行集合和进程集合的 `maxMembers` 同为 `null`。传输字节预算、容器容量、系统资源失败及独立内存快照的字段表示能力与真实资源约束继续适用。

JSONL方法为 `control.execution.range.add`，请求带当前session、独立连续 `range/1` 起的requestId、`params:{"address":"...","bytes":"..."}` 与 `expected:{"stopId":"...","stateRevision":"..."}`。重放窗口128条，冲突及过期请求拒绝，不占Continue或Step序号。新增失败只回滚新增页，恢复未确认仍由原Close保留责任。

数值条件使用 `predicate-expr-v3`，旧v1/v2仍可读取。支持字段间比较、括号、`~`、一元 `+`、`* / % + - << >> & ^ |`，按C#优先级解析。例：`(stop.thread.rax & 0xffu64) == 0u64`、`stop.thread.rip >= stop.address`。位运算与比较请明确加括号；无符号加减乘溢出环绕，移位计数取低6位，除零或余零产生 `Unknown` 及 `division-by-zero`，未知寄存器不视为零。原条件假或未知自动继续的策略保持一致。

v3新增 `condition ? whenTrue : whenFalse`，优先级低于 `||`、右结合。条件为bool，两分支必须同为bool或同为u64，最终断点谓词仍须bool；例：`(stop.firstChance ? stop.thread.rax : stop.thread.rbx) == 0u64`。准备时检查全部分支类型，求值时只进入选中分支；未知条件直接Unknown，未选分支不读取字段、不产生除零故障。显式v1/v2拒绝三元语法，字段白名单不扩张。Qt／Light走同一准备及求值路径；三元扩展仅源码完成，尚未构建或运行。

v3的 `& ^ |` 另支持同为bool的两侧谓词，按原C#优先级从左到右求值两侧，bool/u64混合在准备阶段拒绝。与 `&&/||` 不同，右侧不会因左侧真值而省略；例如 `false & (1u64 / 0u64 == 0u64)` 返回带 `division-by-zero` 的Unknown。未知值保持三值逻辑，异或遇未知仍为Unknown。三端复用共享解析器和预算，该新增布尔语法仍待构建和运行。

v3还允许两个bool字段或谓词的 `==`／`!=`，例如 `stop.firstChance == isKnown(stop.thread.rax)` 或 `(stop.firstChance & isKnown(stop.thread.rip)) != false`。仍按C#比较优先级从左到右计算，两侧必须都是bool，任一未知即Unknown；bool不支持大小比较或与u64混合比较。原字段对null测试及v1/v2语法保留。Qt／Light说明和CLI帮助同步，新增仅源码待验。

v3 数值常量支持十进制、`0x/0X` 十六进制及 `0b/0B` 二进制，后缀可用原 `u64` 或大小写 `UL/LU`，数字内部允许 `_`。例如 `(stop.thread.eflags & 0b0000_0001_0000_0000UL) != 0UL` 检查 TF 位。所有基数均检查完整 64 位范围，非法二进制数字和溢出不截断为可用值；前缀后、后缀前及连续 `_` 仍拒绝。旧 v1/v2 的十进制、`0x` 和 `u64` 规则不变。

文件行为释义另区分 `WriteFile` 的 `ERROR_IO_PENDING (997)`：调用返回 `FALSE` 但异步操作仍待完成，不当作最终 I/O 失败或实际完成写入；缺少后续完成观察时，完成状态和字节数保持未知。

规则预置及草稿的v3表达式还允许同事件文本字段之间的 `==`／`!=`，如 `file.path == file.sourcePath`。两侧都必须是当前阶段已登记的文本字段，大小写敏感，不改写路径；两个显式null相等，null与已知空文本不等，缺失或截断一律Unknown。沿用原UTF-8和求值预算，不新增现场读取或跨事件查找。CLI预置、Qt草稿及Light回放使用同一准备器；没有文本字段的停点白名单不接受此示例。v1/v2与原文本对常量语法保持原行为。新增仅源码待验。

原生 Into 与 NX 跨页取指复用同一有界 AMD64 解码器，按已登记编码支持普通内存读写、算术、分支、near CALL／RET 和部分 SSE／AVX 指令。只读取当前一条指令，最多15字节；执行完成仍须来自精确原线程的真实 TF 事件。未知编码、POPF、SS 修改、特权转换和竞争调试状态拒绝。REP 字符串的一次 BS 可能只代表一轮，因此当前拒绝这种单指令完成请求；不会把一轮当成整条指令完成。Over 遇 CALL 仍按 DR1 返回边界停止，遇其它受支持指令则沿原owner执行一次真实TF，保留 `mode:over-call` 和 `destination:null`；不预测下一IP。非CALL的单条TF完成可形成 `instruction-completed`，CALL返回边界不形成此证据。Qt／Light及CLI执行集合共用此行为。Out 仍要求真实 RET 或 owner 已证明的入口帧。本增量尚未构建或运行验证。

NX 停点上的用户 Into／非 CALL 的 Over 与内部页推进共用空闲 DR1 状态槽，避免没有活动硬件槽时丢失可回读的 TF 原因；地址 0 必须未提交，完成仍只接受原线程的真实 BS。状态槽、TF 和同伴暂停沿同一恢复账归还。CALL 的 Over／Out 继续使用实际 DR1 目的地。本次用户步进状态槽接入待定向实测。

省略 `--watch-write-bytes` 时设执行关注，地址必须位于已提交的私有 EXECUTE／RX／RWX 区域；提供 1／2／4／8 时设对应宽度的写入关注，地址必须自然对齐且完全落在同一私有 RW／RWX 区域。附加不依赖导出符号、目标握手或父子关系；`--exe`、`--module`、`--export`、`--rva`、两种指针导出参数和双目标模式不能与附加选择器混用。回执 `targetMode=attached-private-address`，默认单地址绑定 `siteKind=private-address-execution` 或 `private-address-write`，冻结地址与区域属性。两种单目标模式均支持原条件和单步；写入模式可在真实停点读取、保存内存并采集同采样 API，Into 真正完成后的执行观测也可保存。新线程通过同一原生 owner 登记，关闭使用原恢复账本；默认单地址DR0不修改区域保护，检测到映射属性变化会清退，不自动重绑；同址同属性的分配代次仍未知。此新增入口尚未实测。

未指定 `--image-write-pages` 时，`--range-bytes` 显式选择MEM_PRIVATE或普通MEM_MAPPED的NX执行范围（mapped COW明确拒绝），与写关注互斥；起点及长度必须按4096字节对齐，并由原生owner接纳实际范围。示例4096表示整页关注。该机制临时撤去执行权限，保留原读写权限，关闭时恢复原保护；不占用DR0。绑定返回 `siteKind=private-page-execution`、`rangeBytes` 与范围起点，命中返回实际页内RIP，二者不必相等。Continue沿原生TF推进并重新设防后再释放同伴；推进不支持或恢复失败时保留真实停止责任及诊断。NX命中可保存为执行进入尝试，内部重新设防TF不会冒充用户单条指令完成。新增范围入口未构建、未实测。

`--image-write-pages` 是无值开关，使用已有 `--pid PID --creation-filetime FILETIME --address BASE --range-bytes BYTES` 入口；PID和创建时间必须非零，起点与非零长度须按4096字节对齐且不溢出。它将该显式范围用于 `MEM_IMAGE` 的 RW／RWX 页写前控制，由同一个原生owner临时撤W并负责恢复，与私有NX执行用途互斥。禁止混用 `--attach-image`、EXE／模块／export／RVA／已保存定义、硬件写关注宽度、指针导出、合作双目标及自动 `--condition`；写前必须保留真实Held，不因条件自动继续。`targetMode=attached-image-page-write`、`breakpoint.siteKind=image-page-write-before` 和 `imageWriteRanges` 区分此用途，不能把它显示成执行范围。

对于 `--image-write-pages`，首次写AV即Held，`stage=image-write-before-held`；不支持的指令仍可查看 `breakpoint.imageWrite`，`advanceSupported=false` 和 `decodeError` 保留实际原因。该文档保存事务 `sequence`、`instructionAddress/faultAddress/writeAddress`、线程TID／创建时间、实际 `before/after` 字节以及 `completed`；未确定的写地址、宽度或未采字节为 `null`，不按AV地址猜起点。当前支持的AMD64单内存目标标量指令包括1／2／4／8字节MOV、整数读改写（ADD／OR／ADC／SBB／AND／SUB／XOR、INC／DEC、NOT／NEG、移位／旋转）、XCHG／CMPXCHG／XADD，以及仅1字节的SETcc。REX／66及ModRM／SIB／RIP-relative地址由有界完整取指解码；LOCK仅接纳架构允许的内存读改写形式，仍拒绝REP／段覆盖／地址尺寸覆盖、未知编码、溢出和非48位canonical地址。解码只确定访问范围，不模拟条件结果、标志位或是否改变字节；实际结果由目标执行及真实before／after表达，值未变也不凭空认定没有执行。

对上述已支持的标量指令执行Continue或原owner支持的Into／Over时，原生TF实际完成后先恢复只读、读回after，再发布 `stage=image-write-completed-held` 的新Held；写前／写后是独立event和stop，同一sequence关联，不能复用旧停止令牌。再次Continue该完成停点才运行，未完成写事务拒绝Out。未知指令保持写前停止；推进不支持或恢复失败时保留责任和诊断。此模式不产生执行进入或用户指令完成证据；数据页映像RW／RWX是首批范围，COW、目标改保护协调及任意指令未覆盖，不提供全连续或跨核无窗口期保证。此处同步已实现源码能力，构建及运行验收由指定执行者另行承担。

单目标写入关注也接受 `--condition`，例如 `stop.data.changedByteMask != 0u64 && stop.thread.rax == 0u64`。写入字段仅在实际写入观测中存在；`stop.thread` 下的 `rip`、`rax`、`rbx`、`rcx`、`rdx`、`rbp`、`rsi`、`rdi`、`rsp`、`r8` 至 `r15` 及 `eflags` 均为 `u64`，来自原生 owner 在该事件暂停时采集的同一命中线程快照。`control.registers` 保留同一线程身份；RIP／RSP 沿用地址表示，其余为无符号十进制字符串。示例：`(stop.thread.eflags & 0x40u64) != 0u64 && stop.thread.rcx == stop.thread.rdx`。采集失败为未知，已采集的零值仍为已知。假或未知走原自动继续，普通单步停点不重新求值；执行入口条件引用写入字段时也保持未知。主动暂停不采寄存器、不套断点条件。新增寄存器与写入条件接线尚未实测，旧“RAX 未采集”的用例不代表本次采集行为。

单目标执行或写入停点可带 `--project PATH` 打开已有项目，整个会话持有独占项目写租约。没有 `--sample` 时从当前已提交配置新建真实采样；指定 `--sample UUID` 时复用项目内已登记的采样，该采样成为原生 owner 的 `sampleId`。启动或附加前核对 `raw-native` 实际目录和全部已有段，无固定总段数准入门槛；缺段、坏尾、散列或序号失败均拒绝启动，不能抢占其他 writer。`hello.executionArchive` 返回项目、采样、下一段号及 `sessionSaveLimit:null`（无固定会话保存额度）。写入停点可读写内存归档；`execution-save` 接受实际执行观测或当前映像页写前／写后事实，普通硬件数据写后观测仍不作为执行保存。合作双目标模式暂不接受此参数。不带项目时继续保留一次性会话行为。

REPL 使用 `execution-save STOP_ID STATE_REVISION` 显式保存当前仍持有的原生执行或映像页写观测，不自动继续。JSONL 使用 `control.execution.save`，`params` 必须为空对象，并携带当前会话 `session:{id,epoch}` 和精确 `expected:{stopId,stateRevision}`；修订以规范正十进制字符串表示。保存时在同一 CLI 串行控制线程重新查询活 owner，核对当前事件、停止组及强线程身份。相同原生事件重复保存返回原归档坐标，不新建段。不设每会话累计事件数门槛，去重表随实际已保存事件增长，后续会话仍核验旧段后继续追加；真实uint64段号递增溢出明确拒绝，分配／容器容量失败明确报告资源错误，已开始写入后的失败锁住本lane，不能当作成功截短；写入失败返回原始 `raw.written/raw.flushed`、状态和错误，阻止该会话后续追加，不跳段掩盖部分写失败。

映像页写复用原journal、原writer和同一 `raw-native` lane，类型为 `native-image-write-v1`，阶段为 `image-page-write-before`／`image-page-write-completed`，与原 `native-execution-v1..v5` 严格分开。要同时保留两阶段，应先保存写前停点，再推进并保存新完成停点；不会自动补造未保存的旧事件。文档保留owner的sample／session／epoch／backend及当前event、group／stop／revision、进程和线程强实例、同事件登记来源（缺失为null）、冻结映像范围与完整原始imageWrite；同一事务由owner和sequence共同定位，两个事件分别去重。`analyze execution read` 完整回读并校验字段、地址范围、字节宽度／数组、身份、登记来源、封段边界和SHA，`analyze execution history` 以 `kind` 区分并附原 `imageWrite`。执行关联和执行站点草稿只接受原执行类型，页写AV和内部TF都不会变成执行证据。历史文件只保留观察值，不导入活控制权，也不认证外来文件生产者。

逐异常归档独立使用 `native-exception-v1` 和 `native-exception-continuation-v1`：前者保留原异常事件、chance、线程及同事件内存展开的栈，后者保留同事件的真实Continue结果；两类不要求执行专有字段，不生成执行关联或站点草稿。原owner分别维护事件和继续回执队列，不与execution-save去重表合并；原writer按队列逐条写入同一raw-native，只有flush和独立readback均确认后才对原记录精确ACK。关闭先停止生产并排空原队列，全部确认前保留原owner和writer；写入、刷盘、回读或ACK失败保留首次事务、段号和失败锁，只由显式关闭／retry恢复，普通查询、EOF和空闲tick不自动重试坏盘。此处说明本批源码接线，未据此宣称新增生产路径已运行通过。 `native-image-entry-verification-failure-v1` independently preserves the actual RPM/validation error in raw-native; it cannot produce an execution association or execution site draft.

历史 `binding.memoryType` 与 `executionRanges[].memoryType` 按原采集值保留真实 `MEM_PRIVATE/MEM_MAPPED/MEM_IMAGE`；旧档缺字段为unknown，不用旧字段名或当前映射推断。普通MEM_MAPPED执行范围沿原生NX路径接纳，写时复制（COW）映射明确拒绝；同一历史文件的类型说明不等于取得新活控制权。

新原生执行文档为 `native-execution-v2`，额外保存同一事件实际线程的 `registers:{threadId,values}`；`values` 含完整18项通用寄存器／RIP／EFlags 的无损十进制字符串，采集失败时整个 `registers` 为 `null`。Into 完成档中的值为指令执行之后的停止现场。`analyze execution read` 以及内存／线程转移／APC／上下文／节映射关联继续接受旧 `native-execution-v1`，旧档缺寄存器不填零。Qt／Light 的原生历史详情消费同一规范文档，不重新查询目标。新增v2读写尚未构建或实测。

`native-execution-v3` 在v2寄存器之外增加 `binding`：同一事件时的原请求ID、绑定地址、初始范围、模块基址、RVA、关注宽度、实测文件 `imageSha256` 及已纳入 `executionRanges`。动态NX追加后保存实际范围列表，旧事件保持旧范围；进入尝试必须落在当时已纳入范围或精确DR0地址，Into完成可已离开初始站点。v1/v2仍按原字段读取，不用当前绑定补旧档；历史绑定不授予活控制权，也不证明区域代次、因果或运行时页面散列。三端复用原历史文档消费；新增v3尚未构建或运行。

`native-execution-v4` 保留v3原字段并增加可空 `threadEnrollment`。有值时保存同次原生事件中原owner槽账核对的实际线程 `processInstanceId/threadId/tid/creationFileTime`、登记时该owner已形成的停点数 `enrolledAfterStop` 及该事件建组时绑定已登记线程数 `enrolledThreads`。两个计数使用无损十进制字符串，`enrolledAfterStop="0"` 是已知值；缺失为 `null`，不从API线程创建、后续枚举或停止组修订推算。

当前新写入为 `native-execution-v5`，在v4基础上增加可空 `stack`。原owner使用本次真实事件已有CONTEXT和强线程句柄采栈，不追加Suspend/Resume；同停点条件共用快照，Query及历史读取不重采。不再按固定32帧截断，captureLimit=0表示无固定帧数上限；展开在自然栈底、读取或解码失败、重复PC/SP或真实资源失败时结束，保留原256 KiB读取预算及完整性诊断，旧正数captureLimit档仍按其原声明校验；成功解析后才保留函数名、模块和位移，失败仍保留真实地址及错误；名称不设固定字节数截断。既有CLI读验仅覆盖对应样本，不代表本批新源码已完成全产品验收。每owner共用一个本地符号会话并复用解析缓存，清退释放；不会为每个条件重建符号会话。`$stack.Count`/`stack.count`表示保存帧数，`$stack.Depth`/`stack.depth`仅在成功、完整且未截断时已知，例如 `$stack.Depth > 10UL`。名称集合由同一快照借用给 `Regex.AnyMatch` 或有限 `Frames.Any`，匹配不复制字符串或重新解析符号。读取、关联和草稿兼容旧v1–v4，不补造旧档栈。源码、构建和实测状态分别记录。

同采样 API 清退未确认时，原生单目标和执行集合继续保留原采集会话与原 writer；当前 `apiCleanup` 与首次采集／归档事实分开，`sessionCleanupComplete` 只有原生及 API／配套来源均确认清退才为真。执行集合在 `executionArchive.apiCleanup` 和 `apiCleanupException` 中报告本次恢复。关闭后只接受查询／帮助及显式 `quit`／`controller.shutdown` 重试；EOF、输出丢失和空闲 tick 不重复 API 清退。恢复仅清退原会话，不启动替代采集，不把晚到包追加到已封归档，也不以文件消失作为成功。

项目单目标会话提供 REPL `api-capture PID FILETIME DURATION confirm [progress] [capture-progress]`，或 JSONL `control.api.capture`：携带当前 `session`，不带 `expected`，`params` 必须含 `sourcePid`（UInt）、`sourceCreationFileTime`（规范正十进制字符串）、`durationMs`（UInt，1000..10000）、`confirm:true`，另外可含 `startupProgress`、`captureProgress`（均为 bool）。显式来源必须是另一进程实例，不得使用当前原生目标；调用前从原 owner 的 Query 实读目标 PID，来源 PID＋FILETIME 再由既有显式 R3 附加控制器核对。不从关联候选自动选进程，也不默换采样。

REPL 末尾加 `progress` 或 JSONL 指定 `startupProgress:true` 时，原采集线程在阶段实际前进后向 stderr 输出一行 JSON，字段为 `projectId`、`sampleId`、`nativeTarget:{pid,creationFileTime}` 和 `startup`。`startup` 沿用九阶段及原来源身份投影；stdout 仍只返回原命令响应，不产生额外控制事件或ACK。Qt／Light 同采样API沿同一回调更新现有字段详情，保留本次来源与原采样；原最终回执保留至新结果返回，Ready不代表完整采集或归档成功。仅源码接入，尚未构建或实测。

该命令在原 CLI 控制线程同步完成有限采集，**采集区间最长 10 秒，启动与停止排空超时另计**，期间其他控制指令等待完成后处理；不支持 duration=0。原 debug 线程独立保留已有停点，API 清退只停止 API，不 Continue/Close 原生 owner。复用同一个项目 writer 和实际 sample 的冻结修订，不创建第二 writer、项目、采样或 owner，不订阅 Agent ETW。只允许首次使用 primary API lane：`raw` 或 `checkpoints` 目录已存在时（含空目录、坏尾、缺标记）由核心以 `apiCaptureLaneAlreadyUsed` 拒绝，不覆盖、补写或跳段。

实际采集尝试用 response 返回独立 `exitCode/status`、来源与原 capture、`archive.archivedPackets/committedSegments`、已提交前缀、规则文件 SHA、三类 transfer 累计计数和清退状态；参数/会话拒绝为 error。归档前缀成功不代表原采集完整，部分结果保留真实原码，错误不锁死 native/memory lane。API 回调不隐式保存原生证据，完成后需另显式 `execution-save`。同采样只表示存储作用域一致，四项来源/区域版本/因果/共同钟保证仍为 false；本入口仅完成源码接入，旧验收不覆盖，未构建、未测试。

Qt／Light 的同采样 API 在途时，原会话关闭入口立即置位 API 取消标记。尚未启动的采集不装载 Agent、不发布配置、不创建 API 流；已经启动的采集仍由原采集器停钩、排空并保存可提交前缀，再由原串行 worker 关闭调试会话。取消回执保留 `cancelled`，不补成完整区间；启动前取消也不冒充 Agent 路径缺失。Qt 的关闭动作在 API 在途时可用，关闭优先于尚未执行的排队动作。此变更尚未构建或实测；CLI 的同步命令仍按上述串行区间约定处理。

`analyze execution read` 返回核验后的历史 `document`、`sha256`、`endOffset/blockOrdinal/lastSequence` 和 `raw-native` 段坐标；按链从第 1 段读至请求段。不将历史文档反序列化成活控制对象，归档中的停止 ID 不授予继续或步进权限。

`execution read` 顶层和 `sourceDocument`、`execution history` 每行统一返回 `storePropagationAnalysis`，与Qt/Light共享同次strict循环提交的不可变store分析源；分析保留从首段到本页末尾的全部原记录，异常、继续、终态和不支持记录均保留边界，分页只控制展示。原owned标量MOV或映像页写完成、完整before/after、MOV源寄存器/内存operand及原prepare/dispatch/post实际RPM QPC窗可从严格归档恢复，离线重开不依赖进程内receipt。缺采时为null；缺真实machine/boot及独立mapping/content证书继续Unknown，不凭同址/同值/hash授予producer认证、传播、目的内容执行或活控制权，vector传播仍unsupported。

`analyze execution store-history --project PATH --sample UUID --json` 显式输出整个连续raw-native目录快照的完整分析；复用原Visit返回的成功snapshot并调用共享Describe，不另扫或逐行重算前缀。完整输出保留每条原native、SHA、recordOffset/blockOrdinal及真实段端点和全字节，不受history单页limit/桌面512显示窗口约束。失败、取消或资源不足不发布部分成功。普通history的verifiedRecords仍仅代表本次已核验前缀，totalRecords/hasMore明确未读后缀；本源码接线尚未Build/Run。

`execution read` and `execution history` accept `--current-stack-rules`. Each command freezes the current EXE-adjacent `profiles/stack-behavior-rules.json` once. Only verified ordered replay of native-stack-instruction-v1/v2 records may publish `stackReplay.currentBehaviorAnalysis`; all original `document/native` and captured `behaviorAnalysis` values stay unchanged. Each new rule evaluation retains its actual rule source hash, version, load state and errors. Missing or invalid rules remain Unknown; missing prefixes, replay gaps and other record kinds cannot acquire a current positive analysis. The read command evaluates only its requested segment; history evaluates the requested page during the same prefix scan. No live target is accessed. Without this option no current rule profile is loaded or current analysis added. Each command freezes independently, so consumers spanning pages must check the actual rule hashes.

`analyze execution history` 不要求同采样存在 API 归档，按独立 `raw-native` 段号分页列出已核验观察。`after` 是上页 `nextAfter`，`hasMore` 表示本次真实目录快照中尚有后页，不预先核验后页；`totalRecords` 是目录快照段数，`verifiedRecords` 是本次已核验前缀段数。扫描无固定总段数门槛，从首段核验至请求页末尾，只保留请求页正文；单页 `limit` 默认32、范围1..128，`after` 为uint64。成功时 `historyLimited=false/firstUnreadOrdinal=0`，类型由原 `kind` 保留，包装类型为 `sourceKind`。坏段使列表查询失败，不发布部分成功列表；已登记但没有原生历史的采样返回成功空列表。Qt／Light 归档关系树分别保留最近512条独立历史和原API一致性候选，独立历史也能查看完整寄存器和原绑定；仅含原生流的采样从项目与采样入口打开，普通raw缺失不会伪报API或ETW终段。此批为源码接入，未构建或运行。

`analyze execution map` 分别从首段核验 API 与原生链，接受精确 `NtMapViewOfSection`，以及严格 AASM2 的 `NtMapViewOfSectionEx` Accepted 记录，要求 Actor/Target/Stable/MappedBase/MappedBytes 有效且实际范围无溢出；实际 `instructionAddress` 必须落在同目标进程代次的 `[mappedBase, mappedBase+mappedBytes)` 中。输出 `mapping/native` 原坐标、两段 SHA、原 observation、实际/请求范围、可选 `sectionOffset`、`actualSectionOffset`、源 ABI、句柄原位、原操作号/会话/包时间及各自原时钟。`sectionOffset` 始终是输入；实际 offset 只在 AASM2 独立输出有效位存在时发布，旧档/空指针/不可读均保持 null，不从请求补值。AASM2 合法零 QPC 原样保留，缺有效位的时点为 null；AASM1 仍按原读侧解释。`sourceAuthenticated/regionVersionVerified/causalityConfirmed/commonClockVerified/writeObserved/aliasPropagationVerified` 均为 false：不要求写入、不凭节句柄推定对象或 pin/别名身份、不跨 QPC 排序、不建立强执行因果，也不访问进程。零匹配为成功空页，`nextAfter` 仍沿 API 观察分页；任一链读取失败整个查询失败，不发布部分候选。本批生产接线源码尚未构建或运行。

节映射原包详情与 Qt/Light 历史详情共用 `apiSectionMap` 规范文档，保留 AASM2 输出读取状态、完整两份 64 位 offset 及原包元数据。规则字段 `map.requestedOffset` 是原输入；`map.actualOffset` 仅来自 AASM2 已安全读取的实际返回，`map.pointerBits` 是源 Agent ABI。旧档后两项保持 NotCollected。Win32 MapView 摘要不提升为 AASM2，缺少对象登记或视图绑定证明仍保持 Unknown。

上述项目单目标会话还支持 `memory-snapshot BASE BYTES STOP_ID STATE_REVISION`；JSONL 为 `control.memory.snapshot`，`params:{base,bytes}` 两值均为规范正十进制字符串，携带当前 `session` 与精确 `expected:{stopId,stateRevision}`。先核对界面显示的停止 ID 和修订，再冻结该活 owner 的完整事件令牌，读取核心在读前/读后再次查询同一个 owner，要求完整停止组；不创建第二个 owner，不继续或暂停目标。复用当前项目独占写租约和实际采样，不创建第二个 project writer。

启动时同步核验一次完整 `raw-memory` 前链，后续每次显式读取用已核验游标追加新段，无固定每采样累计段数门槛，每次范围也不设固定页数额度；真实uint64段号递增溢出明确拒绝，分配／容器容量失败明确报错，已开始写入后的失败锁住本lane。同一原生事件内可重复读取不同时间或范围，不按执行事件去重。响应保留完整 `readContext`、实际归档字节数、页元数据/散列、整段 SHA-256、原始写入/刷盘回执及页坐标；缺页不填零，结果 `exitCode:6` 表示范围不完整或停止状态改变，会话继续保留，等待调用方决定下一步。写入、刷盘或回读失败保留首次回执并只阻断 `raw-memory`，不误阻断 `raw-native` 保存。历史字节读取和导出复用 `analyze memory read/export`，停点上下文仍只是历史证据。

`analyze execution correlate` 复用已核验的 API 图页及指定原生历史段，逐个把创建候选的原始坐标对应到该页创建记录，再比较目标 PID＋创建 FILETIME、创建返回线程 TID＋创建 FILETIME，以及原生实际指令地址是否位于实际完成写入的 `[writtenAddress, writtenAddress+writtenBytes)` 范围。返回 `candidates`、写入/创建/原生三份原坐标、原生与 API SHA-256、原生实际观测种类、各自原始时钟及截断/淘汰限制；`nextAfter` 沿用 API 原始观察分页游标，空候选页也可能有下一页。任一链核验失败时整个查询失败，不发布部分成功关联。`sourceAuthenticated/regionVersionVerified/causalityConfirmed/commonClockVerified` 均保持 `false`：没有共同启动期时钟证明，不比较两路 QPC 的先后，也不据此反推整条注入已确认；此命令只读归档，不访问进程。

APC 对应的输出单列为 `apcCandidates`／`apcCandidateCount`，输入窗口用 `apcTransferCandidateCount`、`retainedApcTransferCandidates`、`apcTransferCandidatesTruncated` 报告。核对请求目标线程 TID＋创建 FILETIME，并额外要求实际 `instructionAddress` 等于 `requestedRoutineAddress`；进入尝试和 Into 完成观测保持原阶段，不用下一 RIP 代替例程入口。每项保留写入／入队／原生三份坐标、原生 SHA 和两路原时钟。`queueOutcome` 仍只为接受，`delivery=null`，上述四项声明仍为 `false`；即使同线程在例程入口实际停住，也不能据此确认通过 APC 投递到达。新增关联尚未构建或实测。

上下文一致性结果独立输出为 `contextCandidates`／`contextCandidateCount`，窗口计数使用 `contextTransferCandidateCount`、`retainedContextTransferCandidates`、`contextTransferCandidatesTruncated`，沿用同一 API 页的 `after/limit/nextAfter`。请求端按原始坐标精确定位本页已核验上下文记录，再交核心匹配；每项保留 write/context/native 三份原坐标、原生 SHA、请求 IP/SP/架构及两路原时钟，四项声明仍为 `false`，`contextApplied=null`。请求 IP 和 API 接受结果不自动代表实际执行、上下文已应用或活控制资格；不访问目标、不比较跨源 QPC，任何读链失败均不发布部分候选。新增上下文关联仅源码接入，未构建、未测试。

`analyze execution memory` 分别从第 1 段核验 `raw-native` 和 `raw-memory` 到请求段号，再由共享核心核对项目/采样、进程 PID＋创建 FILETIME＋processInstanceId，以及内存 `readContext` 的 held-event 读前/读后完整令牌与原生执行的 event/group/stop/revision。只取 `instructionAddress` 起请求字节，不使用 `nextInstructionAddress`；不回退到旧 live-read 或 changed-held 结果，不访问目标进程。

`analyze execution image-content` 复用既有 PassiveDirtyMemory → 显式 held 快照 → `WriteProcessGroupMemorySnapshot` / `ReadMemorySnapshot` 原字节归档，以及原生 loader / entry strict，不新建采集器或档案协议。五个段号都为必填正 uint64：baseline-memory 必须小于 changed-memory；baseline-native ≤ changed-native ≤ entry-native，原事件还必须满足 changed-event < entry-event。原生目录快照按现有完整有序 strict 循环读取一次，内存 lane 从首段核到 changed-memory，无新增固定业务数量上限。两份内存快照须范围相同、完整成功、各页为同一 allocation 地址观察的 MEM_IMAGE，且准确属于各自保存的 owner/强进程/held 停点；原 machine/boot、QPC 频率、逐页窗口及随后入口顺序必须成立。旧 live 快照、缺共同环境、缺 loader 原事件、部分失败页和缺 entry read 保持明确 unknown，不重开目标或补采。

报告保存两次真实读取范围的全部 `observedChangedRanges/observedChangedBytes`；这是两个时间窗口的实际内容差异，不能标成已观测写指令、写入者或独立内容版本。`sameOriginalLoaderObservation` 仅说明三份原证据共享同一 owner 与原 CREATE/LOAD 事件的观察前缀；同地址、相同 VQ 属性、相同 hash 都不补映射连续性。原 unload/remap、前缀冲突或失效撤销后续关系资格，但已观察的字节差异和原档仍保留。API Free/Unmap 的实际效果范围/发生次序缺证保持 unknown，不把其请求值提升为原映像 view 范围或精确失效时刻。

`entryByteComparison` 比较 changed 快照与本 entry 原 `executionEntryRead` 实际返回字节的交集，分别返回相同/不同数、被变化字节覆盖数、入口读取完整性及全部差异覆盖情况；部分成功读取只形成实际前缀比较。`observed-change-and-entry-byte-match` 不代表 CPU 取指、指令完成、恶意或写来源认证。完整原生历史中的后续 loader 终态通过 `futureObservationQualification` 单独撤未来观察资格，先前历史入口比较不删除。`observationRelationQualifiedAtEntry` 只表示该历史比较的观察来源条件，不授当前控制资格。

成功查询返回0，`status=unknown` 是缺证结果而非检测 PASS；读档/strict/资源失败返回3且不输出部分成功报告。该命令不改变既有快照/原生归档、不启动采集或 API，不生成活控制票据。本批源码已接工程，尚未构建或运行，待整批冻结后集中验证。

成功回执包含 `observation`、`instructionAddress`、`bytesHex`，以及两条 lane 的段号、段 SHA-256、端点、执行记录 sequence 和参与字节提取的内存页 sequences；保留原始执行 `document` 和内存 `plan` 身份。`heldAtBothChecks` 为 true，`bytesAtExecutionVerified/allocationGenerationVerified/sourceAuthenticated/instructionDecoded` 均为 false。这仅说明同一历史停点持有期间读取到了这些内存字节，不证明 CPU 取指当时的字节，也不表示已解码完整指令；两路 QPC 不比较。任一链或匹配失败均退出 3，不返回部分 `bytesHex`。

`--cooperative-pair` 启动同一合作 AMD64 控制台程序的两个实例，使用同一命名执行导出，和 `--module`、`--rva`、`--watch-write-bytes` 互斥。每个实例主动就绪，两端武装后才允许进入正常业务。`status` 返回两个独立的 `members`；只有 `held-complete` 才返回组 `stop`。`held-partial` 表示仅部分持有。继续使用组令牌，逐个成员确认 `release.members`，只有两项均确认才返回 `release.continued:true`。组关闭报告实际 `clean`，保留原始 `endReason`（`requested`、`failed` 或 `member-ended`）和已经取得的继续回执。`members[].exitCode` 来自启动时取得的进程句柄；未观察到退出时为 `null`，即使调试清退已确认。

双目标可同时提供 `--condition EXPR`。表达式在启动前冻结，仅在两成员均真实持有时，按启动顺序分别对冻结字段求值。任一成员为 `true` 就保留整个组；两成员均为 `false` 或 `unknown` 时使用当轮组令牌自动继续全部成员。部分持有不求值或释放。`condition.aggregation` 为 `any-true-holds-group`，`condition.last.members` 保留每个成员的 PID、创建 FILETIME、原生组修订、事件序号、三值与求值错误；计数按成员累计。同一组代次查询不重复计数，自动继续不消耗客户端 `continue/N` 序号。

单目标和组内成员均在取得原生凭据时返回 `retirement`：`detached` 表示已脱离，`exit-event-continued` 表示已继续进程退出事件，后者附带 `exitEvent` 和事件报告的退出码。`firstRecoveryFailure` 独立保存首次未清退阶段、Win32 错误、原生所有者及当时已知的事件和继续请求 ID，后续清退成功仍保留。事件凭据由 `backendInstanceId` 和十进制字符串 `serial` 共同定位，无凭据时对应字段为空。

JSONL 输入沿用 `schemaVersion`、`requestId`、`method`、`params` 包络，支持 `control.query`、`control.continue`、`controller.shutdown`，三者的 `params` 均为空对象。继续须提供 `hello` 的 `session` 和 `expected` 中的 `stopId`、`stateRevision`，后者为十进制字符串。继续请求 ID 从 `continue/1` 逐次递增，最近 128 个继续 ID 可重放，窗口外返回 `release-replay-expired`。后端滚动保留至多 64 个停点，不淘汰未清退责任。两种输入均输出独立的 JSON 行，`hello`、`response`、`error` 或 `summary` 保存会话和传输序号；有原生清退责任时不会报告 `clean=true`。

单目标执行停点会话另提供原生步进。`originThread` 给出当前冻结触发线程的 `threadId`、数值 `tid` 和十进制字符串 `creationFileTime`。REPL 使用 `step into|over-call|out STOP_ID STATE_REVISION THREAD_ID TID CREATION_FILETIME`；原停点被继续后，由原生所有者在完成或中断处登记新停止组。必须查询新令牌后才能再次步进或继续。原执行断点的条件不自动放行普通步进停点；若提前再次命中原断点，则仍按该断点条件判断。合作双目标组和数据写入停点不提供本轮步进入口。

单目标 `--watch-write-bytes`＋`--watch-pointer-export` 会话另提供显式同址转执行：REPL `execution-follow ADDRESS STOP_ID STATE_REVISION`，地址与修订均为规范正十进制；JSONL `control.execution.follow` 携带当前 `session`、仅有 `address`（规范正十进制字符串）的 `params` 和精确 `expected:{stopId,stateRevision}`。请求 ID 从 `follow/1` 连续递增，与 `continue/N`、`step/N` 分开，最近 128 条可重放；同 ID 改参数拒绝，窗口外不重新执行，通过形状和序号核验的过期停点请求也消费该 follow 序号。`hello.followProtocol` 说明协议，其他单目标模式该项为空。

先 Query 核对 `breakpoint.privateExecutionFollowAvailable`、实际原地址与当前完整写入停点。协议重新核验同一活 owner、sample/session/epoch、HeldComplete 和精确 stop/revision/address，核心再核验最初冻结的 RWX 私有区域起点、各活线程强身份及 DR 状态并处理失败回滚；不从历史或候选补目标。操作只将同址硬件写关注改为执行关注，不改变页保护，不 Continue 或 Step，原写入命中和停止组仍保留写入语义。`control.executionFollow` 分别报告 `converted`、`rollbackComplete`、原 stop/revision、阶段和 Win32 错误，`continued` 固定 false；核对结果及当前停止令牌后由用户另显式继续，后续真实执行命中才属于执行观测。`executePointerExport` 沿用实际绑定字段，不因提交 follow 就将旧写入证据改成执行证据。本入口仅源码接入，旧 step/写关注验收不覆盖；本端未构建、未测试。

JSONL 使用 `control.step`，`params` 必须正好包含 `mode`（`into`、`over-call` 或 `out`）、`threadId`、数值 `tid`、十进制字符串 `threadCreationFileTime`，并携带同一活会话 `session` 与 `expected:{stopId,stateRevision}`。请求 ID 从 `step/1` 连续递增，与人工继续的 `continue/N` 序列独立。相同 ID、相同参数返回原提交回执，参数冲突被拒绝；最近 128 次请求可重放，窗口外返回 `step-replay-expired`，不会重新执行。通过形状和序号校验后的过期停点请求也消耗该次 step 序号。查询与取消使用 `control.step.query`、`control.step.cancel`，均携带 `session` 和 `params:{requestId:"step/N"}`，不提供 `expected`；本次包络的请求 ID 使用普通独立 ID。REPL 对应 `step-status step/N`、`step-cancel step/N`。

`control.step` 的提交响应不代表执行已完成。随后通过查询读取 `step.state`、`stage`、原生错误、起始和观察到的 IP/SP、目标地址、强线程身份、新停止组及 `resourcesRestored`。取消请求异步交给同一原生所有者，待 `cancelled` 或其他终态及新停点回执后再决定继续；退出和关闭同样先归还本次步进的寄存器及挂起责任。当前模式只接受原生实现支持的已知指令和帧：调用步过针对已识别的调用指令，跳出限可核验返回位置；未知指令或无法证明的帧会被拒绝并保留原停止责任，不作猜测式运行。`hello.stepProtocol` 为该入口的协议说明，数据写入模式为空。

`status` 与 `control.query` 在真实持有原生事件时另给出 `execution` 执行观测，只能由同一原生所有者回读适配器生成。`kind=execution-enter-attempt` 表示 DR0 执行断点的进入尝试，`instructionAddress` 为该断点地址；`kind=instruction-completed` 表示一次 `into` 模式的单指令 TF 已完成，`instructionAddress` 是真实完成的那条指令起点，`nextInstructionAddress` 是回读到的下一 RIP。仅 `into` 完成、且 `resourcesRestored`、观测事件、新停止组和强线程身份与当前停点一致时才给出该结论；调用步过、跳出、取消、数据写入停点、线程创建 API 入口和旧步进票据都不产生该字段。`observedQpc` 是所有者观察到该事件的时刻，`qpcFrequency` 为其频率；该时刻不是 CPU 精确取指时刻。

显式 `quit` 或 `controller.shutdown` 会停止自动条件求值，等待原生清退。当账本确认上次释放尚未调用 `ContinueDebugEvent` 时，本次关闭最多自动重试一次。清退成功后输出 `summary`。若责任仍未解除，CLI 返回带本次请求 ID 的 `response`，保留会话，可用 `status`／`control.query` 读取状态或重新请求关闭。

写入停点使用 `--watch-write-bytes 1`、`2`、`4` 或 `8`，配合 `--export` 选择 EXE 中同宽对齐的可写数据导出。`breakpoint.watchedBytes` 给出已请求的硬件关注宽度。绑定时读取基线，收到原生写入事件后比较同一地址区间，存在实际变化时保留停点。`hit.changedByteMask` 第 0 位对应导出地址的首字节，表示本次快照与基线的差异。`hit.tid`、`threadId` 和 `threadCreationFileTime` 来自冻结的触发线程，继续后仍可核对。`enrolledAfterStop=0` 表示首次停点前已登记，大于 0 表示在相应停点之后登记。继续和关闭沿用同一原生账本。写入模式与 `--module`、`--rva`、`--condition` 互斥。

追加 `--watch-pointer-export` 后，`--export` 指定完整、8 字节对齐的 AMD64 指针数据导出，实际关注其指向的 1／2／4／8 字节私有可写区间。目标先初始化指针，对继承参数 `--ksword-breakpoint-ready HANDLE` 调用 `SetEvent`，随后从 `--ksword-breakpoint-gate HANDLE` 读取一个字节；只在收到 `'1'` 后进入业务，EOF 表示启动已取消。宿主观察实际硬件绑定为 Armed 后才写入许可。Ready 只表示目标已初始化，不代表停点已武装。此模式与直接数据导出模式分别选择，不自动等待一个未声明的动态地址。

间接绑定的 `breakpoint.siteKind` 为 `private-pointer-export`，`address` 为实际关注地址；另列 `pointerExportAddress`、`allocationBase`、`regionBase`、`regionBytes`、`regionProtection`。收到写入停点时核对指针、提交状态和区域属性；观察到改变便清退旧绑定，不静默重绑。`allocationGenerationVerified:false` 表示 Windows 区域查询不提供分配代次，不能排除同一地址在两次观察间释放后原样重用。当前仍是单个对齐硬件区间，不表示整页、任意长度、跨区范围或新分配自动传播已经完成。Qt／Light 写入停点页提供同一绑定方式选择，当前仅源码接入，桌面实测后置。

`--execute-pointer-export` 显式选择私有可执行位置。`--export` 指定 EXE 的完整、8 字节对齐 AMD64 指针数据导出，指针目的地址必须位于已提交的 `MEM_PRIVATE` EXECUTE／RX／RWX 区域。目标沿用上述 Ready／Gate 初始化协议，宿主确认实际 Armed 后放行；不修改页保护。此开关与写入模式、`--module`、`--rva`、`--cooperative-pair` 互斥。回执 `siteKind=private-execution-pointer-export`、`executePointerExport=true`，`address` 是实际 DR0 执行位置，`pointerExportAddress` 是选择器。命中表示 `execution-enter-attempt`，不能直接当作该指令已完成；显式 Into 的完成回执另行记录。指针或冻结区域属性变化时清退，不自动重绑、不确认分配代次。单目标条件、步进及 `--project` 的原生执行／内存归档入口沿用同一 owner。此新增入口目前仅源码接入，尚未构建和运行验收。

回执的 `stopGroup` 提供冻结成员的修订和散列、持有与待恢复状态、线程计数及附带集合质量。`held-complete` 表示当前合作子进程中已知的冻结成员均受本次停点覆盖。继续仍使用活 `stop` 中的 ID 和修订，已结束的组保留为历史回执。

`--condition EXPR` 在启动子进程前编译 C# 风格表达式。整数常量使用 `u64` 后缀，例如 `--condition 'stop.tid > 0u64 && stop.thread.creationFileTime > 0u64'`。条件匹配后保留真实停点及原继续令牌。结果为 `false` 或 `unknown` 时自动继续。可用字段包括 `stop.address`、`stop.exceptionCode`、`stop.firstChance`、`stop.pid`、`stop.tid`、`stop.thread.creationFileTime`，以及前文列出的完整通用寄存器和 `eflags` 字段。异常信息取决于停点快照；寄存器和创建 FILETIME 来自同一冻结停点，类型均为 `u64`。无法核验或采集失败保持未知。`status`、`control.query` 和结束回执提供表达式、判定计数及最近一次判定和释放结果。自动继续不消耗调用方的 `continue/N` 请求序号。

BehaviorAnalysis 不使用 Sysmon 作为数据源。原 `analyze sysmon-thread-create` 及其 `follow`、`archive`、`replay` 子命令已移除，不再查询、订阅、归档或专用回放 Sysmon 事件。旧项目文件按原样保留，可查看通用项目描述和 Stored 封装；对完整的旧 Sysmon 段执行 `archive inspect SAMPLE_ID raw ORDINAL graph` 返回 `project-unsupported`（`graphArchiveSource`），不返回证据行。

#### 进程集合活会话

`process-group session` 使用现有的精确 PID 和创建 FILETIME，以 `--confirm --disposition resume-detach` 确认本轮授权；创建时间取 `process detail basic query --pid PID --json`。仅支持 R3 的原生 AMD64 自有目标，不自动加入子进程或系统目标。配置阶段只核对并固定真实存活实例，不暂停；每次实际 Pause 再由原生所有者检查 AMD64、同用户／会话和其它原生准入条件。配置成功不代表后续附加一定获准。暂停按成员依次提交，集合状态不表示原子同时停止；查询实际 `members[].control` 与可继续的 `members[].stop`。

可选启动参数 `--project PATH [--sample UUID]` 在创建原生控制组前打开已有项目并取得项目单写租约。指定 `--sample` 时固定该项目中已有采样及其原配置快照；省略时按项目当前已提交修订新建采样。仅提供 `--sample` 而没有项目会拒绝，不在活会话中切换项目或采样。`hello.result.sampleId` 是控制组与内存读取共用的真实采样 ID；`memoryArchive` 显示项目、采样、配置修订、归档通道及可保存 capture 的身份。不提供项目时，原控制与内存读取功能保留，但保存返回 `memory-project-not-bound`。

REPL 支持 `status`／`query`、`pause group/N [all|PID:CREATION,...]`、`continue group/N PID:CREATION:GROUP_ID:STOP_ID:BACKEND_ID:SERIAL:REVISION,...`、`recover group/N`、`close`／`quit`。暂停省略选择或写 `all` 时使用配置全集；显式子集仍须提供原 PID 和创建时间。继续只提交明确列出的完整令牌，不以当前状态补齐字段。令牌的七项依次对应 `target.pid`、`target.creationFileTime`、`groupId`、`stopId`、`event.backendInstanceId`、`event.serial`、`stateRevision`。

JSONL 复用活会话包络，变更须携带 `hello.session`。`control.pause` 的 `params:{}` 选择固定全集；明确子集使用 `params:{"targets":[{"pid":1234,"creationFileTime":"134000000000000000"}]}`。`control.continue` 使用 `params:{}`，并将查询到的完整 `members[].stop` 原值放入 `expected:{"stops":[...]}`；列表可为全集或明确子集。每个令牌包含 `target:{pid,creationFileTime}`、`groupId`、`stopId`、`event:{backendInstanceId,serial}`、`stateRevision`。PID 为 JSON 无符号数，其余 64 位字段为规范正十进制字符串。

暂停和继续共享严格递增的 `requestId:"group/N"`；首个可用 ID 为 `group/1`，保留最近 128 个操作票据。格式合法并到达组层准入的 Pause／Continue 请求，即使因旧令牌、目标不符或状态不允许而拒绝，也固定原请求内容并占用 ID；纠正参数必须使用更大的新 `group/N`。相同 ID、相同动作及同顺序内容返回 `duplicate` 和原始 `operation`，同 ID 换内容返回 `conflict`，窗口外重放不会重新执行。`operation.ledgerResult`、`operation.stage`、`operation.win32Error` 保留首次准入结论，独立于顶层本次重放结论和当前集合状态。`members` 为本次独立回读，`operation.outcomes` 为原始不可变成员回执，两者可以不同；查询不产生动作票据。`control.recover` 用普通独立包络 ID、`params:{"requestId":"group/N"}` 指定原继续票据，不提交新停止令牌或新继续 ID；原 Continue 若被准入拒绝，Recover 返回原拒绝票据和 `readback-required`，不执行恢复。`control.query` 和 `controller.shutdown`／`control.close` 的 `params` 为空对象，无 `expected`。

部分失败保留成功成员的持有状态和失败回执。Continue 在释放任何成员前核验全部所选令牌，旧令牌不会释放新代次。普通暂停的继续会恢复并脱离；下一次暂停使用新的原生所有者和令牌。显式关闭先停止新动作准入，只有 `clean:true` 才输出最终结束回执；未决时保留原会话，只接受查询、按原继续 ID 恢复或再次关闭。EOF、取消或输出断开同样先清退，未决责任仍保留原所有者和项目租约；输入仍可用时继续处理 Query／Recover／Close，实际 EOF 后不凭空建立新输入或所有者。不凭旧会话 ID 在新 CLI 中接管，不承诺所有者死亡恢复。实际验收范围见进程集合 CLI 回执，本批项目绑定与显式保存仅源码接入、待验，不扩展原回执范围。

集合活会话提供显式目标网络控制：REPL 为 `network-disconnect PID:CREATION REVISION`／`network-restore PID:CREATION REVISION`；JSONL 为 `control.network.disconnect`／`control.network.restore`，请求携带当前 `hello.session`，使用普通非 `group/` 请求 ID，不接受 `expected`。参数仅为 `{"target":{"pid":1234,"creationFileTime":"134000000000000000"},"revision":"1"}`，`revision` 必须复制最近的 `control.networkIsolation.revision`（变更响应则直接读取 `result.revision`）。目标只能是本会话已经核验、固定的真实实例；每次到达变更准入的请求消耗当前修订，旧请求不能在恢复后重新断开。启动和登记不自动断网，网络控制不影响原调试停点或采集。

断开复用现有 `NetworkPolicy` → `ArkDriverClient` 的强实例驱动策略，作用于该 PID＋创建时间的 IPv4/IPv6 双向全地址连接授权；没有驱动时明确失败，不回退到影响同映像全部实例的程序路径规则。`networkIsolation.members` 分别返回 `policyId`、`known`、`blocked`、`exited` 和错误；`blocked` 仅证明本轮策略已读回启用，不承诺所有已建立连接已被主动重置。恢复仅撤销本轮创建且内容仍一致的 ID；策略不存在须经完整驱动读回确认，禁用、退出、驱动不可用和策略内容冲突分别保留实际状态，未知/冲突时不删除。`networkIsolation.clean` 表示本轮无策略责任，不代表系统其它策略允许联网。

关闭／EOF 同时清退调试 owner 和自有网络策略；原 `control.clean` 保留调试含义，新增 `control.ownersClean` 表示两者均清洁。未核验恢复前保留原控制器和策略 ID，可查询、精确恢复或再次关闭；不承诺控制进程异常死亡后的自动恢复。**宿主禁止执行任何断开／恢复网络实测、短暂探针或自有目标阻断；只能在 `E:\VMs\` 下 Win10 虚拟机另行验证，执行模型统一 `aicmp/gpt-6.1-sol`。** 本批只交付源码与接口，未构建、运行或生成验收证据。

集合活会话另提供 `control.memory.snapshot`。请求必须带当前 `session`，并用普通独立请求 ID（不能使用暂停／继续专用的 `group/N`）：

```json
{"schemaVersion":1,"requestId":"memory-1","method":"control.memory.snapshot","session":{"id":"HELLO_ID","epoch":"HELLO_EPOCH"},"params":{"source":"live-read","target":{"pid":1234,"creationFileTime":"134000000000000000"},"range":{"base":"0x10000000","length":"4096"}}}
```

`source` 必须明确为 `live-read` 或 `held-event`。`target` 只能选择配置中的精确 PID／创建时间，`range.base` 接受正十进制或 `0x` 十六进制字符串，`range.length` 为正十进制字符串，单次范围不设固定页数额度，仍核对地址／字段溢出及真实资源失败。可选 `params.sampleId` 只用于确认 `hello` 冻结的采样，传入其它采样拒绝，不能借此更换样本。`live-read` 不接受 `expected`；`held-event` 须额外提供 `expected:{"stops":[完整成员令牌]}`，数组恰好一项且目标相同。令牌必须仍是该成员完整持有事件的当前令牌；失败不会回退为实时读取。REPL 对应 `memory-snapshot live-read|held-event PID:CREATION BASE LENGTH [EXACT_STOP_TOKEN]`，令牌格式沿用上述七字段格式。

读取与 Continue／Close 在同一个串行分发线程执行，持有事件方式在读取前后回读原停点，不释放或重建停点。响应保留冻结的 `target`、`range`、`source`、`sampleId` 与读取 `trackingEpoch`；`captureId` 等于本次 `trackingEpoch`，`captureAvailable:true` 表示存在可冻结的实际读取结果。`before`／`after`、`heldAtBothChecks` 和读取状态分别呈现。`snapshot` 返回实际核验的 `capturedBytes`、逐页 `validLength`、系统读取的 `returnedBytes`、失败阶段与错误、映射、SHA-256 及 QPC 时间窗。失败页不填零，不丢弃其它成功页；没有内容时散列为空。`bytesIncluded:false` 表示响应不回显原字节；读取不自动归档。`atomicProcessSnapshot:false` 始终说明这是逐页采样，前后持有停点也不证明外部写入者被冻结。

绑定项目后，显式 `control.memory.save` 保存最近一次已输出的实际 capture。请求带当前 `session`，使用普通非 `group/N` 请求 ID，`params` 严格为 `captureId` 和 `sampleId` 两项，不接受 `expected` 或新的读取范围：

```json
{"schemaVersion":1,"requestId":"save-1","method":"control.memory.save","session":{"id":"HELLO_ID","epoch":"HELLO_EPOCH"},"params":{"captureId":"DISPLAYED_CAPTURE_UUID","sampleId":"HELLO_SAMPLE_UUID"}}
```

REPL 为 `memory-save CAPTURE_UUID SAMPLE_UUID`。两项须复制本次已显示读取结果的身份；错采样、旧 captureId 或未读取均拒绝。仅保留最近一次实际读取结果，被准入拒绝的旧令牌读取、参数草稿和 Query 不替换旧结果；成功输出下一次实际读取结果后，旧 captureId 不再可保存。输出进入有界传输队列不代表接收端 ACK；只有明确指认已输出 captureId 的保存请求才触发归档。进程集合的raw-memory不设累计保存次数或固定总段数门槛；绑定时核对真实目录连续性，并逐段核验全部已有段，只保留当前段及序号水位，缺段或坏尾锁住该lane，不能在首个缺口后覆盖已有证据。只有本次当前capture可保存，重复保存仍返回原坐标；uint64下一段号递增溢出明确报错。分配／容器容量失败返回资源错误，写入已开始后的不确定状态保留原追加锁、原writer和首次故障，不重写或跳段。以上为源码行为说明，本批未构建、测试或运行。

保存复用 `WriteProcessGroupMemorySnapshot` 向独立 `raw-memory/N` 追加，完整保留读取时的 Live／Held `readContext`、原始 before／after、失败页和实际成功字节；随后由 `MemorySnapshotReader` 回读核验。保存只消费已冻结字节，不重新读取进程、不使用现在的参数／停点覆盖历史上下文，也不隐式 Continue。同一当前 capture 重复保存返回首次成功回执，不追加第二段；响应提供项目／采样、段号、SHA-256、端点及实际字节长度。写入或回读失败后，`memoryArchive.laneBlocked:true` 阻断本会话通道续写，并保留实际写入／刷盘端点，不覆盖坏尾；启动时发现既有坏尾同样只封锁内存归档，控制与清退仍可用。离线回查／导出继续使用独立 `analyze memory read`／`export` 命令，不能把历史停点当作活控制凭据。本批新增源码尚未构建或实测。

#### 人工会话

运行 `KswordCLI.exe analyze session` 后输入 `help` 查看命令，也可用 `help capabilities` 查询单项帮助。`hello` 查看协议版本，`capabilities` 查看当前能力和限制，`quit` 关闭控制器。REPL 支持用双引号引用参数和用两个相邻的双引号表示引号内的字面双引号。背斜杠按原字面保留。命令由本端派发器解析，输入只用于该会话的命令。

以下命令在同一会话中新建项目，分别按两个已保存的修订创建采样，然后重新打开查看。创建路径应为尚不存在的专用目录。`sample status SAMPLE_ID` 可查看给定采样的冻结设置。`help project`、`help sample list` 也可在会话内使用。

```text
project create "C:\Cases\Offline Review" "First revision" "Initial scope"
sample create "First sample"
project save "Second revision" "Updated scope"
sample create "Second sample"
project close
project open "C:\Cases\Offline Review"
project status
sample list
quit
```

`project open PATH [read-only|read-write]` 接受项目目录或其中的 `project.ksaproj`，默认只读。写入已有项目时明确指定 `read-write`。当前会话只持有一个项目，打开另一个项目前先执行 `project close`。REPL 的项目身份和写入预期修订取自当前已打开的项目。需要按页查看时，使用 `sample list START GENERATION [LIMIT]` 并传回上页的 `nextStart` 与 `generation`。

采样备注使用 `sample notes SAMPLE_ID` 读取，返回 `descriptionHash` 和已保存的 `notes`；旧项目缺少备注文件时返回空字符串。保存使用 `sample save-notes SAMPLE_ID DESCRIPTION_HASH EXPECTED_NOTES NOTES`，其中散列和旧正文必须来自开始编辑时的读取结果。例如原备注为空时，使用 `sample save-notes SAMPLE_ID DESCRIPTION_HASH "" "Reviewed API and ETW"`。项目必须以 `read-write` 打开；冲突返回 `stale-revision`，保留草稿，重新读取后再决定如何保存。备注与 Qt／Light 使用同一 `samples/<sampleId>/notes.json`，不修改原采样、冻结设置或证据。

多行备注通过 JSONL 的 `sample.notes.save` 传入，`notes` 与 `expectedNotes` 中的换行使用 JSON 的 `\n`（LF）；正文上限为 UTF-8 的 64 KiB。`help sample notes`、`help sample save-notes` 提供相同命令说明。

#### R3 被动 ETW 会话

运行 `KswordCLI.exe analyze session --backend r3`，创建项目或按 `read-write` 打开已有项目。用 `process detail basic query --pid PID --json` 核对目标进程的创建 FILETIME。ETW-only 默认订阅 shared `EtwFilterModel` 的完整既有 Provider 目录（全部启用、Verbose、关键词0），也可明确指定基础 Provider。BehaviorAnalysis 显式请求 ETW 时，在同一原会话追加 WER-Diag CFG 报告，其它业务默认目录不变。普通事件仍核报头范围；所选 CFG 报告只按冻结 TDH schema 的 payload ProcessId/ProcessStartTime、原事件时间及原真实句柄授权的进程窗口核验。未知布局不获报头过滤例外；只有线程范围时不能借报告者 header TID 授权目标。记录头字段表示记录上下文，实际操作对象和线程实例需另有证据。默认目录不等于系统全部 Provider，也不自动增加 Sysmon 或其它采集器。

| REPL | JSONL 方法 | 参数和前提 |
| --- | --- | --- |
| `open PID CREATION_FILETIME [all\|PROVIDER_UUID] [DURATION_MS] TITLE [--sample UUID] [--etw-filter-file FILE] [--etw-profile kernel-syscall-v1]` | `session.open` | `params` 含 `projectId`、`pid`、`creationFileTime`、`title`，可选 `providerId`、`durationMs`、`sampleId`、`etwFilterFile`。省略 `providerId` 或使用 `"all"` 订阅既有完整目录；UUID 选择基础 Provider；两者均在原会话追加上述 CFG 报告。顶层填写 `expected.revisionId`，省略 `session`。 |
| `open PID CREATION_FILETIME api=SESSION_ID ARCHIVE authorized [DURATION_MS] TITLE` | `session.open` | 跟随显式确认授权的本地 API 归档。路径或标题包含空白时用双引号引用。JSONL 通过 `params.apiArchive` 提供路径、源会话及授权。 |
| `open PID CREATION_FILETIME api+etw=SESSION_ID ARCHIVE authorized [DURATION_MS] TITLE` | `session.open` | 在同一个新采样中跟随授权的 API 归档，并按同一 PID 和创建时间订阅 KSword 自有 ETW 提供程序及上述 CFG 报告。JSONL 同时提供 `apiArchive` 和 `providerId:"d4a71ada-81b0-4b15-a173-417f33bc8107"`。 |
| `status` | `session.query` | 传入 `open` 返回的顶层 `session`（`id`、`epoch`），`params:{}`。用新请求 ID 查询最新状态。 |
| `findings` | `session.findings` | 使用与 `session.query` 相同的会话包络。含 API 归档的会话只读返回已提交原包的规则累计匹配数及最近坐标（`source:"api-archive-follow"`）；纯 ETW 仍返回 `state:"not-configured"`，不代表检查后未发现。 |
| `stop` | `session.stop` | 传入顶层 `session`、`expected.stateRevision` 和 `params:{}`。停止 ETW，写入并读回核对原始段。 |
| `close` | `session.close` | 传入终态的顶层 `session`、`expected.stateRevision` 和 `params:{}`。释放会话，之后可开启新采样或关闭项目。 |

`pid` 与显式 `durationMs` 是 JSON 整数。**不传 `durationMs` 时持续记录**，无须发送查询驱动采集，回执的计划用 `durationMs:0` 表示没有期限。传入期限时沿用 1,000–120,000 毫秒的有限抓取。`creationFileTime` 和 `stateRevision` 是十进制字符串，单 Provider 使用不带花括号的规范小写 UUID。省略 `sampleId` 时，`session.open` 冻结本次项目修订并创建新样本；提供 `sampleId` 时，仅使用当前 `projectId` 下已经登记的原样本，保留其 `revisionId/snapshotId/revisionHash/configSemanticHash`，`title` 不改写旧样本标题。`expected.revisionId` 仍核对当前打开项目的已保存修订。对 stop 和 close 的比较依据是上次报告的 `stateRevision`。机器会话按方法、参数、会话身份和 `expected` 去重。普通请求占满账本后，有效的停止、会话关闭和项目关闭可用预留额度。持续或分段模式的 `session.query` 是不占累计账本的只读状态查询，调用方仍应为每条请求分配新 ID。`controller.shutdown` 可用新请求 ID 直接发起收尾。

例如在 `project open "PROJECT_PATH" read-write` 后执行 `open 1234 134404000000000000 10000 "ETW-only" --sample SAMPLE_UUID --etw-filter-file "E:\filters\etw.json"`，默认全目录订阅并向指定采样采集10秒；去掉 `--sample` 创建新采样，去掉 `--etw-filter-file` 不应用事件级拒收。`open PID CREATION_FILETIME PROVIDER_UUID 10000 "ETW single"` 选择该基础 Provider，并在原会话追加 CFG 报告。JSONL 示例（替换实际UUID、PID和创建时间）：

```jsonl
{"schemaVersion":1,"requestId":"etw-open-1","method":"session.open","expected":{"revisionId":"20000000-0000-4000-8000-000000000001"},"params":{"projectId":"10000000-0000-4000-8000-000000000001","sampleId":"30000000-0000-4000-8000-000000000001","pid":1234,"creationFileTime":"134404000000000000","durationMs":10000,"title":"ETW-only","etwFilterFile":"E:\\filters\\etw.json"}}
```

CFG 首个 profile 仅支持 WER-Diag GUID ad8aa069-a01b-40a0-ba40-948d1d8dedc5 的 5/v0，逐项核 TDH 字段类型、长度引用、报头位宽及完整 payload。所选事件的完整 TRACE_EVENT_INFO 原字节随同条 raw 元数据保存，schema 超过64KiB、资源失败或未知版本保持 Unknown；旧档缺 schema 不借本机新 schema 补授权。已核验事件的 project/read 结果可提供 protectionReport：原流、段号、记录序号、来源代次、SHA256 与同段来源回执均可回查。system-reported-cfg-block 仅是独立进程级报告，sourceAuthentication=unknown；保护失败认证、实际分支执行、目标非法性和受害线程身份保持未知。Provider Enable 错误与共享 session loss 分开，不由零观察推断完整覆盖。

ETW-only 复用 `PassiveEtwSource`、原有限/分段写入和双流检查点；不启动 API Agent，也不跟随 API 文件。`etwFilterFile` 只读接受原 Qt ETW v1/v2 配置，最大4MiB，在创建sample或启动来源前解析、验证并冻结；回调复用原解码器和 `EventMatchesEtwConfig(..., false)`。`pre` 拒收记入 `source.preFiltered`，`post` 不改变原始归档；计划保存 `eventPrefilter/etwFilterStage` 声明，不复制配置正文到每段，也不承诺历史读取时恢复该外部文件。计划的 `providerIds` 保存实际订阅目录，`providerId` 是同一会话覆盖计数的锚点，不代表所有事件来自它。`source.providers[]` 分别报告实际Enable与原生PID筛选结果；部分Provider失败仍归档成功来源并返回partial，不把未启用当作零观察成功。

指定sample只在原 `ProjectDocument` 独占写租约下追加，同一个控制器仍只允许一个活动session。已有ETW流逐段核验计划身份、raw/records/检查点、SHA、连续序号及完整文件尾，最后一段必须已封终段且原生来源已清退或明确启动失败；缺段、孤立正文/标记、未封尾和未清退来源拒绝追加，不覆盖、修复或重建旧sample。续采生成新的session epoch和source epoch，段号/原始序号沿原流继续，来源计数从本次采集重新开始，`appendAfterOrdinal` 明示接续边界。已有主流ETW沿 `raw/records/checkpoints` 续段；主流已由API或其它来源使用时，沿已有 `raw-etw/records-etw/checkpoints-etw` 追加。物理流名不代表混采，ETW-only使用独立流时历史回执 `kind=etw-only`；有API档时两路仍各自报告。

`r3` 的 REPL 和 JSONL 均可跟随已授权的本地 WinAPI 归档。JSONL 使用 `apiArchive` 对象代替 `providerId`，提供 `path`（现有 `.jsonl` 的绝对路径）、`sessionIdentity`（非零十进制字符串）和 `authorized:true`。继续传入 `projectId`、`title`、`pid`、`creationFileTime` 和 `expected.revisionId`。可选的 `durationMs` 沿用相同范围。该来源仅提供文件与归档声明的一致性证据。`source.validatedRows` 是已校验的完整归档行数，`archive.recordedRows` 是已提交并回读的原包数，`source.coverage` 为 `unknown`。停止时固定可见文件边界，报告是否到达截止位置和未完成的尾部。 [方法契约](../schemas/behavior_analysis/live-etw-session.schema.json)

混采的 `source`、`archive` 和 `rules` 仍描述 API；`etw.source`、`etw.archive` 单独报告原生统计、队列丢弃与已提交水位。API 保留 `raw`，ETW 写入 `raw-etw`、`records-etw` 和 `checkpoints-etw`，两路段号和原始序号各自递增。历史 `sample status SAMPLE_ID capture ORDINAL` 一次返回该段号在两路的独立校验结果，并不表示同号段覆盖同一时间。用 `archive inspect SAMPLE_ID raw-etw ORDINAL graph` 回查已提交的混采 ETW 观察；API 仍使用 `raw`。历史 API 行可能早于 ETW 订阅，两路共同归档不证明全量覆盖、时序对齐或因果关系。ETW 只有目标实际发出该提供程序的事件时才会有观察。

被动 API 会话的 `readiness.state=attached` 对应同一冻结身份下的历史 `HooksInstalled` 声明。`observed` 对应至少一个匹配的普通 API 原包已经通过归档回读及检查点发布。`firstRaw` 给出段号、原始记录序号和源行号。`stopped-no-match` 表示正常读完停止边界且无匹配。读取或存储中断时分别报告 `source-interrupted` 和 `archive-interrupted`，保留此前发布的坐标。生产连接仍由 `source.diagnosis.producerConnection` 表示，被动来源为 `unknown`。

开始跟随时，`plan.rulePresetSet` 冻结细分预置版本。每段回读并发布检查点后，自动对本段分类线索求值。`rules` 返回累计命中、末次命中的规则 ID 和原始坐标，采集覆盖为 `unknown`。求值失败单独报告 `evaluation-failed`，此前命中和已提交原包仍可回查。停止后使用 `analyze replay-api-rules --profile by-category` 对账。

`source.state=running` 表示工作线程已提交 `ProcessTrace` 调用。`source.startupAbort` 记录快速停止时明确跳过的调用阶段。`source.tailDeliveryUnconfirmed=true` 表示无法确认收尾阶段的完整交付，采样状态为 `partial`。原生错误码、系统丢失和本地队列丢失分别报告。所有显式ETW-only调用使用既有32,768条/32MiB队列和分段writer；旧格式归档仍兼容读取。每条最多保存4,096字节 `UserData` 前缀，超过时保留截短计数。手动停止、目标退出、到达期限、取消、输入EOF和输出交付失败沿原路径收尾；分段模式在原调用线程边停边排空，停止线程不访问writer。`cleanup-pending` 表示原生清退未确认，可用新的请求ID和当前修订重试 `session.stop`；已清退但启动/消费失败仍保存可核验终段，不改写为完整成功。正常EOF或主动退出时，如果本次仍持有部分采样，退出码为 `6`，`summary.clean` 独立报告清退状态。

R3 账本为首次停止、一次新的清退重试、关闭采样和关闭项目预留回执空间。重放原停止 ID 不会再次调用原生 API。如果重试后仍无法清退，可能没有空间继续接受新的停止 ID；应保留最后一份清退回执，不将待归档状态当作成功。

所有显式ETW-only调用（包括有限时长）约每秒或队列达到阈值时复用原分段writer封段，每段最多2,048条及1MiB实际载荷与schema编码预算，实时轮次最多两段；旧单段归档仍可读取。所有段沿用当前来源代次及冻结目标，刷盘读回后才发布对应流的raw/records检查点。`archive.segmentOrdinal` 和 `archive.recordedObservations` 报告最近已提交段及本次来源已提交条数，`archive.rawStream/published` 给出实际流名和坐标；磁盘故障保留此前发布前缀，不跳段。停止后封存终段；用 `sample status SAMPLE_ID capture ORDINAL` 或 `sample.query` 的 `includeCapture:true`、`captureOrdinal` 从现有统一历史页回读，支持原 `captureSource/capturePid/captureName/captureAfter/captureLimit`，`finalSegment` 保留每次来源代次的终段边界。分页仍限定各来源所选段，不提供全采样全局时间游标；同一sample含多次续采也不证明时钟对齐或因果关系。采样创建描述中的 `not-collected` 保持原冻结语义。用 `archive inspect SAMPLE_ID raw ORDINAL` 或实际的 `raw-etw` 流读取核对封装/graph。[被动 ETW 会话 schema](../schemas/behavior_analysis/live-etw-session.schema.json) · [检查点 schema](../schemas/behavior_analysis/etw-terminal-checkpoint.schema.json)

旧的 REPL `sysmon=GUID`、JSONL `sysmonTargetGuid` 以及在本会话中直接指定 Sysmon Provider UUID 均返回 `invalid-params`，不会创建采样、启动来源或自动切换到其他来源。

#### JSONL 会话

以 `KswordCLI.exe analyze session --input jsonl --output jsonl` 启动，使用管道或文件作为 stdin、stdout 的字节流。启动选项允许的组合是 `repl/text` 和 `jsonl/jsonl`。`session` 的输出选项为 `--output`，`--json` 适用于一次性的 `capabilities`。长程客户端应保持 stdin 可写并持续读取 stdout。启动参数失败的诊断来自 stderr，会话内错误通过 stdout 的协议记录返回。

每条请求是一个对象，包含整数 `schemaVersion:1`、`requestId`、`method` 和对象 `params`。下列三行可依次发送给同一进程。协商是可选步骤，`acceptVersions` 接收 1–16 个正的 uint32 整数，含 `1` 即可协商成功。`controller.capabilities` 和 `controller.shutdown` 的 `params` 必须为空对象。

```jsonl
{"schemaVersion":1,"requestId":"q1","method":"controller.hello","params":{"acceptVersions":[1]}}
{"schemaVersion":1,"requestId":"q2","method":"controller.capabilities","params":{}}
{"schemaVersion":1,"requestId":"q3","method":"controller.shutdown","params":{}}
```

- 输入使用无 BOM 的严格 UTF-8，每行以 LF 或 CRLF 终止。正文上限为 1 MiB，容器最多 32 层（根容器计第 1 层），对象最多 128 键，数组最多 4096 项，JSON 值最多 65,536 个。`requestId` 和 `method` 各最多 128 个 UTF-8 字节且不能为空，禁止 ASCII 控制字符。重复键、浮点、溢出整数、非法 UTF-8 及未知字段会拒绝。超长行或 EOF 前的非空残帧会结束输入协议。
- 第一条 stdout 记录为 `hello`，其中包含能力。每条记录都有相同的 `controllerId` 和递增的十进制字符串 `streamSequence`。具有有效 ID 的已解码请求返回 `response`，该阶段使用 `phase:"completed"`。无法解码有效 ID 时返回 `protocolError`，其中 `requestId` 为 `null`，另有 `inputSequence` 和可用的字节偏移。成功关闭时 `summary` 为最后一条记录。每条输出正文最大 256 KiB，输出队列包含最多 16 条记录（含正在写入的记录），最早待写记录达到 5 秒上限时终止交付。
- 本进程的回执账本最多 4096 项、32 MiB，以 ID、方法、规范化参数、序列化结果和每项固定开销计费。成功查询及项目状态变更方法进入派发后的成功或失败回执都会保留。同一 `requestId`、方法和等值参数重放原回执，对象键顺序不影响等值判断。重放在当前项目和修订校验之前完成。复用已登记 ID 进行另一请求时，返回 `request-id-conflict`。账本满时返回 `request-ledger-full`，仍可重放既有回执，并为当前项目的有效 `project.close` 保留一项及 2 KiB，亦可用新 ID 直接关闭控制器。账本随进程退出而销毁。
- `quit`／`controller.shutdown` 和正常 EOF 触发收尾。Ctrl-Break 请求有序关闭，Ctrl-C 在当前无前台任务的会话中保持会话可用。调用方以最终 `summary` 确认收尾。stdout 断开或停止读取时可能收不到该记录。

| 会话退出码 | 条件 |
| --- | --- |
| `0` | 主动关闭或正常 EOF，最终 `summary` 已写出。 |
| `1` | 启动用法错误，或输入协议因超长行、EOF 残帧而终止。 |
| `3` | 流 I/O、输出交付或内部执行失败。 |
| `6` | Ctrl-Break 请求有序关闭，最终 `summary` 已写出。 |

单次请求的失败由记录中的 `error.errorId` 表达。会话退出码只表示最终会话结果。完整字段见 [A0.2 离线 CLI 协议](../schemas/behavior_analysis/method-contract-v1.md)。

#### 项目方法

| 方法 | `params` 字段 | REPL | `result` |
| --- | --- | --- | --- |
| `project.create` | `path`、`settings` | `project create PATH TITLE [NOTES]` | 项目信息 |
| `project.open` | `path`，可选 `access` 为 `read-only` 或 `read-write` | `project open PATH [read-only\|read-write]` | 项目信息 |
| `project.query` | `projectId` | `project status` | 项目信息及已保存的断点定义 |
| `project.save` | `projectId`、`expectedRevisionId`、`settings` | `project save TITLE [NOTES]` 或 `project save settings EXPECTED_REVISION QUOTED_JSON` | 保存后的项目信息 |
| `project.close` | `projectId` | `project close` | `projectId`、`closed:true` |
| `sample.create` | `projectId`、`expectedRevisionId`、`title` | `sample create TITLE` | 采样详情 |
| `sample.list` | `projectId`，可选 `generation`、`start`、`limit` | `sample list [START GENERATION [LIMIT]]` | `projectId`、`generation`、`start`、`sampleCount`、`nextStart`、`samples` |
| `sample.query` | `projectId`、`sampleId`，可选布尔值 `includeCapture`；启用时可选 `captureOrdinal`、`captureApiOrdinal`、`captureEtwOrdinal`、`captureNetworkOrdinal`、`captureAfter`、`captureLimit`、`captureSource`（`all|api|etw|network`）、`capturePid`、`captureName`、`captureOrder`、`captureTimeDomain`、`captureClockId`、`captureSourceEpoch`、`captureTimeFrom`、`captureTimeTo`、`captureWindow` | `sample status SAMPLE_ID [capture [ORDINAL [AFTER [LIMIT [SOURCE [PID [NAME]]]]]]] [--api-ordinal N] [--etw-ordinal N] [--network-ordinal N] [--order source|time|sample-time] [--time-domain all|filetime-100ns|qpc] [--clock-id ID] [--source-epoch EPOCH] [--time-from N] [--time-to N] [--window SHA256]` | 采样详情、同采样 API/ETW/network 统一历史事件页；保留各来源坐标、规则命中和未知/丢失状态 |
| `sample.notes.query` | `projectId`、`sampleId` | `sample notes SAMPLE_ID` | 原采样描述散列、已保存备注；缺备注文件为空串 |
| `sample.notes.save` | `projectId`、`sampleId`、`descriptionHash`、`expectedNotes`、`notes` | `sample save-notes SAMPLE_ID DESCRIPTION_HASH EXPECTED_NOTES NOTES` | 原身份与已提交正文，`saved=true`；冲突不覆盖旧备注 |
| `api.detail` | `projectId`、`sampleId`、`ordinal`、`recordSequence`，可选 `expectedSha256` | `api detail SAMPLE_ID ORDINAL RECORD_SEQUENCE [EXPECTED_SHA256]` | 同一已核验原始段中的精确 API 记录详情 |

`settings` 包含 `title` 和 `notes`。标题为 1–1024 个 UTF-8 字节。备注最多 64 KiB，可以为空，允许制表符和 LF。项目、修订及采样身份使用规范小写 UUID。`project.save` 与 `sample.create` 在写入前核对项目身份和已保存修订。身份不符返回 `project-id-mismatch`，修订过期返回 `stale-revision`。只读打开后写入返回 `project-read-only`。关闭当前项目、重新打开后使用新请求 ID 查询新快照。

`project.save` 可在完整 `settings` 中携带 `breakpointDefinitions`。字段最多 64 条，显式 `[]` 表示清空。已有定义携带 `project status` 返回的 ID 和逐项修订，新增项携带 `"breakpointDefinitionId":""` 和 `"definitionRevision":"0"`。项目写入器为新项分配 ID，保存后通过 `result.settings` 返回已提交定义。升级后的项目每次保存都要提供完整定义集合。历史采样通过 `frozenSettings` 返回创建时采用的版本。定义在项目中保存声明式配置意图。 定义字段与约束

REPL 的完整配置写法使用 `project status` 返回的 `revisionId`。把整个 JSON 对象放入一个双引号参数，内部双引号按 REPL 规则写两次。以下示例提交空定义集合，执行前把修订 UUID 换成所选项目的基准修订。

```text
project save settings 20000000-0000-4000-8000-000000000001 "{""title"":""调查项目"",""notes"":"""",""breakpointDefinitions"":[]}"
```

项目信息包含 `projectId`、`createdUtc`、`settings`、`revisionId`、`revisionHash`、`configSemanticHash`、`generation`、`sampleCount`、`access`、`recoveredPrevious`、`primaryFailure`。列表中的采样行包含 `sampleId`、`title`、`createdUtc`、`revisionId`、`snapshotId`、`descriptionHash`、`status`。采样详情在采样行基础上还返回 `projectId`、`generation`、`frozenSettings`、`revisionHash`、`configSemanticHash`。`createdUtc` 为 FILETIME 纪元的 100ns 值。时间、计数和代次使用规范十进制字符串。

`sample.list` 默认从 `"0"` 开始，`limit` 为 1–256 的 JSON 整数，默认 256。显式 `start` 需要指定 `generation`，两者均使用规范十进制字符串。超出输出帧预算时返回放得下的完整行，`nextStart` 等于本页起点加实际返回行数。到末尾时 `nextStart` 为 `null`。代次不符返回 `stale-generation`，从新快照第一页重新查询即可。

`sample status SAMPLE_ID capture` 或 `sample.query` 的 `"includeCapture": true` 会从同一采样的首个 Stored 原始段读取 `captureArchive`。`captureArchive.events` 是同一次请求附带的统一历史窗口：`captureOrdinal` 选择来源段，`captureAfter`/`captureLimit` 使用有界页游标，`captureSource` 按 `all|api|etw|network` 筛选，`capturePid` 只匹配归档记录中的原始 PID，`captureName` 只匹配事件名或同记录已采进程名。筛选和分页不修改归档事实；页内按 `source-coordinate` 排列，不宣称跨 API、ETW、network 的全局时间顺序。每行保留 `coordinates`、来源代次、实际时间域、PID/TID、名称采集状态、同记录已采字段、规则 `behavior(s)` 与 `ruleDiagnostics`；`eventTime` 为 API／ETW／network 共用的原始时间对象，含 `value`、`domain`、`status`、`clockId`、`sourceEpoch` 与 `comparable`；不改变既有时间别名，QPC仅在时钟和来源代次完整时参与筛选／排序。缺失来源、时间、名称或身份保持 `null`/`unknown`，不查询当前进程。统一页根部的 `coverage` 分别报告三路实际核验、未发布、失败、截断和 network `loss`，`status=partial` 不覆盖任何已核验来源的原始事实。

旧字段和独立 `captureArchive.api`、`captureArchive.etw`、`captureArchive.network` 回执保持兼容。原始段仍须通过项目、采样与配置身份、记录顺序、校验和、来源一致性及结束计数检查。读取上限为 4 MiB；统一窗口另受单段观察页上限和响应预算约束，`page.nextAfter` 为当前筛选页的继续游标。`missing` 表示段未生成或找不到，`unavailable` 表示文件不可读，`limit-exceeded` 表示段或读取预算超过限额，`unrecognized` 表示首条记录使用其它格式，`invalid` 表示内容或身份核对失败。采样顶层 `status` 保留创建描述。历史查询只读归档，当前活会话用 `session.query` 查询。重试读取使用新的请求 ID。

统一页的 `captureOrdinal` 默认 `"1"`，同时选择各来源自己编号的该段，不表示三路属于相同时间区间，也不跨段遍历整个采样。`captureAfter` 是筛选后结果的零基偏移，默认 `"0"`；`captureLimit` 默认 `"50"`，范围1–100。这三个 JSONL 字段均使用规范十进制字符串，`capturePid` 使用正 JSON 整数，`captureSource/captureName` 使用字符串。返回顺序为 API、ETW、network，再按各自原记录序号；改变来源、PID、名称或段号后应从偏移0重新查询。名称采用ASCII大小写不敏感的子串匹配，中文等UTF-8内容原样匹配。REPL 的后续参数按位置填写，例如 `sample status SAMPLE_ID capture 2 0 25 etw 1234 "Create"`；JSONL 可单独指定可选筛选字段。

统一窗口的 `page.hasMore/nextAfter` 只描述所选段、所选筛选条件下尚未返回的行。达到响应预算时缩短页长，`responseLimited=true`，游标只推进实际已返回的完整行。若单行也无法容纳，返回 `status=limit-exceeded` 与 `page.blockedRecord` 原坐标，游标不跳过该记录；此时应按原坐标使用来源专用详情入口读取。若冻结设置与旧来源回执本身已超过整帧预算，命令返回 `response-too-large`。API／ETW 的 `coverage.*.terminal` 保留该段已有源端计数、丢失、失败、生命周期或清退声明；已核验仅指归档核验，不代表来源采集完整。旧无检查点 ETW 与未发布 API 跟随档仍保留旧摘要，统一页不从未提交内容补造事件。

混合历史可分别指定 `captureApiOrdinal`、`captureEtwOrdinal`、`captureNetworkOrdinal`；REPL 对应 `--api-ordinal N`、`--etw-ordinal N`、`--network-ordinal N`。未指定的来源仍沿用 `captureOrdinal`，显式 `"0"` 表示本次浏览不再读取已消费来源，并不证明采集完整。三字段使用规范十进制字符串且要求 `includeCapture:true`，只影响统一事件窗口；旧来源专用回执仍按原参数读取。`requestedOrdinals` 报告实际三路位置。例如 `sample status SAMPLE_ID capture 1 0 25 --api-ordinal 0 --etw-ordinal 2 --network-ordinal 1` 读取 ETW 第2段和网络第1段，不重复读取 API 终段。

`page.nextCursor` 带齐三路独立位置：页内尚有行时保持全部段号，只推进 `captureAfter`；窗口消费完才分别进入可续查来源的下一段，已消费终段冻结为零，失败或未发布来源停在原边界。某路失败不阻止其它可续查来源推进，也不能借其它来源越过坏段；没有任何可前进来源时不生成重试循环。续查必须转发游标全部非null字段，不能只取旧 `captureOrdinal`，同时沿用项目、采样和页长。修改段号、过滤或排序后将 `captureAfter` 重置为零。`continuationState=next-segment-unverified` 只是下一次核验请求，`sampleComplete` 仍为null；多次独立来源窗口不组成全采样全局时间排序。

统一历史窗口的时间选项仅作用于 `captureArchive.events`，不会改变来源专用回执或原归档。`captureOrder` 默认 `source`；设为 `time` 后，在本次所选来源段内按时间升序排列：FILETIME 合为一组，QPC 按归档 `clockId` 和 `sourceEpoch` 分组，各组内按原始刻度排序；相同时刻按来源坐标稳定排列。缺失时间或缺少可比时钟身份的行放在所有已知时间组之后，原值仍可查看。`ordering=time-domain-groups; requested-segments-only` 与 `timeOrdering` 公开此范围；各组的排列不表示时钟已对齐，下一段仍可能含有更早的事件。

`captureTimeDomain` 为 `all`（默认）、`filetime-100ns` 或 `qpc`。指定时间域时，只保留有可比时间的对应事件；FILETIME 的 `captureTimeFrom`、`captureTimeTo` 使用原始100ns刻度，QPC使用原始计数，均为可单独省略的闭区间边界，JSONL字段使用规范十进制字符串。使用边界必须指定单一时间域，QPC还必须指定非空的 `captureClockId` 和 `captureSourceEpoch`，分别复制同一原事件 `eventTime.clockId` 与 `eventTime.sourceEpoch`，不能仅凭同名时钟跨来源代次比较。两字段只适用于QPC；指定来源代次时必须同时指定时钟标识。不带时间边界时仍可只指定时钟标识，查看其不同代次的独立分组。不能将墙钟值用于QPC。起点大于终点时返回参数错误。改变排序或任何筛选后，从 `captureAfter=0` 重新查询。

REPL时间选项放在旧位置参数之后，例如 `sample status SAMPLE_ID capture 2 0 25 --order time --time-domain filetime-100ns --time-from 134404000000000000 --time-to 134405000000000000`；不带时间选项时保留原命令行为。JSONL对应 `"captureOrder":"time","captureTimeDomain":"filetime-100ns","captureTimeFrom":"134404000000000000","captureTimeTo":"134405000000000000"`，同时沿用 `projectId`、`sampleId`、`includeCapture:true` 等原字段。`page.nextCursor` 保留时间条件、`captureSourceEpoch` 和排序；续查只复制非null字段并沿用原采样和页长。QPC示例：`sample status SAMPLE_ID capture 1 0 25 network --order time --time-domain qpc --clock-id CLOCK_ID --source-epoch SOURCE_EPOCH --time-from 100 --time-to 200`，身份使用原行值。

`captureOrder="sample-time"`（REPL `--order sample-time`）提供跨段同钟合并窗口。必须指定 `captureTimeDomain=filetime-100ns` 或 `qpc`；QPC无论是否设置时间边界，都必须携带原行的完整 `captureClockId` 和 `captureSourceEpoch`。FILETIME以共享墙钟跨来源合并，不按来源代次拆成互不相通的时间组；QPC不转换为墙钟，不混合不完整身份、其它时钟或其它代次。未知或不属于所选时间域的行不进入此模式，仍可用旧 `source`／`time` 模式查看。

从各自独立的来源游标开始，每路最多读取两个连续完整段；段号只用于沿该lane核验，不能表示跨lane时间对齐。全部已核验行应用同一闭区间、PID、名称条件后按原时间升序合并，相同时刻按来源／段／记录坐标确定顺序。`scope=bounded-same-clock-merge`、`ordering=same-clock-ascending; bounded-contiguous-source-prefixes`；`timeWindow.from/to` 是本次全部匹配行的实际最小／最大原始时刻，空窗口为null，`page.totalMatchingInWindow` 是窗口匹配总数。该窗口不是完整采样索引；读到已核验前缀时仍明确返回 `status=partial`，`timeOrdering.globalChronological=false`，后续窗口可能含更早事件。持续转发游标可以浏览其余前缀；没有匹配行的窗口同样可继续，不以时间上限提前停止lane读取。

`coverage.api/etw/network` 分别保留 `firstOrdinal`、`verifiedSegments`、`segmentBudget=2`、`segmentBudgetReached`、`nextOrdinal` 及逐段 `segments[].requestedOrdinal/receipt`；其中原回执保留SHA、终态、丢失和错误。来源失败只保留已核验段，下一位置停在失败段；另一路仍可继续。窗口行消费完时只推进各自真实位置，终段冻结为0；不跳过坏段或未发布段。沿用原读取上限：API从首段连续核验、最高128段，network最高4096段，单段读取预算及原检查点约束不变；达到限制如实报告，不宣称已浏览余下采样。

窗口内分页为 `continuationState=same-time-window`，`page.nextCursor.captureWindow` 携带 `timeWindow.digest`，REPL对应 `--window SHA256`。所有续页必须转发全部非null游标字段并沿用项目、采样和页长；本模式非零 `captureAfter` 缺少摘要会被拒绝。摘要绑定同一项目／采样、已读取的段摘要与边界状态、筛选和规则库；归档追加、失败恢复或规则变化导致窗口改变时，返回 `status=stale-window`、空rows和空nextCursor，不沿旧偏移跳行。此时保持本窗口原三路起点，移除 `captureWindow` 并以 `captureAfter=0` 重读；需要增量消费的调用方可按原坐标去重。窗口全部消费后游标清除摘要、偏移归零，状态为 `next-time-window-unverified`；下一次读取建立新窗口。响应预算只缩页，不裁记录；单条过大仍保留原坐标和未推进游标。历史身份与摘要均不获得实时控制权。

例如 `sample status SAMPLE_ID capture 1 0 25 --order sample-time --time-domain filetime-100ns --time-from 134404000000000000 --time-to 134405000000000000`；JSONL使用 `"includeCapture":true,"captureOrder":"sample-time","captureTimeDomain":"filetime-100ns","captureTimeFrom":"134404000000000000","captureTimeTo":"134405000000000000"`。从返回的 `page.nextCursor` 复制独立段号、偏移、筛选与摘要继续。QPC示例为 `sample status SAMPLE_ID capture 1 0 25 network --order sample-time --time-domain qpc --clock-id CLOCK_ID --source-epoch SOURCE_EPOCH`；它只合并该原时钟及代次的跨段事件。

ETW 的 `finalSegment=true` 只结束一次来源会话；向同一sample续采后，统一历史页会核验紧邻下一段的检查点，并通过 `coverage.etw.nextCheckpoint` 报告发现结果。已核验的后续检查点允许游标继续到新会话；缺标记仍为当前已知前缀，不扫描更大的段号。紧邻检查点损坏时保留当前段事件并报告partial；当前行消费完后游标仅定位到该坏段，不能越过它，也不重复发布前一段已消费的行。实际读坏段失败且无其它可推进来源时为 `readback-blocked`。检查点核验不替代后续事件页读取，也不表示整个sample已完成。

跨段连续浏览使用 `page.nextCursor`：页内还有记录时保留 `captureOrdinal` 并推进 `captureAfter`；当前页读完且有来源明确未终段，或 ETW 终段之后已有紧邻的已发布检查点时，返回下一段号和偏移0，同时保留来源、PID和名称筛选。JSONL续查需沿用同一 `projectId`、`sampleId`、`includeCapture=true` 和页长，将游标中的非null字段复制到参数；REPL按相同段号、偏移与筛选继续查询。`continuationState=next-segment-unverified` 只表示建议读取下一段，不表示下一段已存在或已核验。遇到损坏或读取失败时不跨段跳过；来源尚未发布下一段时可原位重试。`at-published-frontier` 仅表示本次读取达到当前已知前缀，`sampleComplete=null` 不宣称采样完成。各来源段号和时间域仍独立，跨段游标不提供全局时间排序。

被动 API 跟随档的 `captureArchive.kind` 为 `api-archive-follow`。查询指定段时从首段开始连续核验，每次最多 128 段，每段最多 512 KiB。成功返回本段的 Stored 坐标、SHA-256、源行范围和本端终段回执。源行范围的下界 `previousSourceSequence` 为排他端点，`lastSourceSequence` 为包含端点，两者相等表示本段没有原包。`pending` 表示所需检查点尚未找到，`invalid` 表示标记或已提交端点内的内容核验失败，两种情况都携带最后连续核验的段号。无提交标记的旧跟随档报告 `legacy-unpublished`。`archive.inspect` 仍可检查原始段的封装及标记端点以外的字节。历史查询直接读项目归档，源覆盖保持 `unknown`。[API 跟随检查点](../schemas/behavior_analysis/api-archive-checkpoint.schema.json)

历史采样有终态检查点时，`captureArchive.checkpoint=verified` 表示两个流的 SHA-256 及精确前缀端点已复核。端点之后的尾部留给恢复流程。检查点或引用缺失时，已有检查点的采样会返回 `captureArchive.status=invalid` 及 `checkpoint=invalid`。旧项目和未发布检查点的采样仍可读取完整原始段，回执省略 `checkpoint` 字段。

#### 归档段封装检查

`archive inspect SAMPLE_ID STREAM ORDINAL [END_OFFSET]` 检查当前打开项目中的一段 Stored 归档。会话内可用 `help archive inspect`。JSONL 方法 `archive.inspect` 接收当前的 `projectId`、该项目已经登记并验证的 `sampleId`、`stream`、`ordinal`，以及可选的 `endOffset`。`stream` 只能为 `raw`、`records` 或 `control`。`ordinal` 是大于零的规范十进制 `u64` 字符串。`endOffset` 是 `"0"` 至 `"1073741824"` 的规范十进制字符串，指定段内检查范围的排他字节端点。省略时按开始检查时观测到的文件大小扫描，仍受 1 GiB 段大小限制。项目解析器只用采样、流和段号定位文件。

结果包含 `projectId`、`sampleId`、`generation`、`stream`、`ordinal`、`createdUtc100ns` 和 `framingStatus`。`framingCoverage` 提供 `requestedEndOffset`、`fileBytes`、`scanLimitBytes`、`framedBytes`、`blockCount`、`lastBlockOrdinal`、`lastSequence`。时间、偏移和计数以规范十进制字符串返回，无法确认的可选值为 `null`。`requiredRecordCount`、`unsupportedOptionalRecords` 和 `unsupportedRequiredRecords` 只统计已通过封装校验的块。`interpretedBytes` 与 `durableBytes` 均为 `null`，分别表示尚无记录正文解释和归档持久化水位证据。

`framing-complete` 表示本次检查范围通过封装校验。`truncated`、`corrupt`、`unsupported` 和 `io-error` 仍返回读到的检查结果和已验证前缀。`framingError` 为 `null` 或包含稳定的 `reason`、十进制字符串 `offset`、整数或 `null` 的 `win32Error`。例如 `identity` 指段头身份与所选段不符，`end-of-file` 指检查端点超出文件大小或可读范围未覆盖完整封装，`codec` 指当前扫描器不支持的编码。无效参数（包括流名）返回 `invalid-params`，当前项目中找不到采样返回 `project-data-not-found`，缺少所选流目录或段文件分别返回 `archive-stream-unavailable` 和 `archive-segment-unavailable`。JSONL 以相同请求 ID 和参数重放已保存的检查结果，请求错误可重试。使用新的 ID 检查当前归档字节。

#### 归档证据图

打开项目后，用 `archive inspect SAMPLE_ID raw ORDINAL graph [LIMIT [AFTER_SEQUENCE EXPECTED_SHA256]]` 读取指定段的一页证据。JSONL 使用 `archive.inspect`，参数为 `projectId`、`sampleId`、`stream:"raw"`、`ordinal` 和 `view:"graph"`。`limit` 是可选整数，范围 1–100，默认 100。`afterSequence` 默认 `"0"`。翻页时保留同一采样与段号，将 `nextAfterSequence` 和 `prefix.sha256` 分别传为 `afterSequence` 和 `expectedSha256`，并使用新的请求 ID。`nextAfterSequence:null` 表示本段没有剩余观察。前缀散列变化返回 `stale-revision`。图视图的读取端点由归档校验确定。

API 图页用 `apiInputKind` 解释 `sourceSequence`：`cooperative-pipe` 是普通包流水号，`closed-jsonl` 和 `jsonl-follow` 是文件行号，`legacy-unspecified` 表示旧档未声明。此字段只在整段或检查点核验后公布，不认证历史生产者。`archiveSource` 的原有分组保持不变；ETW 和回调图页不返回此字段。

`api detail SAMPLE_ID ORDINAL RECORD_SEQUENCE [EXPECTED_SHA256]` 精确读取 `raw` 通道中的一条 API 记录，复用图视图的来源和归档核验。段号与 `recordSequence` 使用正数十进制字符串；记录号来自 Stored 坐标，不能使用普通包流水号或 JSONL 行号替代。JSONL 方法为 `api.detail`，参数见项目方法表。返回 `record`、所选项目和采样、段号及实际前缀 `sha256`；指定 `expectedSha256` 后摘要变化返回 `stale-revision`，指定位置没有 API 记录返回 `project-data-not-found`。此命令只读历史记录。

已发布 API 跟随档中的未分类调用也可用 `api.detail` 按原坐标查看，例如 `CloseHandle`。`record.apiPacket` 保留原模块、API 名称、详情文本、原始结果码与结果种类、FILETIME、PID/TID、采集会话及已采进程身份；`hookAddressBits` 是原字段位值，不在未核验返回约定时解释成成功返回。`classificationStatus=not-classified` 时 `apiFamily/apiCategory` 为 `null`，不产生行为或执行结论。已分类调用同时保留原有强类型返回和版本化字段。图查询仍只返回原有已分类 API 线索，不因详情能力扩大图分页。旧导入档只包含导入时保留的线索，不能恢复未保存的调用。

统一历史表的 `events.rows[].apiPacket` 与 `api.detail` 的 `record.apiPacket` 共用原包字段投影，包含 `returnValueCaptured`、`returnValueBits` 和 `duration`；已采零值保留，不能按零值当作缺失，也不能绕过已采有效位推断返回语义。现有 `NAME`／`captureName` 筛选同时搜索 API module、detail 和 ETW summary，不新增参数；修改筛选仍需重置 AFTER，翻页继续传递原游标。详情和统一表可保留普通未分类 API 原包，规则准入仍要求非空 clue，不据原包字段生成行为结论。

`api.detail` 的 `record.apiMemoryLifecycle`、`archive.inspect` 图页对应行的 `apiMemoryLifecycle`、API 归档回放和普通 monitor 输出共用 AAIM1 投影。`kind` 区分 `allocate`、`protect`、`free-request`；`eventType` 区分成功分配、成功可执行保护变更、普通保护变更和释放请求的真实返回结果。字段保留原 `sourceSessionIdentity`、源 ABI、源/目标创建 FILETIME、独立有效位、输入范围、Allocate/Protect 成功后的实际输出范围、原类型/保护参数、`oldProtectionValid`、`status` 与 `returnValid`。缺有效位的值为 `null`，不会从当前进程或输入范围回填。Free 不读回输出范围，`actualReleasedRange` 和 `allocationGeneration` 保持 `null`，不因 size=0 推断整区释放；执行和因果仍未知。旧摘要或损坏 AAIM1 不产生这些结构字段，原包继续保留。

支持通过段尾计数校验的 API 导入段、通过连续检查点校验的被动 API 跟随段，以及通过双流检查点校验的 ETW 段。被动跟随读取从第 1 段校验至请求段，最多 128 段。`archiveSource` 为 `api-follow-checkpoint` 时，`finalSegment` 标记当前段是否为终段。`prefix` 标明已核验字节端点、末块、末序号和 SHA-256。每条 `observations[]` 保留来源标识、代次、原生序号及 `raw` 坐标。`recordOffset` 和 `inlineOffset` 分别指向记录头与内联数据。`tree.unresolvedCandidates` 与 `tree.contextObservations` 保存本页候选和上下文各自的 `raw.recordSequence`。`headerPid` 和 `headerTid` 是来源报头提示。实例、执行和 `finding` 为 `null`，`nodes` 与 `relations` 为空，`sourceCoverage` 为 `unknown`。`observationCount` 统计本段核验范围内的全部来源观察。损坏或缺失证据返回请求错误。[方法 schema](../schemas/behavior_analysis/archive-inspect-method.schema.json)

`archiveSource:"ksword-callback-batch"` 表示已核验 KSword 自有线程创建通知的完整 `raw/1`。`callbackHints` 区分通知上下文和目标 PID/TID；`notificationUtc100ns` 是归档中的原始通知采时，值为正时以十进制字符串返回，其余为 `null`，不作为线程创建时间。`sourceSequence` 是驱动源序号，`raw.recordSequence` 是归档记录号，`raw.recordOffset` 和 `raw.inlineOffset` 分别指向记录头和原包。回调只作为上下文，实例、结果和执行未知，`finalSegment` 为 `null`。该入口只读回放。

`callbackBatch` 在首页、续页和完整空批次均返回同一份批次回执。`afterSequence`、`nextSequence`、`latestSequence` 是本次源游标，`returnedCount` 包含该批未归档的非线程创建记录。`lostBeforeFirst` 是源报告的覆盖数，`droppedCount` 是环的累计丢弃数；源未报告时为 `null`。即使状态为 `caught-up`，`sourceCoverage` 仍为 `unknown`。缺失或损坏的批次返回错误，完整空批次的 `observationCount` 为 `"0"`。

#### 网络归档完整字节

用 `archive inspect SAMPLE_ID raw ORDINAL network SEQUENCE RECORD_OFFSET` 回查指定网络流。JSONL 使用 `archive.inspect` 和 `view:"network"`，传入 `projectId`、`sampleId`、`stream:"raw"`、`ordinal`、`recordSequence`、`recordOffset`。段号、序号及记录头偏移使用十进制字符串。Qt 总览详情的「文件偏移（字节）」指向记录头。查询只接受项目已登记采样，读取上限为 64 MiB。

`metadata` 保留归档的端点、方向、捕获层和各长度。`bytesHex` 包含全部已保存的内联字节，最多 65,536 字节。`verifiedBlockEnd` 是记录所在完整块的结束位置，`sourceTrust` 为 `recorded-declaration`。元数据档的 `bytesHex` 为空串。序号与偏移不对应时返回 `invalid-params`。目标块或前序块损坏时返回 `project-corrupt`。位于坏块之前的完整记录仍可读取。 [方法 schema](../schemas/behavior_analysis/archive-inspect-method.schema.json)

### `log`

Read bounded frames from the KswordARK log device.

日志与其他命令统一输出 UTF-8，可直接重定向到文件。日志帧先按 UTF-8 解码；旧版 ANSI 日志按系统代码页解码。默认最多读取 64 帧，`--max-frames 0` 不读取帧。

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `log` | `KswordCLI.exe log [--max-frames N]` | Read up to N log frames from the shared log device. | --max-frames defaults to 64. | No subcommand is used for the log family. |

### `process`

Inspect and control process visibility, PPL, DKOM, and cross-view state.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `process terminate` | `KswordCLI.exe process terminate --pid PID [--exit-status NTSTATUS]` | Terminate one process through the driver. | Required: --pid. Optional: --exit-status defaults to 0xC000013A. |  |
| `process suspend` | `KswordCLI.exe process suspend --pid PID` | Suspend one process. | Required: --pid. |  |
| `process resume` | `KswordCLI.exe process resume --pid PID` | 恢复已挂起的进程。 | 必填：--pid。 | 与 `process suspend` 配对；驱动优先调用 `PsResumeProcess`，不可用时尝试 `Zw/NtResumeProcess`。 |
| `process set-ppl` | `KswordCLI.exe process set-ppl --pid PID --level LEVEL` | Set the process protection level byte. | Required: --pid, --level. |  |
| `process set-integrity` | `KswordCLI.exe process set-integrity --pid PID (--rid RID \| --level untrusted\|low\|medium\|medium-plus\|high\|system) [--flags 0xN] [--confirm]` | Set a process mandatory integrity label through R0. | Required: --pid and one integrity selector. Optional: --flags, --confirm. | Uses `IOCTL_KSWORD_ARK_SET_PROCESS_INTEGRITY`. |
| `process inject-dll` | `KswordCLI.exe process inject-dll --pid PID --dll PATH [--flags 0xN] [--wait-thread] --confirm` | Inject a DLL path through the R0 process injection protocol. | Required: --pid, --dll, --confirm. Optional: --flags, --wait-thread. | Uses `IOCTL_KSWORD_ARK_INJECT_PROCESS` with `LoadLibraryW`. |
| `process inject-shellcode` | `KswordCLI.exe process inject-shellcode --pid PID --blob PATH [--flags 0xN] --confirm` | Inject a raw shellcode blob through the R0 process injection protocol. | Required: --pid, --blob, --confirm. Optional: --flags. | Uses `IOCTL_KSWORD_ARK_INJECT_PROCESS`; payload is capped by shared protocol. |
| `process enum` | `KswordCLI.exe process enum [--flags 0xN] [--start-pid PID] [--end-pid PID] [--limit N]` | Enumerate processes from R0 evidence. | Optional: --flags, --start-pid, --end-pid, --limit. |  |
| `process set-visibility` | `KswordCLI.exe process set-visibility --action ACTION [--pid PID] [--flags 0xN]` | Apply a process visibility action. | Required: --action. Optional: --pid defaults to 0, --flags. |  |
| `process set-special-flags` | `KswordCLI.exe process set-special-flags --pid PID --action ACTION [--flags 0xN]` | Apply special process flags. | Required: --pid, --action. Optional: --flags. |  |
| `process dkom` | `KswordCLI.exe process dkom --pid PID [--action ACTION] [--flags 0xN]` | Run the configured process DKOM action. | Required: --pid. Optional: --action, --flags. |  |
| `process crossview` | `KswordCLI.exe process crossview [--flags 0xN] [--start-pid PID] [--end-pid PID] [--max-nodes N] [--limit N] [--json]` | Compare process evidence across supported sources. | Optional: --flags, --start-pid, --end-pid, --max-nodes, --limit, --json. | Anomaly flags are raw candidates; missing sources make comparisons incomplete. See source states and DynData diagnostics. |
| `process detail` | `KswordCLI.exe process detail --pid PID [--flags 0xN]` | Query fixed R0 EPROCESS runtime detail. | Required: --pid. Optional: --flags defaults to include-all. | Uses `IOCTL_KSWORD_ARK_QUERY_PROCESS_DETAIL`. |
| `process runtime-fields` | `KswordCLI.exe process runtime-fields --pid PID --items id:offset:size[:flags][,id:offset:size[:flags]...] [--flags 0xN] [--hexdump] [--limit N]` | Sample bounded EPROCESS runtime fields by checked offsets. | Required: --pid, --items. Optional: --flags, --hexdump, --limit. | Uses `IOCTL_KSWORD_ARK_QUERY_PROCESS_RUNTIME_FIELDS`; each sample is capped by the shared protocol. |

### `memory`

Query, read, write, translate, and audit virtual/physical memory.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `memory query-va` | `KswordCLI.exe memory query-va --pid PID --address VA [--flags 0xN]` | Query virtual memory metadata for one address. | Required: --pid, --address. Optional: --flags. |  |
| `memory read-va` | `KswordCLI.exe memory read-va --pid PID --address VA --bytes N [--flags 0xN] [--hexdump]` | Read virtual memory bytes. | Required: --pid, --address, --bytes. Optional: --flags, --hexdump. | With the kernel-address read flag, --pid may be omitted. |
| `memory write-va` | `KswordCLI.exe memory write-va --pid PID --address VA (--hex HEX \| --data-file PATH) [--flags 0xN]` | Write virtual memory bytes. | Required: --pid, --address, and exactly one payload option. Optional: --flags. | With the kernel-address write flag, --pid may be omitted. |
| `memory read-phys` | `KswordCLI.exe memory read-phys --address PA --bytes N [--hexdump]` | Read physical memory bytes. | Required: --address, --bytes. Optional: --hexdump. |  |
| `memory write-phys` | `KswordCLI.exe memory write-phys --address PA (--hex HEX \| --data-file PATH) [--flags 0xN]` | Write physical memory bytes. | Required: --address and exactly one payload option. Optional: --flags. |  |
| `memory translate-va` | `KswordCLI.exe memory translate-va --pid PID --address VA [--flags 0xN]` | Translate a virtual address to page-table evidence. | Required: --pid, --address. Optional: --flags. |  |
| `memory query-pte` | `KswordCLI.exe memory query-pte --pid PID --address VA [--flags 0xN]` | Query page-table entries for one virtual address. | Required: --pid, --address. Optional: --flags. |  |
| `memory enum-vad` | `KswordCLI.exe memory enum-vad --pid PID [--start VA] [--end VA] [--cursor-vpn VPN] [--max-entries N] [--flags 0xN] [--limit N]` | Enumerate the target process VAD tree as an independent region view. | Required: --pid. Optional: --start, --end, --cursor-vpn, --max-entries, --flags, --limit. | Backed by IOCTL_KSWORD_ARK_ENUMERATE_PROCESS_VAD; profileVerified=0 means the DynData VadRoot offset is not validated for this build and the result cannot support absence inference. |
| `memory scan-exec-pte` | `KswordCLI.exe memory scan-exec-pte --pid PID [--start VA] [--end VA] [--cursor VA] [--max-entries N] [--max-table-reads N] [--flags 0xN] [--limit N]` | Scan the target process page tables for user-space executable leaves. | Required: --pid. Optional: --start, --end, --cursor, --max-entries, --max-table-reads, --flags, --limit. | Backed by IOCTL_KSWORD_ARK_SCAN_PROCESS_EXECUTABLE_PTE; reports what the processor treats as executable, independent of VAD protection. |
| `memory read-section-pages` | `KswordCLI.exe memory read-section-pages --pid PID --start VA --end VA [--cursor VA] [--max-pages N] [--flags 0xN] [--limit N]` | Read the image section object's clean reference pages for a mapped range. | Required: --pid, --start, --end. Optional: --cursor, --max-pages, --flags, --limit. | Backed by IOCTL_KSWORD_ARK_READ_IMAGE_SECTION_PAGES; a second reference source independent of the file on disk. Only prototype PTEs in the architectural valid form are resolved - transition and pagefile encodings are version specific and are reported as not resident rather than decoded, and pages are never faulted in. Set --flags 0x1 to also return the page bytes. |
| `memory scan-kexec` | `KswordCLI.exe memory scan-kexec [--flags 0xN] [--max-entries N] [--start VA] [--end VA] [--limit N]` | Scan executable kernel memory evidence. | Optional: --flags, --max-entries, --start, --end, --limit. |  |
| `memory scan-evidence` | `KswordCLI.exe memory scan-evidence [--flags 0xN] [--max-rows N] [--start VA] [--end VA] [--max-bytes N] [--max-bigpool-rows N] [--sample-bytes N] [--limit N]` | Scan kernel memory evidence rows. | Optional: --flags, --max-rows, --start, --end, --max-bytes, --max-bigpool-rows, --sample-bytes, --limit. |  |
| `memory change-mapped-protection` | `KswordCLI.exe memory change-mapped-protection --address VA [--protection 0xN] [--flags 0xN]` | MDL-based page protection change (HVCI research). | Required: --address. Optional: --protection (default PAGE_READWRITE=0x04), --flags (0x1=write test). | Returns per-stage NTSTATUS; exit code 1 if a required/requested stage fails or remains pending, and 4 for an incompatible response. Unrequested stages do not cause failure. |
| `memory change-image-protection` | `KswordCLI.exe memory change-image-protection --address VA [--operation N] [--flags 0xN] [--func-addr VA]` | MmChangeImageProtection on kernel image page (HVCI research). | Required: --address. Optional: --operation (1=RX, 2=READONLY_NX, default 2), --flags (0x1=write test, 0x2=restore), --func-addr (manual MmChangeImageProtection VA). | Returns per-stage NTSTATUS; exit code 1 if a required/requested stage fails or remains pending, and 4 for an incompatible response. Unrequested stages do not cause failure. |

### `file`

Inspect files, filters, storage evidence, and file-monitor runtime state.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `file delete-path` | `KswordCLI.exe file delete-path --path PATH [--flags 0xN]` | Delete one path through the driver. | Required: --path. Optional: --flags. |  |
| `file query-info` | `KswordCLI.exe file query-info --path PATH [--flags 0xN]` | Query file object and basic file metadata. | Required: --path. Optional: --flags. | Accepts Win32, UNC and native NT paths. |
| `file set-integrity` | `KswordCLI.exe file set-integrity --path PATH (--rid RID \| --level untrusted\|low\|medium\|medium-plus\|high\|system) [--directory] [--flags 0xN] [--confirm]` | Set a file or directory mandatory integrity label through R0. | Required: --path and one integrity selector. Optional: --directory, --flags, --confirm. | Win32/UNC paths are normalized to driver NT paths before `IOCTL_KSWORD_ARK_SET_FILE_INTEGRITY`. |
| `file fileobject` | `KswordCLI.exe file fileobject --path PATH [--flags 0xN]` | Alias for file query-info. | Required: --path. Optional: --flags. | Accepts Win32, UNC and native NT paths; prints an alias banner. |
| `file minifilter` | `KswordCLI.exe file minifilter [--flags 0xN] [--max-rows N] [--limit N]` | Enumerate minifilter inventory rows. | Optional: --flags, --max-rows, --limit. |  |
| `file section` | `KswordCLI.exe file section --path PATH [--flags 0xN] [--max-mappings N] [--limit N]` | Alias for section query-file-mappings. | Required: --path. Optional: --flags, --max-mappings, --limit. | Uses the same read-only protocol and unverified mapping evidence semantics. |
| `file bitlocker` | `KswordCLI.exe file bitlocker [--flags 0xN] [--max-rows N] [--max-depth N] [--volume PATH] [--limit N]` | Query BitLocker/FVE storage audit rows. | Optional: --flags, --max-rows, --max-depth, --volume, --limit. | Volume accepts a drive such as C: or an NT device path. |
| `file storage` | `KswordCLI.exe file storage [--flags 0xN] [--max-rows N] [--max-depth N] [--volume PATH] [--limit N]` | Query volume stack audit rows. | Optional: --flags, --max-rows, --max-depth, --volume, --limit. | Volume accepts a drive such as C: or an NT device path. |
| `file mountmgr` | `KswordCLI.exe file mountmgr [--flags 0xN] [--max-rows N] [--max-depth N] [--volume PATH] [--limit N]` | Query MountMgr mapping audit rows. | Optional: --flags, --max-rows, --max-depth, --volume, --limit. | Volume accepts a drive such as C: or an NT device path. |
| `file filesystem` | `KswordCLI.exe file filesystem [--flags 0xN] [--max-rows N] [--max-depth N] [--volume PATH] [--limit N]` | Query filesystem integrity audit rows. | Optional: --flags, --max-rows, --max-depth, --volume, --limit. | Volume accepts a drive such as C: or an NT device path. |
| `file monitor-control` | `KswordCLI.exe file monitor-control --action ACTION [--operation-mask 0xN] [--pid PID] [--flags 0xN]` | Control file monitor runtime state. | Required: --action. Optional: --operation-mask, --pid, --flags. |  |
| `file monitor-drain` | `KswordCLI.exe file monitor-drain [--max-events N] [--flags 0xN]` | Drain file monitor events. | Optional: --max-events, --flags. |  |
| `file monitor-status` | `KswordCLI.exe file monitor-status` | Query file monitor runtime status. | No options. |  |

### `kernel`

Inspect SSDT, hooks, driver objects, CPU, physical layout, CID, and IPC state.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `kernel ssdt` | `KswordCLI.exe kernel ssdt [--flags 0xN] [--limit N]` | Inspect export-derived SSDT entries. | Optional: --flags, --limit. | Totals count matching exports, not all table entries. Missing service targets return 5 (unavailable) or 6 (partial); no hook verdict is made. |
| `kernel shadow-ssdt` | `KswordCLI.exe kernel shadow-ssdt [--flags 0xN] [--limit N]` | Inspect export-derived shadow SSDT entries. | Optional: --flags, --limit. | Totals count matching exports, not all table entries. Missing service targets return 5 (unavailable) or 6 (partial); no hook verdict is made. |
| `kernel scan-inline-hooks` | `KswordCLI.exe kernel scan-inline-hooks [--flags 0xN] [--max-entries N] [--module NAME] [--limit N]` | Scan inline hook evidence. | Optional: --flags, --max-entries, --module, --limit. |  |
| `kernel enum-iat-eat-hooks` | `KswordCLI.exe kernel enum-iat-eat-hooks [--flags 0xN] [--max-entries N] [--module NAME] [--limit N]` | Enumerate IAT/EAT hook evidence. | Optional: --flags, --max-entries, --module, --limit. |  |
| `kernel patch-inline-hook` | `KswordCLI.exe kernel patch-inline-hook --mode MODE --function VA (--expected-hex HEX \| --expected-file PATH) [--restore-hex HEX \| --restore-file PATH] [--flags 0xN]` | Patch or restore an inline hook using bounded byte evidence. | Required: --mode, --function, and expected payload. Optional: restore payload, --flags. | Hex and file payload forms are mutually exclusive per payload. |
| `kernel rxpf-atomic-commit` | `KswordCLI.exe kernel rxpf-atomic-commit --address VA --offset N --hex HEX --confirm [--json]` | Run the existing RXPF register, change, write and unregister sequence in one IOCTL. | Required: --address kernel VA in a loaded image, --offset page offset, --hex payload bytes (1..64), --confirm. Optional: --json. | One IOCTL reduces user-mode round trips but does not isolate other CPUs from the temporary NX state. No backup is retained for later rollback; the caller remains responsible for restoration. Exit 0 requires a successful reported restore status. |
| `kernel rxpf-exec-proof` | `KswordCLI.exe kernel rxpf-exec-proof --hex HEX --expected 0xN --confirm [--json]` | Test the existing driver-owned page emulation path with one inline worker. | Required: --hex payload bytes (1..64), --expected return value, --confirm. Optional: --json. | The Microsoft Hv preflight may report unsupported. Exit 0 requires the expected RAX and a nonzero managed fault count; it does not prove native execution of modified external image code. |
| `kernel query-driver-object` | `KswordCLI.exe kernel query-driver-object --driver NAME [--flags 0xN] [--max-devices N] [--max-attached N] [--limit N]` | Query one DriverObject and device chain. | Required: --driver. Optional: --flags, --max-devices, --max-attached, --limit. |  |
| `kernel query-driver-integrity` | `KswordCLI.exe kernel query-driver-integrity [--driver NAME] [--module-base VA] [--flags 0xN] [--max-rows N] [--max-idt-vectors N] [--max-devices N] [--max-attached N] [--limit N]` | Query driver integrity evidence rows. | Optional: --driver, --module-base, --flags, --max-rows, --max-idt-vectors, --max-devices, --max-attached, --limit. |  |
| `kernel force-unload-driver` | `KswordCLI.exe kernel force-unload-driver --driver NAME [--module-base VA] [--timeout-ms N] [--flags 0xN]` | Force an unload path for one driver. | Required: --driver. Optional: --module-base, --timeout-ms, --flags. | Exit 0 requires UNLOADED; routine-called/cleanup-only returns 6 and queries DriverObject presence. Print requested/effective flags and preflight evidence; detailed step statuses are in driver log. |
| `kernel query-cpu` | `KswordCLI.exe kernel query-cpu` | Query CPU hardware summary. | No options. |  |
| `kernel query-phys-layout` | `KswordCLI.exe kernel query-phys-layout` | Query physical memory layout summary. | No options. |  |
| `kernel cid` | `KswordCLI.exe kernel cid [--flags 0xN] [--max-entries N] [--max-visits N] [--start-cid CID] [--end-cid CID] [--limit N]` | Enumerate CID table evidence. | Optional: --flags, --max-entries, --max-visits, --start-cid, --end-cid, --limit. |  |
| `kernel object-summary` | `KswordCLI.exe kernel object-summary --target-kind KIND [--cid CID] [--object ADDRESS] [--flags 0xN]` | Query object header/type/counter summary for CID or object evidence. | Required: --target-kind. Optional: --cid, --object, --flags. | Uses `IOCTL_KSWORD_ARK_QUERY_KERNEL_OBJECT_SUMMARY`. |
| `kernel ipc` | `KswordCLI.exe kernel ipc [--flags 0xN] [--pid PID] [--handle HANDLE] [--max-entries N]` | Query IPC summary for a process/handle context. | Optional: --flags, --pid, --handle, --max-entries. |  |
| `kernel callbacks` | `KswordCLI.exe kernel callbacks [--flags 0xN] [--max-entries N] [--limit N]` | Alias for callback inventory. | Optional: --flags, --max-entries, --limit. | Uses callback protocol v3 snapshot validation. |
| `kernel hooks` | `KswordCLI.exe kernel hooks [--flags 0xN] [--max-entries N] [--module NAME] [--limit N]` | Alias-style inline hook scan. | Optional: --flags, --max-entries, --module, --limit. |  |

### `callback`

Manage callback rules, pending decisions, callback inventory, and bypass PIDs.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `callback set-rules` | `KswordCLI.exe callback set-rules --blob PATH` | Load callback rule bytes. | Required: --blob. |  |
| `callback runtime-state` | `KswordCLI.exe callback runtime-state` | Query callback runtime state. | No options. |  |
| `callback monitor-start` | `KswordCLI.exe callback monitor-start [--categories LIST]` | 按具名类别启动 Callback Monitor 采集。 | 可选：--categories，逗号分隔 `process,thread,image,registry,object,minifilter,core,all`，默认 `core`。 | `IOCTL_KSWORD_ARK_CALLBACK_MONITOR_CONTROL`；`core` 是前五类，`minifilter` 高频且须显式启用。 |
| `callback monitor-stop` | `KswordCLI.exe callback monitor-stop` | 停止 Callback Monitor 采集，不改变既有回调规则。 | 无。 | `IOCTL_KSWORD_ARK_CALLBACK_MONITOR_CONTROL`。 |
| `callback monitor-status` | `KswordCLI.exe callback monitor-status` | 查询 Callback Monitor 采集状态、环形计数器及可选丢失原因。 | 无。 | 原QUERY的56字节前缀保持；208字节尾部给出驱动生命周期9项原因和对象发布争用5项子集，START不清零，子集不得重复求和，热计数非事务快照。旧驱动支持QUERY时显示 `loss_diagnostics=unavailable`，缺QUERY仍为 unsupported。 |
| `callback monitor-read` | `KswordCLI.exe callback monitor-read [--after-sequence N] [--max-records N] [--limit N]` | 使用独立游标读取 Callback Monitor 事件。 | 可选：--after-sequence、--max-records、--limit。 | `IOCTL_KSWORD_ARK_CALLBACK_MONITOR_READ`；使用输出的 `next_sequence` 发起增量读取。 |
| `callback wait-event` | `KswordCLI.exe callback wait-event [--waiter-tag N]` | Wait for one callback event packet. | Optional: --waiter-tag. |  |
| `callback answer-event` | `KswordCLI.exe callback answer-event --event-guid GUID --decision N --source-session-id N [--answered-at UTC100NS]` | Answer one pending callback event. | Required: --event-guid, --decision, --source-session-id. Optional: --answered-at. |  |
| `callback cancel-pending` | `KswordCLI.exe callback cancel-pending` | Cancel all pending callback decisions. | No options. |  |
| `callback remove` | `KswordCLI.exe callback remove --class CLASS --callback VA [--flags 0xN] --confirm` | Remove a callback through an address-based public API path. | Required: --class, --callback, --confirm. Object, Registry, and ETW classes are not supported by this legacy command. | CLASS accepts a removal type number or name. |
| `callback remove-ex` | `KswordCLI.exe callback remove-ex --class CLASS --callback VA [--registration VA] [--raw-storage VA] [--generation N] [--identity-hash N] [--source N] [--operation-mask 0xN] [--object-type-mask 0xN] [--trust-flags 0xN] [--remove-behavior N] [--flags 0xN] --confirm` | Remove an external callback with extended row identity. | Use the complete V3 row identity. Registry requires a calibrated cookie; ETW removal is unsupported. | CLASS accepts a removal type number or name. |
| `callback remove-row` | `KswordCLI.exe callback remove-row --identity-hash N --confirm [--json]` | Re-enumerate and remove a uniquely identified current row. | Required: --identity-hash, --confirm. Optional: --json. | Minifilter child removal unloads its entire owning filter; thread/image/WFP may use legacy public API removal. |
| `callback set-minifilter-bypass-pids` | `KswordCLI.exe callback set-minifilter-bypass-pids --pids PID[,PID...] [--flags 0xN]` | Set minifilter bypass PID list. | Required: --pids. Optional: --flags. |  |
| `callback query-minifilter-bypass-pids` | `KswordCLI.exe callback query-minifilter-bypass-pids` | Query minifilter bypass PID list. | No options. |  |
| `callback enum` | `KswordCLI.exe callback enum [--flags 0xN] [--max-entries N] [--limit N] [--json]` | Enumerate callback inventory. | Optional: --flags, --max-entries, --limit, --json. | Includes row identity, trustFlags and removeBehavior; enum and removal class numbers differ. |

### `dyn`

Query or apply dynamic kernel symbol/profile data.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `dyn status` | `KswordCLI.exe dyn status` | Query DynData status. | No options. |  |
| `dyn fields` | `KswordCLI.exe dyn fields [--limit N]` | List DynData fields. | Optional: --limit. |  |
| `dyn capabilities` | `KswordCLI.exe dyn capabilities` | Query DynData capability mask. | No options. |  |
| `dyn profile` | `KswordCLI.exe dyn profile [--limit N]` | List v4 DynData module profile rows. | Optional: --limit. | Alias: dyn v4-modules. |
| `dyn v4-modules` | `KswordCLI.exe dyn v4-modules [--limit N]` | List v4 DynData module profile rows. | Optional: --limit. | Alias: dyn profile. |
| `dyn v4-capabilities` | `KswordCLI.exe dyn v4-capabilities [--limit N]` | List v4 DynData capability groups. | Optional: --limit. | Alias: dyn capability-groups. |
| `dyn capability-groups` | `KswordCLI.exe dyn capability-groups [--limit N]` | List v4 DynData capability groups. | Optional: --limit. | Alias: dyn v4-capabilities. |
| `dyn v4-missing` | `KswordCLI.exe dyn v4-missing [--limit N]` | List missing v4 DynData items. | Optional: --limit. | Alias: dyn missing-items. |
| `dyn missing-items` | `KswordCLI.exe dyn missing-items [--limit N]` | List missing v4 DynData items. | Optional: --limit. | Alias: dyn v4-missing. |
| `dyn v4-items` | `KswordCLI.exe dyn v4-items [--limit N]` | List every applied v4 DynData item status row. | Optional: --limit. | Uses `IOCTL_KSWORD_ARK_QUERY_DYN_V4_ITEMS`. |
| `dyn apply-profile-v4` | `KswordCLI.exe dyn apply-profile-v4 --blob PATH` | Apply a raw v4 DynData profile packet. | Required: --blob. |  |
| `dyn apply-profile` | `KswordCLI.exe dyn apply-profile --blob PATH` | Apply a raw legacy DynData profile packet. | Required: --blob. |  |
| `dyn apply-profile-ex` | `KswordCLI.exe dyn apply-profile-ex --blob PATH` | Apply a raw extended DynData profile packet. | Required: --blob. |  |

### `thread`

Enumerate threads and compare R0/R3 thread evidence.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `thread enum` | `KswordCLI.exe thread enum [--flags 0xN] [--pid PID] [--limit N]` | Enumerate threads. | Optional: --flags, --pid, --limit. |  |
| `thread crossview` | `KswordCLI.exe thread crossview [--flags 0xN] [--pid PID] [--start-tid TID] [--end-tid TID] [--max-nodes N] [--limit N] [--json]` | Compare thread evidence across supported sources. | Optional: --flags, --pid, --start-tid, --end-tid, --max-nodes, --limit, --json. | Anomaly flags are raw candidates; missing sources make comparisons incomplete. See source states and DynData diagnostics. |
| `thread detail` | `KswordCLI.exe thread detail --tid TID [--pid PID] [--flags 0xN]` | Query fixed R0 ETHREAD/KTHREAD runtime detail. | Required: --tid. Optional: --pid, --flags defaults to include-all. | Uses `IOCTL_KSWORD_ARK_QUERY_THREAD_DETAIL`. |
| `thread runtime-fields` | `KswordCLI.exe thread runtime-fields --tid TID [--pid PID] --items id:offset:size[:flags][,id:offset:size[:flags]...] [--flags 0xN] [--hexdump] [--limit N]` | Sample bounded ETHREAD/KTHREAD runtime fields by checked offsets. | Required: --tid, --items. Optional: --pid, --flags, --hexdump, --limit. | Uses `IOCTL_KSWORD_ARK_QUERY_THREAD_RUNTIME_FIELDS`; each sample is capped by the shared protocol. |

### `handle`

Enumerate process handles and inspect object metadata.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `handle enum` | `KswordCLI.exe handle enum --pid PID [--flags 0xN] [--limit N]` | Enumerate handles in one process. | Required: --pid. Optional: --flags, --limit. | Alias: handle object-table. |
| `handle object-table` | `KswordCLI.exe handle object-table --pid PID [--flags 0xN] [--limit N]` | Enumerate handles in one process. | Required: --pid. Optional: --flags, --limit. | Alias: handle enum. |
| `handle query-object` | `KswordCLI.exe handle query-object --pid PID --handle HANDLE [--access 0xN] [--flags 0xN]` | Query one handle object. | Required: --pid, --handle. Optional: --access, --flags. | Aliases: handle object-header, handle type-matrix. |
| `handle object-header` | `KswordCLI.exe handle object-header --pid PID --handle HANDLE [--access 0xN] [--flags 0xN]` | Query one handle object header projection. | Required: --pid, --handle. Optional: --access, --flags. | Alias: handle query-object. |
| `handle type-matrix` | `KswordCLI.exe handle type-matrix --pid PID --handle HANDLE [--access 0xN] [--flags 0xN]` | Query one handle object type projection. | Required: --pid, --handle. Optional: --access, --flags. | Alias: handle query-object. |

### `driver`

`major` 和 `fastio` 共用 `device` 审计请求。输出先明确 `alias: driver major -> driver device` 或 `alias: driver fastio -> driver device`，不可用诊断保留用户输入的别名。

Driver integrity, device stack, and optional global evidence aliases.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `driver integrity` | `KswordCLI.exe driver integrity [--driver NAME] [--module-base VA] [--flags 0xN] [--max-rows N] [--max-idt-vectors N] [--max-devices N] [--max-attached N] [--limit N]` | Query driver integrity evidence. | Optional: --driver, --module-base, --flags, --max-rows, --max-idt-vectors, --max-devices, --max-attached, --limit. |  |
| `driver detail` | `KswordCLI.exe driver detail --driver NAME [--flags 0xN] [--max-devices N] [--max-attached N] [--limit N]` | Query one DriverObject detail projection. | Required: --driver. Optional: --flags, --max-devices, --max-attached, --limit. |  |
| `driver device` | `KswordCLI.exe driver device [--profile-flags 0xN] [--max-rows N] [--max-attached N] [--target NAME] [--limit N]` | Query driver device stack audit rows. | Optional: --profile-flags, --max-rows, --max-attached, --target, --limit. | Aliases: driver major, driver fastio. |
| `driver major` | `KswordCLI.exe driver major [--profile-flags 0xN] [--max-rows N] [--max-attached N] [--target NAME] [--limit N]` | Alias for driver device audit rows. | Optional: --profile-flags, --max-rows, --max-attached, --target, --limit. | Alias: driver device. |
| `driver fastio` | `KswordCLI.exe driver fastio [--profile-flags 0xN] [--max-rows N] [--max-attached N] [--target NAME] [--limit N]` | Alias for driver device audit rows. | Optional: --profile-flags, --max-rows, --max-attached, --target, --limit. | Alias: driver device. |
| `driver unloaded` | `KswordCLI.exe driver unloaded [--flags 0xN] [--max-rows N] [--max-idt-vectors N] [--max-devices N] [--max-attached N] [--module-base VA] [--limit N]` | Project MmUnloadedDrivers optional-global evidence. | Optional: --flags, --max-rows, --max-idt-vectors, --max-devices, --max-attached, --module-base, --limit. |  |
| `driver piddb` | `KswordCLI.exe driver piddb [--flags 0xN] [--max-rows N] [--max-idt-vectors N] [--max-devices N] [--max-attached N] [--module-base VA] [--limit N]` | Project PiDDBCacheTable optional-global evidence. | Optional: --flags, --max-rows, --max-idt-vectors, --max-devices, --max-attached, --module-base, --limit. |  |

### `hardware`

Device, input, USB, and PnP stack audit views.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `hardware audit` | `KswordCLI.exe hardware audit [--profile-flags 0xN] [--max-rows N] [--max-attached N] [--target NAME] [--limit N]` | Query generic hardware device stack audit rows. | Optional: --profile-flags, --max-rows, --max-attached, --target, --limit. | Alias: hardware pnp. |
| `hardware pnp` | `KswordCLI.exe hardware pnp [--profile-flags 0xN] [--max-rows N] [--max-attached N] [--target NAME] [--limit N]` | Alias for hardware audit. | Optional: --profile-flags, --max-rows, --max-attached, --target, --limit. | Alias: hardware audit. |
| `hardware input` | `KswordCLI.exe hardware input [--profile-flags 0xN] [--max-rows N] [--max-attached N] [--target NAME] [--limit N]` | Query input stack audit rows. | Optional: --profile-flags, --max-rows, --max-attached, --target, --limit. |  |
| `hardware usb` | `KswordCLI.exe hardware usb [--profile-flags 0xN] [--max-rows N] [--max-attached N] [--target NAME] [--limit N]` | Query USB topology audit rows. | Optional: --profile-flags, --max-rows, --max-attached, --target, --limit. |  |

### `hwid`

HWID Dispatch query and guarded control operations.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `hwid dispatch-query` | `KswordCLI.exe hwid dispatch-query` | Query HWID Dispatch hook state. | No options. | Uses `IOCTL_KSWORD_ARK_HWID_DISPATCH_QUERY`. |
| `hwid dispatch-control` | `KswordCLI.exe hwid dispatch-control --action query\|enable\|disable\|disable-all [--targets LIST] [--dry-run] [--flags 0xN] [--disk-mode custom\|random\|null] [--mac-mode random\|custom] [--disk-serial TEXT] [--disk-product TEXT] [--disk-revision TEXT] [--gpu-serial TEXT] [--permanent-mac TEXT] [--current-mac TEXT] --confirm` | Control HWID Dispatch hook targets with explicit confirmation. | Required: --action; --confirm is required for non-query actions. Optional: targets/profile/dry-run/flags. | Targets: disk, partmgr, mountmgr, nvidia, nsiproxy, storage, network, all. Uses `IOCTL_KSWORD_ARK_HWID_DISPATCH_CONTROL`. |

### `window`

Win32k, GUI, GPU, display, and watchdog audit views.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `window win32k` | `KswordCLI.exe window win32k [--flags 0xN] [--session-id N] [--pid PID] [--tid TID] [--max-entries N] [--limit N]` | Query win32k profile/session status. | Optional: --flags, --session-id, --pid, --tid, --max-entries, --limit. |  |
| `window gui` | `KswordCLI.exe window gui [--flags 0xN] [--session-id N] [--pid PID] [--tid TID] [--max-entries N] [--limit N]` | Query GUI window snapshot rows. | Optional: --flags, --session-id, --pid, --tid, --max-entries, --limit. |  |
| `window gui-threads` | `KswordCLI.exe window gui-threads [--flags 0xN] [--session-id N] [--pid PID] [--tid TID] [--max-entries N] [--limit N]` | Query GUI thread snapshot rows. | Optional: --flags, --session-id, --pid, --tid, --max-entries, --limit. |  |
| `window hotkeys-pdb` | `KswordCLI.exe window hotkeys-pdb [--flags 0xN] [--session-id N] [--pid PID] [--tid TID] [--max-entries N] [--limit N]` | Query PDB-backed win32k hotkey chain rows. | Optional: --flags, --session-id, --pid, --tid, --max-entries, --limit. | Uses `IOCTL_KSWORD_ARK_QUERY_WIN32K_HOTKEYS_PDB`. |
| `window hooks-pdb` | `KswordCLI.exe window hooks-pdb [--flags 0xN] [--match legacy\|owner\|target\|both] [--session-id N] [--pid PID] [--tid TID] [--max-entries N] [--limit N]` | Query PDB-backed win32k hook chain rows. | Optional: --flags (default 0x3), --match (overrides only owner/target selector bits in --flags; default legacy), --session-id, --pid, --tid, --max-entries (default 4096; hard maximum 8192), --limit. | Uses `IOCTL_KSWORD_ARK_QUERY_WIN32K_HOOKS_PDB`; legacy/both require the complete Session/PID/TID filter to match one side; prints the effective mode and traversal diagnostics. |
| `window detail` | `KswordCLI.exe window detail --hwnd HWND [--pid PID] [--tid TID] [--flags 0xN]` | Query one HWND/tagWND runtime detail packet. | Required: --hwnd. Optional: --pid, --tid, --flags. | Uses `IOCTL_KSWORD_ARK_QUERY_WIN32K_WINDOW_DETAIL`. |
| `window gpu` | `KswordCLI.exe window gpu [--profile-flags 0xN] [--max-rows N] [--max-attached N] [--target NAME] [--limit N]` | Query GPU/display/watchdog audit rows. | Optional: --profile-flags, --max-rows, --max-attached, --target, --limit. | Aliases: window display, window watchdog. |
| `window display` | `KswordCLI.exe window display [--profile-flags 0xN] [--max-rows N] [--max-attached N] [--target NAME] [--limit N]` | Alias for window gpu audit rows. | Optional: --profile-flags, --max-rows, --max-attached, --target, --limit. | Alias: window gpu. |
| `window watchdog` | `KswordCLI.exe window watchdog [--profile-flags 0xN] [--max-rows N] [--max-attached N] [--target NAME] [--limit N]` | Alias for window gpu audit rows. | Optional: --profile-flags, --max-rows, --max-attached, --target, --limit. | Alias: window gpu. |

### `misc`

Security, CI/VBS, Hyper-V, AppLocker/BAM, and driver trust posture.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `misc security` | `KswordCLI.exe misc security [--flags 0xN]` | Query security/CI/VBS posture. | Optional: --flags. | Aliases: misc ci, misc vbs. |
| `misc ci` | `KswordCLI.exe misc ci [--flags 0xN]` | Alias for misc security. | Optional: --flags. | Alias: misc security. |
| `misc vbs` | `KswordCLI.exe misc vbs [--flags 0xN]` | Alias for misc security. | Optional: --flags. | Alias: misc security. |
| `misc hyperv` | `KswordCLI.exe misc hyperv` | Query Hyper-V summary posture. | No options. |  |
| `misc applocker` | `KswordCLI.exe misc applocker` | Query AppLocker/BAM posture. | No options. | Alias: misc bam. |
| `misc bam` | `KswordCLI.exe misc bam` | Alias for misc applocker. | No options. | Alias: misc applocker. |
| `misc driver-trust` | `KswordCLI.exe misc driver-trust [--flags 0xN] [--max-entries N] [--limit N]` | Query loaded-driver trust rows. | Optional: --flags, --max-entries, --limit. |  |

### `alpc`

ALPC port diagnostics for a process handle.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `alpc query-port` | `KswordCLI.exe alpc query-port --pid PID --handle HANDLE [--flags 0xN]` | Query ALPC port information for one handle. | Required: --pid, --handle. Optional: --flags. |  |

### `section`

Process and file section mapping diagnostics.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `section query-process` | `KswordCLI.exe section query-process --pid PID [--flags 0xN] [--max-mappings N] [--limit N]` | Query section mappings for one process. | Required: --pid. Optional: --flags, --max-mappings, --limit. |  |
| `section query-file-mappings` | `KswordCLI.exe section query-file-mappings --path PATH [--flags 0xN] [--max-mappings N] [--limit N]` | Query section mappings for one file path. | Required: --path. Optional: --flags, --max-mappings, --limit. |  |

### `trust`

Image trust and signing diagnostics.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `trust query-image` | `KswordCLI.exe trust query-image --path PATH [--flags 0xN]` | Query image trust and signing evidence. | Required: --path. Optional: --flags. |  |

### `safety`

Safety policy query and update controls.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `safety query-policy` | `KswordCLI.exe safety query-policy [--flags 0xN]` | Query safety policy state. | Optional: --flags. |  |
| `safety set-policy` | `KswordCLI.exe safety set-policy [--set-flags 0xN] [--clear-flags 0xN] [--expected-generation N]` | Update safety policy flags. | Optional: --set-flags, --clear-flags, --expected-generation. |  |

### `preflight`

Release-readiness and driver capability preflight checks.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `preflight query` | `KswordCLI.exe preflight query [--flags 0xN] [--limit N]` | Run release-readiness preflight checks. | Optional: --flags, --limit. |  |

### `registry`

Registry read, enumeration, and mutation helpers.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `registry read-value` | `KswordCLI.exe registry read-value --key KEY [--value NAME] [--max-data-bytes N] [--flags 0xN] [--hexdump]` | Read one registry value or default value. | Required: --key. Optional: --value, --max-data-bytes, --flags, --hexdump. |  |
| `registry enum-key` | `KswordCLI.exe registry enum-key --key KEY [--flags 0xN] [--max-subkeys N] [--max-values N] [--max-value-data-bytes N] [--limit N]` | Enumerate registry subkeys and values. | Required: --key. Optional: --flags, --max-subkeys, --max-values, --max-value-data-bytes, --limit. |  |
| `registry set-value` | `KswordCLI.exe registry set-value --key KEY --type TYPE --data-file PATH [--value NAME] [--flags 0xN]` | Set one registry value. | Required: --key, --type, --data-file. Optional: --value, --flags. |  |
| `registry delete-value` | `KswordCLI.exe registry delete-value --key KEY [--value NAME] [--flags 0xN]` | Delete one registry value or default value. | Required: --key. Optional: --value, --flags. |  |
| `registry create-key` | `KswordCLI.exe registry create-key --key KEY [--flags 0xN]` | Create one registry key. | Required: --key. Optional: --flags. |  |
| `registry delete-key` | `KswordCLI.exe registry delete-key --key KEY [--flags 0xN]` | Delete one registry key. | Required: --key. Optional: --flags. |  |
| `registry rename-value` | `KswordCLI.exe registry rename-value --key KEY --old-value NAME --new-value NAME [--flags 0xN]` | Rename one registry value. | Required: --key, --old-value, --new-value. Optional: --flags. --new-value must differ from --old-value by more than letter case and must not name an existing value. |  |
| `registry rename-key` | `KswordCLI.exe registry rename-key --key KEY --new-name NAME [--flags 0xN]` | Rename one registry key. | Required: --key, --new-name. Optional: --flags. |  |

### `redirect`

File/registry redirect rules and runtime status.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `redirect set-rules` | `KswordCLI.exe redirect set-rules --blob PATH` | Load file/registry redirect rules. | Required: --blob. |  |
| `redirect query-status` | `KswordCLI.exe redirect query-status [--limit N]` | Query redirect runtime state and rules. | Optional: --limit. |  |

### `network`

Network rules, endpoints, WFP/NDIS evidence, and R3 fallbacks.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `network set-rules` | `KswordCLI.exe network set-rules --blob PATH` | Load network rule bytes. | Required: --blob. |  |
| `network query-status` | `KswordCLI.exe network query-status [--limit N]` | Query network runtime state and rules. | Optional: --limit. |  |
| `network managed-policies` | `KswordCLI.exe network managed-policies [--limit N]` | Read managed R0 host and process-instance network policies. | Optional: --limit (default 16; 0 prints summary only). | Read-only. Backed by `IOCTL_KSWORD_ARK_NETWORK_QUERY_MANAGED_POLICIES`; does not apply, toggle or remove policies. |
| `network audit` | `KswordCLI.exe network audit [--flags 0xN] [--max-rows N] [--limit N]` | Query TCP endpoint audit as the default network audit view. | Optional: --flags, --max-rows, --limit. | Use network wfp or network ndis for chain-specific views. |
| `network tcp` | `KswordCLI.exe network tcp [--flags 0xN] [--max-rows N] [--limit N]` | Query TCP endpoint audit rows. | Optional: --flags, --max-rows, --limit. |  |
| `network udp` | `KswordCLI.exe network udp [--flags 0xN] [--max-rows N] [--limit N]` | Query UDP endpoint audit rows. | Optional: --flags, --max-rows, --limit. |  |
| `network wfp` | `KswordCLI.exe network wfp [--flags 0xN] [--max-rows N] [--limit N]` | Query WFP inventory rows. | Optional: --flags, --max-rows, --limit. |  |
| `network ndis` | `KswordCLI.exe network ndis [--flags 0xN] [--max-rows N] [--limit N]` | Query NDIS chain rows. | Optional: --flags, --max-rows, --limit. |  |
| `network afd` | `KswordCLI.exe network afd [--limit N]` | Print degraded R3 AFD endpoint fallback evidence. | Optional: --limit. | No dedicated R0 AFD audit IOCTL is used. |
| `network nsi` | `KswordCLI.exe network nsi [--limit N]` | Print degraded R3 NSI adapter/address fallback evidence. | Optional: --limit. | No dedicated R0 NSI audit IOCTL is used. |

### `keyboard`

Keyboard hotkey and hook inventory.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `keyboard enum-hotkeys` | `KswordCLI.exe keyboard enum-hotkeys [--flags 0xN] [--pid PID] [--max-entries N] [--limit N]` | Enumerate keyboard hotkeys. | Optional: --flags, --pid, --max-entries, --limit. |  |
| `keyboard enum-hooks` | `KswordCLI.exe keyboard enum-hooks [--flags 0xN] [--pid PID] [--max-entries N] [--limit N]` | Enumerate keyboard hooks. | Optional: --flags, --pid, --max-entries, --limit. |  |

### `mutation`

Prepare, commit, rollback, and audit bounded mutation transactions.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `mutation prepare` | `KswordCLI.exe mutation prepare --target-kind N (--after-hex HEX \| --after-file PATH) [--before-hex HEX \| --before-file PATH] [--pid PID] [--address VA] [--context N] [--flags 0xN]` | Prepare a bounded mutation transaction. | Required: --target-kind and after payload. Optional: before payload, --pid, --address, --context, --flags. | Hex and file payload forms are mutually exclusive per payload. |
| `mutation session` | `KswordCLI.exe mutation session --target-kind N (--after-hex HEX \| --after-file PATH) [--before-hex HEX \| --before-file PATH] [--pid PID] [--address VA] [--context N] [--flags 0xN]` | 在同一 CLI 进程中 prepare，并从标准输入接收 commit、rollback、quit。 | 参数与 prepare 相同；flags 同时用于后续 commit/rollback。 | 保留驱动事务归属校验；独立 CLI 进程不能接管 prepare 的事务。 |
| `mutation commit` | `KswordCLI.exe mutation commit --transaction-id ID [--flags 0xN]` | Commit a prepared mutation transaction. | Required: --transaction-id. Optional: --flags. |  |
| `mutation rollback` | `KswordCLI.exe mutation rollback --transaction-id ID [--flags 0xN]` | Rollback a prepared mutation transaction. | Required: --transaction-id. Optional: --flags. |  |
| `mutation query-audit` | `KswordCLI.exe mutation query-audit [--flags 0xN] [--max-entries N] [--start-sequence N] [--limit N] [--hexdump]` | Query mutation audit ring entries. | Optional: --flags, --max-entries, --start-sequence, --limit, --hexdump. |  |

完整流程使用 `mutation session`：收到 `session_ready=true` 后，在同一进程的标准输入写入一行 `commit`；需要还原时再写入一行 `rollback`。成功 rollback 会结束会话；`quit` 或输入 EOF 只结束会话，不自动还原已提交的改动。commit 失败后会话继续等待，仍可请求 rollback，最终退出码保留本次会话的失败。`--flags` 同时用于 prepare、commit 和 rollback，实际写入仍须满足驱动原有 FORCE、确认及安全策略约束。不要分别启动 prepare、commit、rollback 三个 CLI 进程：事务绑定创建它的进程对象，后续进程的事务 ID 不能改变归属。

### `capability`

Unified driver feature capability query.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `capability query-driver-capabilities` | `KswordCLI.exe capability query-driver-capabilities [--limit N]` | Query unified driver feature capability rows. | Optional: --limit. |  |

### `wsl`

WSL silo and Linux PID/TID diagnostics.

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `wsl query-silo` | `KswordCLI.exe wsl query-silo [--pid PID] [--tid TID] [--flags 0xN]` | Query WSL silo process/thread evidence. | Optional: --pid, --tid, --flags. |  |

### `ddma`

DDMA 借助磁盘控制器的 DMA 通道传输物理页；后端有 ATA 与 SCSI 直通分支，是否可用取决于实际设备探测。`probe` 不带 `--lba` 时只枚举；带 `--lba` 会在所枚举磁盘上发出真实的读取探测。`selftest` 检查协议、设备、跨页和确认标志的拒绝路径，不写磁盘扇区；带 `--lba` 时也会做读取探测，输出 `PASS` / `FAIL` / `NOT_APPLICABLE`。当前 CLI 的探测文案仍称 ATA，`readyDisks` 实际可能来自 SCSI 分支。

`read` 的“读”指物理内存读取：它先备份磁盘暂存区，再临时写入目标物理页内容，读回后还原。必须指定可以临时覆盖的专用磁盘暂存区；`--bytes` 默认 64，最多 4096 且不能跨物理页。当前 CLI 自动设置协议确认位，没有额外的 `--confirm` 参数或交互确认。应核对返回的 `readStatus`、各阶段状态和 `SCRATCH_RESTORED` 标志，不能只凭进程退出码或 `bytesRead` 判断磁盘已还原。能力标志报告内核调试已启用时，当前 `MmMapIoSpace` 通路有触发 `MiShowBadMapper` 的蓝屏风险，勿执行物理内存传输。

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `ddma selftest` | `KswordCLI.exe ddma selftest [--lba N]` | 检查 DDMA 协议和拒绝路径。 | 可选：--lba。 | 不写磁盘扇区；提供 LBA 会做真实读取探测。环境不具备传输通道时可为 `NOT_APPLICABLE`。 |
| `ddma probe` | `KswordCLI.exe ddma probe [--lba N] [--max-disks N]` | 枚举磁盘并查询 DMA 能力。 | 可选：--lba、--max-disks（默认 8，上限 32）。 | `IOCTL_KSWORD_ARK_DDMA_QUERY_CAPABILITY`；不带 LBA 不发传输命令。 |
| `ddma read` | `KswordCLI.exe ddma read --disk N --pa ADDR --lba N [--bytes N]` | 通过磁盘 DMA 读取物理内存。 | 必填：--disk、--pa、--lba。可选：--bytes。 | `IOCTL_KSWORD_ARK_DDMA_READ_PHYSICAL`；会临时写磁盘暂存区。当前 CLI 没有公开 `ddma write` 命令。 |

### `r0`

复用桌面端 `ArkDriverClient` 的 R0 取证与控制接口。多数命令为查询；`clipboard-policy-set-rules` 会替换规则表。命令共享桌面端的协议版本、边界校验与旧驱动降级处理，输出中会给出 `io_ok`、Win32/NT 状态及已返回的行数。`traffic` 只读取驱动中现有的捕获环，不会启动捕获；`raw-disk-read` 只读，默认最多显示 256 字节。

| 命令 | 语法 | 用途 | 参数 | 备注 |
| --- | --- | --- | --- | --- |
| `r0 workqueue` | `KswordCLI.exe r0 workqueue [--flags 0xN] [--max-entries N] [--limit N]` | 枚举内核工作队列。 | 可选：--flags、--max-entries、--limit。 | `IOCTL_KSWORD_ARK_ENUM_WORK_QUEUE`。 |
| `r0 directory` | `KswordCLI.exe r0 directory --path PATH [--max-entries N] [--limit N]` | 通过 R0 `ZwQueryDirectoryFile` 枚举目录。 | 必填：--path。可选：--max-entries、--limit。 | Win32/UNC 路径会规范化为 NT 路径。 |
| `r0 directory-irp` | `KswordCLI.exe r0 directory-irp --path PATH [--layer N] [--max-entries N] [--limit N]` | 在选定文件系统栈层枚举目录。 | 必填：--path。可选：--layer、--max-entries、--limit。 | 输出实际接收层及驱动名。 |
| `r0 image-signature` | `KswordCLI.exe r0 image-signature --path PATH [--module-base VA] [--flags 0xN]` | 读取 Authenticode 证书表和 CI 证据。 | 必填：--path。可选：--module-base、--flags。 | `IOCTL_KSWORD_ARK_QUERY_IMAGE_SIGNATURE`。 |
| `r0 debug-output` | `KswordCLI.exe r0 debug-output [--after-sequence N] [--max-records N] [--limit N]` | 读取内核调试输出环。 | 可选：--after-sequence、--max-records、--limit。 | `IOCTL_KSWORD_ARK_DEBUG_OUTPUT_DRAIN`，不改变捕获状态。 |
| `r0 hvm-status` | `KswordCLI.exe r0 hvm-status` | 查询 HVM v6 的 VMX/EPT 或实验性 SVM/NPT 生命周期与能力状态。 | 无。 | `IOCTL_KSWORD_ARK_QUERY_HVM`。 |
| `r0 debugger-status` | `KswordCLI.exe r0 debugger-status` | 查询原生调试后端协议和线程/内存能力。 | 无。 | `IOCTL_KSWORD_ARK_DEBUGGER` 的只读 QUERY；不启动 HVM 或修改目标。 |
| `r0 hvm-metrics` | `KswordCLI.exe r0 hvm-metrics` | 查询转换计时有效性及 INVEPT、替换页资源计数。 | 无。 | `IOCTL_KSWORD_ARK_HVM_METRICS` v10；完整逐核 JSON：`hvm_ctl --json metrics`，包括 Intel 影子 EPT 与 AMD NPT 缓存计数。 |
| `r0 hvm-events` | `KswordCLI.exe r0 hvm-events [--after-sequence N] [--max-rows N]` | 读取 HVM 事件环，不清空事件。 | 可选：--after-sequence、--max-rows。 | `IOCTL_KSWORD_ARK_HVM_EVENTS`。 |
| `r0 hvm-platform` | `KswordCLI.exe r0 hvm-platform` | 查询 CR4、CPUID 与 CET MSR 平台校准证据。 | 无。 | `IOCTL_KSWORD_ARK_HVM_PLATFORM`；不进入 VMX。 |
| `r0 ioctl-registry` | `KswordCLI.exe r0 ioctl-registry [--flags 0xN] [--max-entries N] [--json]` | 查询驱动已注册的 IOCTL 分发表。 | 可选：--flags、--max-entries。 | `IOCTL_KSWORD_ARK_QUERY_IOCTL_REGISTRY`。 |
| `r0 timer-dpc` | `KswordCLI.exe r0 timer-dpc [--max-entries N] [--max-per-bucket N] [--json]` | 枚举内核定时器与 DPC 证据。 | 可选：--max-entries、--max-per-bucket。 | `IOCTL_KSWORD_ARK_ENUM_TIMER_DPC`。 |
| `r0 unloaded` | `KswordCLI.exe r0 unloaded [--source mm\|piddb\|hash] [--max-rows N] [--json]` | 查询已卸载驱动、PiDDB 或哈希桶证据。 | 可选：--source 默认 `mm`，--max-rows。 | `IOCTL_KSWORD_ARK_QUERY_UNLOADED_DRIVERS`。 |
| `r0 wfp-events` | `KswordCLI.exe r0 wfp-events [--after-sequence N] [--max-rows N]` | 读取 WFP 事件环元数据。 | 可选：--after-sequence、--max-rows。 | `IOCTL_KSWORD_ARK_NETWORK_QUERY_WFP_EVENTS`。 |
| `r0 traffic` | `KswordCLI.exe r0 traffic [--after-sequence N] [--max-rows N]` | 读取现有流量捕获环的元数据。 | 可选：--after-sequence、--max-rows。 | `IOCTL_KSWORD_ARK_NETWORK_QUERY_TRAFFIC_PACKETS`，不启动捕获。 |
| `r0 piddb` | `KswordCLI.exe r0 piddb [--max-rows N]` | 枚举 PiDDBCacheTable 证据。 | 可选：--max-rows。 | `IOCTL_KSWORD_ARK_QUERY_PIDDB`，不删除条目。 |
| `r0 cpu-power` | `KswordCLI.exe r0 cpu-power` | 查询 CPU 电源管理状态及原始能力证据。 | 无。 | `IOCTL_KSWORD_ARK_QUERY_CPU_POWER`。 |
| `r0 process-protect` | `KswordCLI.exe r0 process-protect` | 查询进程保护配置和计数器。 | 无。 | `IOCTL_KSWORD_ARK_QUERY_PROCESS_PROTECT_STATE`。 |
| `r0 clipboard-policy` | `KswordCLI.exe r0 clipboard-policy` | 查询驱动当前存储的剪贴板访问策略规则表。 | 无。 | `IOCTL_KSWORD_ARK_QUERY_CLIPBOARD_POLICY`；驱动只存表/回显，真正拦截判定在被注入目标进程的 Agent DLL 里。 |
| `r0 clipboard-policy-set-rules` | `KswordCLI.exe r0 clipboard-policy-set-rules --blob PATH` | 加载一份原始剪贴板策略配置包并整体替换规则表。 | 必填：`--blob`。 | `IOCTL_KSWORD_ARK_SET_CLIPBOARD_POLICY`。 |
| `r0 raw-disk-backend` | `KswordCLI.exe r0 raw-disk-backend [--disk N] [--backend N] [--flags 0xN]` | 查询指定原始磁盘读取后端。 | 可选：--disk 默认 0，--backend 默认 Windows stack，--flags。 | `IOCTL_KSWORD_ARK_QUERY_RAW_DISK_BACKEND`。 |
| `r0 raw-disk-read` | `KswordCLI.exe r0 raw-disk-read --length N [--disk N] [--backend N] [--offset N] [--flags 0xN] [--hexdump]` | 读取受协议长度上限约束的原始磁盘范围。 | 必填：--length。可选：--disk、--backend、--offset、--flags、--hexdump。 | `IOCTL_KSWORD_ARK_READ_RAW_DISK`。 |
| `r0 system-time` | `KswordCLI.exe r0 system-time` | 查询系统时间虚拟化和冲突状态。 | 无。 | `IOCTL_KSWORD_ARK_QUERY_SYSTEM_TIME`。 |
| `r0 slat-iommu` | `KswordCLI.exe r0 slat-iommu [--include-mmio]` | 查询 SLAT、IOMMU 固件及运行时证据。 | 可选：--include-mmio。 | `IOCTL_KSWORD_ARK_QUERY_SLAT_IOMMU_AUDIT`。 |
| `r0 platform` | `KswordCLI.exe r0 platform [--scope 0xN] [--max-rows N] [--json]` | 查询 HAL 和 WDF 平台审计证据。 | 可选：--scope 默认全量，--max-rows。 | `IOCTL_KSWORD_ARK_QUERY_PLATFORM_AUDIT`。 |
| `r0 i8042` | `KswordCLI.exe r0 i8042 [--max-rows N]` | 查询 i8042prt 回调和栈证据，不读取输入数据。 | 可选：--max-rows。 | `IOCTL_KSWORD_ARK_QUERY_I8042_AUDIT`。 |
| `r0 object-types` | `KswordCLI.exe r0 object-types [--flags 0xN] [--max-entries N] [--start-index N] [--json]` | 枚举内核对象类型表。 | 可选：--flags、--max-entries、--start-index。 | `IOCTL_KSWORD_ARK_ENUM_OBJECT_TYPE_TABLE`。 |
| `r0 object-type-procedures` | `KswordCLI.exe r0 object-type-procedures [--start-index N] [--max-entries N]` | 逐个对象类型核对 Dump/Open/Close/Delete/Parse/Security/QueryName/OkayToClose 八个方法指针的归属模块；方法指针块布局在运行时自验证，验证不过如实报告 UNVERIFIED 而不给结论。核心类型（Process/Thread/Driver/File）按地址范围硬判；非核心类型另有一条"类型内一致性"判据：同一类型里 >=3 个槽落在 ntoskrnl 内、又恰好 1 个槽落在别处时判隐藏行为，汇总行的 `judged_types=N/M` 说明这条判据能覆盖 70 个类型里的多少个——不在这个数里的类型不代表"干净"，只是本版本给不出硬判据。退出码：0=已验证且干净，5=布局未验证，6=已验证但扫描不完整。 | 可选：--start-index、--max-entries。 | `IOCTL_KSWORD_ARK_ENUM_OBJECT_TYPE_PROCEDURES`。 |
| `r0 win32k-timers` | `KswordCLI.exe r0 win32k-timers [--flags 0xN] [--session-id N] [--pid PID] [--tid TID] [--max-entries N] [--json]` | 查询基于 PDB 的 win32k 定时器证据。 | 可选：--flags、--session-id、--pid、--tid、--max-entries。 | `IOCTL_KSWORD_ARK_QUERY_WIN32K_TIMERS`。 |
| `r0 win32k-events` | `KswordCLI.exe r0 win32k-events [--flags 0xN] [--session-id N] [--pid PID] [--tid TID] [--max-entries N] [--json]` | 查询基于 PDB 的 WinEvent Hook 证据。 | 可选：--flags、--session-id、--pid、--tid、--max-entries。 | `IOCTL_KSWORD_ARK_QUERY_WIN32K_EVENT_HOOKS`。 |

`r0 ioctl-registry`、`unloaded`、`platform`、`object-types`、`win32k-timers`、`win32k-events` 和 `timer-dpc` 输出已解析的逐行文本及响应状态，也支持 `--json`。JSON 使用 `schemaVersion`、`command`、`backend`、`status`、`data` 和 `diagnostics`；`data` 包含传输状态、协议状态、总数、返回行和截断信息，地址与位掩码使用十六进制字符串。`complete=false` 表示已知不完整，`null` 表示无法仅凭这些回执确认采集完整。结合总数、状态和标志判断结果；`--max-rows` 或 `--max-entries` 设置上限不意味着结果完整。`object-types` 的 `next_index`（JSON 为 `nextIndex`）可用于后续 `--start-index` 查询。字段有效性以各协议定义的 `field_flags` 或 `flags` 为准，未标记的值不应被解释成已确认的证据。已解析响应若返回 `STATUS_BUFFER_OVERFLOW`，退出码为 6（部分结果）。

`r0 timer-dpc` 的 `query_state` 将缺少动态数据、无效布局和不支持与成功空结果区分开：上述不可用状态返回 5，部分或截断返回 6，完整结果返回 0；传输错误保留对应错误退出码。


### 通用调试后端能力查询

`KswordCLI.exe r0 debugger-status` 通过 `IOCTL_KSWORD_ARK_DEBUGGER` 的只读 QUERY 操作查询
协议版本、NTSTATUS 与 capability 位图：`0x1` 为原生 x64 线程上下文，`0x2` 为保留原
计数的线程挂起/恢复，`0x4` 为用户进程内存分配/释放。保护操作若缺少 Windows 导出会
明确返回不支持。该命令不修改目标，不启动 HVM；驱动与调试器适配层需使用相同协议。

### HVM 后代页控制（探针工具 `hvm_ctl`）

`hvm_ctl.exe` 是独立探针工具，不随主程序发布，也**不再**与主程序共用命令目录——
主程序那个“完整操作”子页、`--ksword-hvm-command` 入口与 `HvmCommandPanel` 都已删除
（见 `docs/next/hvm-gui-command-parity.md`），`HvmCommandCatalog.c` / `HvmCommandEngine.c`
现在只由 `tools/hvm_ctl/` 编译。`hvm_ctl --json commands`
是命令、参数、默认值和范围的权威目录；`--parse-only` 验证参数且不打开驱动。

| 命令 | 参数与结果 |
| --- | --- |
| `hvm_ctl --json nested-page-map <EPT12> <GPA> <fill> [ownerPID]` | 前三项为十六进制；可选 VMM PID 是十进制，默认 `0` 自动要求恰好一个 `vmware-vmx.exe`。内核校验 PID 和创建时间，拒绝已退出或被复用的进程身份。 |
| `hvm_ctl --json nested-page-query` | 映射 ABI v4 返回进程身份、`leaseRevocationReason`、`sourcePhysicalPage`、源表路径、叶粒度与区间大小。进程退出或原 EPT 路径发生翻译变化后撤销规则；替换页仍保留到显式移除完成全核失效。 |
| `hvm_ctl --json nested-page-map-region <EPT12> <GPA> [leafShift] [ownerPID]` | EPT12/GPA 为十六进制，后两项为十进制，默认 `leafShift=21`、`ownerPID=0`。叶粒度 12/21/30 对应 4 KiB/2 MiB/1 GiB，基址必须按粒度对齐；源 EPT12 叶粒度不够时整体拒绝。映射先克隆原内容，再通过 stage 改指定页。 |
| `hvm_ctl --json nested-page-map-region-scan <EPT12> <GPA> [leafShift] [ownerPID]` | 参数同上；逐项扫描源映射，权限及内存类型一致时才接受。此模式只对首页路径即时检测漂移，其余表项的改变可能延迟发现；它不会提供与普通 region 模式相同的租约保证。 |
| `hvm_ctl --json nested-page-stage <pageIndex> <fill>` | 索引从 0 起、十进制；fill 为十六进制字节。改写已发布区间中的一个 4 KiB 替换页，越界拒绝。更新不是原子的，并发读取可能看到混合字节。 |
| `hvm_ctl --json nested-page-digest` | 返回已发布区间与源区间的内容摘要；会读取整个区间两次，适合按需核验。只给摘要，不返回任意物理内存字节。 |
| `hvm_ctl --json resident-nested-fullsnapshot` | 与 `resident-nested-hidehv` 相同的嵌套和身份策略，但保留 CPUID 的完整诊断 VMREAD，供同一驱动二进制内的性能对照。普通模式省略无关的 qualification 和 instruction-error 字段读取。 |
| `hvm_ctl --json nested-page-remove` | 取消发布、全核失效、回收；失败时保留 backing，不能仅凭 `active=0` 判断已经释放。 |
| `hvm_ctl --json metrics` | 当前 metrics ABI v11 返回 Intel 的 `shadowEpt` 与 AMD 的 `svmProcessors` 等逐核证据。计数在资源重建时清零，查询是时间区间内的观察值，不是所有 CPU 的同时快照。 |

旧 page v1/v2/v3 或旧 metrics 客户端不能搭配此驱动使用；同时更新主程序、
`KswordCLI.exe` 和 `hvm_ctl.exe`。普通 HVM 状态查询 ABI 不变。
进程租约不能检测同一 VMM 进程内的来宾重启、快照恢复或 GPA 重用；
调用者须在这些操作前移除映射，并在控制期间保留目标页。


### AMD SVM/NPT 实验后端（HVM v6 / metrics v11）

HVM v6 在 `status.svmProbe` 增加 `rejectReason`/`rejectReasonName`、`stateValidMask`、`cpuid1Ecx`、`xsaveFeatures`、`cr4`、`xcr0`、`xss`。状态有效位 1/2/4/8/16 分别对应 CR4、CPUID.1、CPUID.D.1、XCR0、XSS；无有效位的零值不代表状态关闭。拒绝码 7 是非零 HSAVE、8 是 CR4 中未支持的状态、9 是 XSAVE/OSXSAVE 不可用、10 是扩展状态读取异常、11 是非零 XSS、12 是物理地址宽度不支持。该查询不修改寄存器、不进入 SVM；SYS、主程序与 CLI 必须同步更新，旧 v5 请求拒绝。

`status` 增加 backend（0 无、1 VMX、2 SVM）、slatType、slatReady、backendStatus、powerGeneration 及带独立 MSR 有效位的 svmProbe。
逐核 executionStage 和 svmExitCode 独立于 Intel VMX 指令结果；AMD 不设置 VMXON_SUCCEEDED。
`metrics` 的 svmProcessors 记录原始 64 位 EXITCODE/EXITINFO1/2、RIP/RSP/CR3/NRIP、事件、ASID、页表/HSAVE/VMCB 身份、full-flush 请求及保留的失败阶段。
64 位原始值采用 JSON 字符串；valid=0 的退出快照不得解释为已观测到零退出码。

执行顺序为 `hvm_ctl --json prepare` → `self-test` → `resident` → `stop` → `teardown`。
现有命令目录为前三条显式附加 ALLOW_NESTED；AMD 仅接受 VMware 外层，仍需全 CPU 实际 VMRUN 自检。
AMD 的 self-test 包含已知 CPUID 退出和完整原生返回；`selfcheck` 只读，不替代它。
`stop`、`teardown` 不要求重新提供进入许可。生命周期 generation 每次控制递增，powerGeneration 才是跨电源检查使用的代次。
AMD 的普通模式不暴露嵌套 SVM；通用嵌套实验另有专用命令，见下文。AMD 不支持 Intel EPTP switch、local EPT、VMREAD benchmark、一次性 Intel guest 或驱动内置 Intel soak；由实验采集脚本执行多核循环和压力。
旧 HVM/metrics 协议版本明确拒绝。
新增 `prepare-svm-probe`、`self-test-svm-nested` 专用命令：前者分配每核嵌套探针资源，后者执行驱动拥有的固定内层 VMRUN→CPUID→退出反射→原生返回序列。两者只能用于 AMD；先从已释放状态准备，完成后使用 `teardown`。该准备配置禁止 `resident`，不会向正常 Windows 宣传可运行任意内层 VMM。

实验性通用 AMD 路径使用独立命令 `prepare-svm-general → self-test → resident-svm-general → stop → teardown`，共享标志 `ENABLE_NESTED_SVM=0x00010000`，HVM v6 结构不变。准备与启动模式必须一致；普通 `prepare/resident` 仍隐藏 SVM，探针准备不能通过省略标志改为常驻。Intel 明确拒绝该 AMD 标志。通用模式逐核绑定当前 Windows 状态和退出协调器，采用相同全核启动/回滚和停止互锁；有虚拟 SVM 所有权、L2 执行或未完成事件时停止返回忙，不能直接卸载。嵌套实现报告 PARTIAL；这些命令是后续实验入口，**没有完整 L2 OS/内层并发通过证据**，不应在日常实体机上直接试运行。
以下 v4～v11 是 metrics 结构的演进记录，当前请求统一使用共享头声明的 v11，不应逐节切换客户端。metrics v4 在每条 `svmProcessors` 中增加 `nestedProbe`：valid、sequence、status、entries、reflections、faults、64 位 exit/marker。仅 valid=1、偶数且递增 sequence、status=0、entries/reflections=1、faults>0、exit=0x72、marker=0x4B534E31 才算该核完整探针通过。此结果不等于内层操作系统启动或两小时压力通过。驱动、主程序与 CLI 必须一起更新。
环境脚本、克隆与调试步骤见 [AMD 实验工具](../tools/hvm_lab/README.md)。硬件验收仍以该目录记录为准。

AMD metrics v5 的 `svmProcessors[].general` 使用独立64位序列校验。`valid=1` 只表示整个诊断快照一致；`preparedEntries` 是软件进入准备次数，`hardwareExits` 才是该通用入口收到的物理VMEXIT次数，两者都不证明完整内层操作系统启动。`nestedProbe` 仍只记录有界探针。`phase/action/gif/pending/nmiCaptured/leaseToken/armedToken/retryToken` 用于解释停止/事件窗口；无通用绑定时 general.valid=0。旧metrics客户端必须重编译，不与v5结构混用。


AMD metrics v6 在 `svmProcessors[].flight` 增加独立首故障记录：`coherent=1` 才能使用；`latched=1` 表示首个 SHUTDOWN（reason=1）、INVALID（2）或内部失败（3）已冻结，后续退出/stop/start不覆盖，teardown释放后才消失。`captureTiming=1` 是退出分派前，`2` 是失败处理后。最近32条L2进入/退出摘要按时间排序输出，`kind=1`为进入前、`2`为退出分派前；进入记录的exit字段仍是前一次退出值，不能解释为新退出。只记录已有拦截，不新增异常拦截，不能保证保留首条异常。

锁存时还导出4096字节VMCB的完整十六进制字符串 `vmcb12Hex`、`currentVmcbHex`；`vmcb12Valid=0`时前者不可解释，current是否为VMCB02由故障行的phase决定（1=L2）。`generation`绑定事件发生时的代次，`total`只在本次资源生命周期单调计数。数据不代表跨CPU同时快照，也不保证跨重启保留。旧v5 metrics客户端明确拒绝，必须同步驱动与CLI/主程序。

故障后可运行 `tools/hvm_lab/Export-SvmIncident.ps1 -Ctl <配套hvm_ctl.exe> -EvidenceDirectory <新目录> -Vmx <克隆vmx路径>`。脚本只执行status/metrics及文件复制，导出原始JSON、VMCB二进制、VMware日志和SHA256；不加载/停止驱动、不重置VM、不清除记录。`latchedCpus=0`不是通过，`incoherentCpus>0`表示部分现场不可用。超时保留进程和日志，不推断回滚。


AMD metrics v7 增加 `svmProcessors[].hotspots`，按原始硬件退出时的 L1/L2 分开计数。
`valid=1` 且 `saturated=0` 才可用于同一次启动、同一运行代次的差值；不能用无效快照的零值计算增长。
`levels[].codes` 保留 0x00～0xff 的精确退出编号，NPF、INVALID 和未知扩展分别计入 `npf`、`invalid`、`other`。
每层保留最先出现的16个 MSR 编号及读写次数，满表后未知编号计入 `msrOverflow`，不会伪装成完整排名。
`lastMsr` 仅指最近一次 MSR 退出；`lastRip/lastInfo1/lastInfo2` 属于该层最近一次任意退出，两者未必是同一次。
该记录使用独立短序列，不依赖 `general.valid` 或 `flight.coherent`，也不等于 L2 已成功启动。
v7驱动必须配套重新构建的CLI/主程序；导出脚本继续支持历史v6，不能用v7 CLI向v6驱动查询metrics。

AMD metrics v10 增加 `svmProcessors[].nptCache`，与 `general` 共用有效位和序列。
`lookups/hits/resets/resetFailures` 分别统计进入阶段的缓存检查、命中、成功清空和清空失败；`ownerTransitions/ownerCpuTransitions` 分别统计重复接手和跨 Windows group:number 接手；`tlbRequests` 统计硬件 TLB_CONTROL 请求，它不会单独清空稳定的 NPT02 页表。
`reasons` 区分未启用复用、冷缓存、epoch、所有权令牌、TLB 请求及 13 个配置键变化。
同一次未命中可能包含多个原因，不能把原因次数相加当作清空总数。`ownerChanged` 不直接证明 Windows 线程迁移。
`invlpgaCount/poolRecycles` 分别统计虚拟 INVLPGA 和页表池回收；它们可能同时造成下一次检查的 `epochChanged`。
只有同一运行代次、`valid=1`、稳定偶数序列且 `saturated=0` 的成对记录可计算差值；无效记录不当作零增长。
`python tools/hvm_lab/analyze_npt_cache.py first/metrics.json second/metrics.json --output delta.json` 会报告有效 CPU 覆盖率和排除原因。
v10 驱动需配套重新构建的 v10 CLI 与主程序；旧客户端明确拒绝版本不匹配。源码中的协议版本不能证明已下载或已发布二进制同步完成。


AMD metrics v10 增加可选 `perf`。命令 `prepare-svm-profile → self-test → resident-svm-profile → stop → teardown` 在通用嵌套模式上添加 `SVM_PROFILE=0x00020000`；普通 general 命令不采样。每 64 次硬件退出选择一次，分别统计原始 L1/L2 和 MSR、XSETBV、VMLOAD、VMSAVE、STGI、CLGI、VMRUN、CPUID、NPF、IO、IRQ、other 十二种退出桶。每桶包含样本数、根态周期总和/最大值及五段周期：扩展状态保存、宿主状态恢复、退出分派、进入协调、来宾状态恢复。分派内部七个 details 依次为取指、VMCB 捕获、权限图、NPT12 同步、写回、页表遍历、影子发布；它们已包含在分派周期内，不能再次加到总周期。其余分派周期包含事件协调、路由、诊断及计时开销，不能称为纯事件处理成本。

计时不含纯硬件 VMEXIT/VMRUN 延迟、来宾执行、最前面的 GPR 保存和最终 guest VMLOAD。`valid=1`、偶数 sequence 且 saturated=0 才可使用；只能比较同一资源代次、CPU/ASID/VMCB 身份和 sampleMask。`tlbIssued[0..3]` 是全部成功硬件进入的 TLB_CONTROL=0/1/3/7 次数，不是采样次数，也不是虚拟 L1 请求数。异常 INVALID 不证明请求已消费。客户端与驱动必须同步重新构建。


`prepare-svm-fast → self-test → resident-svm-fast → stop → teardown` 在采样模式上增加 `SVM_FAST_MSR=0x00040000`。仅无 L2/租约/事件/注入/窗口且 GIF 遮罩、物理 CR8、完整 INT_CTL 不变时，EFER/HSAVE/XSS 的读取和同值写入通过纯整数叶完成；XSS 仍要求 XSAVES。变值写入、状态不符、IRQ/NMI/NPF/SVM 指令及 stop 请求使用完整状态桥。快路不取消 MSRPM 拦截、不转发真实 HSAVE。它跳过 XSAVE/XRSTOR、XCR0/XSS 切换及 host/guest VMLOAD/VMSAVE 配对（来宾非自动状态全程未被 host 修改），同时保留全量 hotspot 和生命周期计数；诊断 ring 只记录慢路。`perf.fastMsr[3][2]` 是 EFER/HSAVE/XSS 读取/同值写入的快路子集，不能再加到 hotspot 总数。构建在 Link 前检查完整叶机器码，无 call/SIMD/x87/FS/GS 或间接跳转，否则拒绝链接；硬件 XSTATE 和事件验证仍需单独完成。


### AMD 架构优化实验入口（metrics v11，尚未实机验收）

`hvm prepare-svm-accel → hvm self-test → hvm resident-svm-accel` 单独选择物理 VLS 和私有 clean 控制；硬件缺少对应能力时继续软件执行。vGIF 不能屏蔽物理中断，本模式保留 CLGI/STGI 截获与物理 INTR/NMI 软件协调；`vgifSelected/vgifEntries` 保持零。
`hvm prepare-svm-opt → hvm self-test → hvm resident-svm-opt` 另外启用 CPU 写入跟踪、VMCB 身份共享 NPT02 缓存和整数 MSR 快路。`hvm_ctl` 直接使用同名命令，不加 `hvm` 前缀。两种准备/启动模式必须匹配；结束仍使用 `stop → teardown`，不能从 CLI 退出推断驱动已经停止。

metrics 升为 v11，主协议仍 v6；旧 metrics 请求明确版本不匹配。`svmProcessors[].optimization` 报告请求标志、VLS/vGIF 选择、clean mask、共享根/迁移计数、写跟踪代次/逐核确认与源依赖撤销。`stableVmcb01Pa/stableVmcb02Pa` 是固定资源身份，`vmcbPa` 仍为当前选择的物理执行页，跨窗口统计不能把正常切层当成资源更换。选择次数不是被消除的退出次数，也不是完整 L2 OS 通过。

`watchState=1` 表示跟踪器可用，`2` 表示已经撤销；只有源页保护和所有 CPU 刷新确认一致时才可跳过源读取。CPU 私有 `watchProofHits` 可分核统计，其他 `watchArms/watchWrites/watchDeclines` 是共享计数，仅索引零且 `watchGlobalValid=1` 时可用。依赖撤销是当前共享根的计数，根更换时不能直接做差。CPU 写故障永久撤销该页的复用证明，直到完整退出后的下一次受控 start 重置；DMA 写入不属于这项 CPU 写入证明。写跟踪未覆盖或预算不足的源不会获得缓存证明；准备分配失败明确报错，不启动部分配置。

本轮仅编译；源证明、DPC确认、VLS/vGIF、中断、XSTATE、原生停止和多核迁移的真实行为尚未测试。不要把该候选覆盖到运行中的驱动目录。

### 回调 WFP 解析诊断

`callback enum` 的 WFP 导出解析失败行会显示本次 `fwpkclnt.sys` 的模块定位状态、基址、大小，以及每个失败的枚举必需导出名称和原始状态。`log --max-frames 256` 中的 `WFP resolve module` / `WFP resolve export` 记录全部八个导出的状态和地址，可用于比较处置前后；日志读取会消费共享日志帧，应及时保存输出。枚举只依赖六个枚举必需导出；缺少 GetById/DeleteById 时仍枚举，但不提供候选移除标记。

复测时先保存新加载驱动的枚举和日志，再逐条执行原处置序列，每条后立即保存同样的枚举和日志，以第一条出现解析差异的操作缩小范围。增加 `--max-entries` 只能改变返回页大小，不能修复导出解析失败。

### 强制卸载诊断与成功对照

`kernel force-unload-driver` 的退出码 `0` 表示响应为 `status=1`（UNLOADED），且主操作/等待状态成功，即驱动后端已确认完整卸载。`status=9`（UNLOAD_ROUTINE_CALLED）只证明卸载例程调用完成，返回 `6`，输出 `unloadOutcome=unload-routine-called fullUnloadConfirmed=0 commandExitCode=6`。`status=7`（FORCED_CLEANUP）表示完成清理，但完整卸载未由该状态确认，同样返回 `6`。失败或超时仍返回 `3`，不支持仍返回 `5`，原始响应状态保持不变。

返回 `6` 时 CLI 自动进行一次只读 DriverObject 查询，打印 `driverObjectPresent=yes/no/unknown` 和查询诊断：`yes` 明确表示查询时该名字的 DriverObject 仍可引用；`no` 仅表示对象查询未找到，不能单独证明内核模块已消失；查询传输、版本、长度或引用证据不可用时显示 `unknown`。这个后置查询不改写原始操作回执，也不把退出码升级为 `0`。需要对比实际驻留模块时，另行保存内核模块枚举结果。

`kernel force-unload-driver` 额外打印 `requestedFlags`、`droppedFlags`、`diagnosticFlags`、`reached` 和 `evidence`。`reached` 列出已经到达的引用、预检、ZwUnloadDriver、直接调用以及验证步骤；`evidence` 列出观察到的阻塞条件，例如 `device-reference`、`resident-threads`、`module-callbacks` 或三类尚未恢复的编辑记录。多项证据可以同时存在，不应把每项都理解成当前路径的决定原因。

诊断复用 V2 响应的 `reserved2`，不改变 IOCTL 编号、结构大小或版本。旧驱动没有 VALID 位时显示 `diagnostics=unavailable`。GUI/Light 的共享客户端保留原始 flags 和可选诊断字段，原有功能仍可使用旧驱动。

失败后立即保存 `log --max-frames 256`，查找 `R0 unload diag summary`、`flags`、`gates`、`thread-evidence`、`callback-evidence`、`loader-image`、`zw` 和 `direct`，这些日志保留各步骤原始状态和计数。`--flags 0x290` 包含直接调用和清理授权，但预检不允许清理时仍可能降为 `0x200`；应比较 requested/effective/dropped，不能把被移除的 flags 当成已经执行的清理。

Beep 返回 DEVICE_BUSY 本身不能证明通路错误，也不能作为成功对照。专用构建夹具与后续来宾对照步骤见 [unload_probe](../KswordARKDriver/tests/unload_probe/README.md)。用户提供的探针回执证明默认 flags 的完整卸载路径可用；显式 `0x200` 仅调用卸载例程后对象和模块仍存在。Beep 的新回执定位到 device-reference，属于当前保护条件下的拒绝。本次 CLI 修改仅构建，未新增运行实测。
�


<!-- wow64-exception-observation-revision1 -->
### WOW64 exception observation on an x64 host

`analyze execution-group session --sites PATH --project PATH --confirm --disposition resume-detach --input jsonl` accepts an observation site with exactly these three fields:

```json
{"schemaVersion":1,"sites":[{"pid":1234,"creationFileTime":"134400000000000000","observationOnly":true}]}
```

Use the target's actual PID and creation FILETIME. Wait for the original member owner to report `explicit-observation-owner-ready` before triggering target business. This mode uses the existing debug owner and raw-native exception/continuation archive. It requires no Agent stack snapshot and supports Win32/WOW64 targets under an x64 Windows host; native 32-bit Windows is outside this first batch.

WOW64 observation has no execution upgrade: manual pause, Into/Over/Out, hardware/image/private breakpoints, NX ranges, image conversion and cold execution are rejected at the native owner with `wow64-exception-observation-only` or the existing AMD64 admission error, before target modifications. Status, exception dispatch and quit/Close cleanup retain the original owner. Only the exact verified attach/cleanup helper breakpoint is consumed; application exceptions retain DBG_EXCEPTION_NOT_HANDLED and an independent actual continuation receipt. Attach or cleanup failures retain the original recovery obligations.

New WOW64 exception records preserve optional `exception.capture` revision `1`: target machine `332`, a confirmed I386 context or null, original 32-bit registers/CS/FS, explicit mode proof, and TEB32 obtained through the same thread's FS selector. No TEB64 offset or host-width NT_TIB cast is used. Unknown mode/context is not filled from another event. StackWalk64 uses IMAGE_FILE_MACHINE_I386 with the same frozen event and original context; missing FPO metadata or read failures remain partial even when EBP fallback returns addresses. Guard faults can be normal growth or unrelated guard access; neither an exception nor FAST_FAIL independently authenticates protection failure.

`analyze execution read/history` and the existing Qt/Light native-history details consume the same strict archive. Old records without `capture` retain their original fields. Schema: `schemas/behavior_analysis/native-exception-capture-v1.schema.json`; strict reading additionally verifies u32 widths, original event/thread, IP/SP, first-frame and stack-bound relationships. No historical record grants live control.


## ETW kernel syscall profile

The existing `session.open` method accepts the explicit JSONL parameter
`"etwProfile":"kernel-syscall-v1"`. In REPL, use:

```text
open PID CREATION_FILETIME 5000 "Kernel syscall observation" --etw-profile kernel-syscall-v1
```

`PID` and `CREATION_FILETIME` identify the live process instance to pin. Its
exit or the optional duration stops this capture. This profile collects
system-wide kernel syscall, scheduling and process/thread lifecycle support
records through the existing KSword ETW source and archive lane. It does not
apply a target-header PID filter: scheduler records are needed before caller
attribution is possible. It does not grant memory-read or control rights over
other processes. It can produce substantially more records than the default
provider profile and is never enabled by omission.

Omit `providerId` or pass `"all"`. A specific provider UUID, `etwFilterFile`,
`apiArchive`, and the REPL `api=` / `api+etw=` modes conflict with this profile.
An unsupported profile or conflicting option is rejected before creating a
sample or starting the source. The existing default provider selection and
the existing pre/post filter behavior remain unchanged when `etwProfile` is
omitted. The usual `sampleId`, duration, stop and close rules still apply.

The frozen archive plan explicitly records `etwProfile`,
`"captureScope":"system-kernel"`, `"headerPid":null`, and an
`attributionTarget` containing the pinned PID and creation FILETIME. The
target is an attribution/lifetime anchor, not a claim that every captured
event belongs to it. Source loss, unsupported layouts, missing CPU context
and incomplete process/thread lifetime evidence remain observable gaps.
Old archives are not given an invented CPU zero or reconstructed events.

A kernel service address is not the address of the user-mode syscall
instruction. These records alone do not prove caller identity, direct
syscalls, target arguments, a completed cross-process write, image stomping,
malicious intent, or execution prevention. Readiness, native failures and
cleanup remain in the original session receipts; a successful subscription
does not imply that events were received or that collection was complete.


## Archived kernel attribution

Use the existing archive.inspect method with view=kernel-attribution, a canonical sourceEpoch UUID, an explicit raw/raw-etw stream and the first segment of that source.

REPL: archive inspect SAMPLE_ID raw|raw-etw FIRST_SEGMENT kernel-attribution SOURCE_EPOCH [AFTER [LIMIT]]

AFTER defaults to 0 and LIMIT to 10 (1..100); only output is paged. Every query verifies the complete source before attribution. Check readSucceeded, sourceIssue, terminalVerified, batchSourceReady and each syscall attribution independently. A readable failed source is not complete. Candidates retain original support coordinates and do not establish strong process/thread identity, direct syscall, cross-process migration or image stomping. Oversized output returns response-too-large; reduce the output page size.

Detailed semantics: CLI-ETW内核归属.md

### Native destination entry read (source prepared; not built or run)

`native-execution-v5` may include revision 1 `executionEntryRead`: the original owner/event, strong process/thread identities, group/stop/revision/binding request, actual held-event RPM bytes/count/error and QPC window. Ordinary entries read at most 15 bytes within the queried region; existing image-entry reads are reused without another RPM. Query failure, resource failure and legacy missing data remain distinct. The strict reader rejects stale identities, events, stop revisions and inconsistent ranges. No CPU fetch-time or content-version guarantee follows.

`analyze execution correlate` adds `destinationEntryWitness` to thread-create/APC/context candidates, and the existing shared source projection exposes the same object. `entryReached` and `instructionCompleted` describe separate native observation phases. `overlapBytes` is the intersection with the API-reported actual write range, not a byte-equality result. Legacy AAIP1 has no write payload. Optional AWC1 preserves up to 12 actual post-write target RPM bytes, transferred count, immediate error and read-completion QPC/frequency on the original handle. The separate `apiWriteByteComparison` requires original write/control/session, strong process/thread and frozen machine/boot clock agreement, then compares only actual returned byte intersections. Overlapping writes, Free, Unmap, target exit and capture loss withdraw later eligibility while retaining original history. Unordered boundaries remain explicit. Byte equality does not verify content/mapping continuity, CPU fetch bytes, instruction completion or source authentication. Existing command paths and arguments are unchanged; built-in correlate help describes these outputs.

Machine schemas: `schemas/behavior_analysis/native-execution-entry-read-v1.schema.json` and `schemas/behavior_analysis/native-destination-entry-witness-v1.schema.json`. Scope, pending live acceptance and the two new isolated validation modes are documented in native destination entry. GUI migration remains paused until all three required CLI goals pass.
`analyze execution read`, `history` and `correlate` also expose `destinationStoreByteComparison`, computed during the same strict native-prefix pass from already derived completed native-store after bytes and the later held-entry RPM prefix. It retains original store/entry coordinates and strong identities, real match/mismatch counts, coverage, failed-read status and a superseding store ordinal. Different owner/process generations do not match; later overlapping stores withdraw the older candidate without deleting prior historical comparisons. This native-store comparison is a separate source from an API MemoryWrite report and certifies neither continuous content versions nor CPU fetch-time bytes. The existing shared candidate projection uses the same immutable success snapshot; cancellation or a bad chain publishes no partial result. `analyze execution entry` provides the entry witness without inventing a preceding write.

The additional machine schema is `schemas/behavior_analysis/native-destination-store-comparison-v1.schema.json`. Current user order is code first: no tests, AST, builds, live runs or executor dispatch until all code batches are ready for combined validation. Source handoff records ownership and outstanding acceptance boundaries.
### CLI 只读规则历史快照

沿现有 `analyze session --input jsonl --output jsonl --backend offline` 的 `archive.inspect` 方法，新增可选视图 `rule-history`。必须先以 `project.open access=read-only` 打开项目，不创建配置或改变原档。

REPL 对应同一方法：

```text
archive inspect SAMPLE_ID raw|raw-etw ORDINAL rule-history api-follow|etw THROUGH_ORDINAL EXPECTED_SHA256 AFTER_SEQUENCE LIMIT [CURSOR]
```

首次从第1段、`afterSequence="0"` 开始，不传 `cursor`，并显式提供冻结检查点末段号 `throughOrdinal`；后续完整转交结果 `nextCursor` 内的 `cursor`、`ordinal`、`afterSequence`，末段号保持不变，并给出该段冻结检查点的实际 `expectedSha256`。`limit` 为JSON整数1..100，只限制本页求值行数；不会把本页当完整历史。段首调用核完整checkpoint/正文/SHA并保存当前段拥有型快照；同段续页只消费快照。API逐段沿上一成功checkpoint核完整连续链；ETW核双流和跨段序号，不按API终段推ETW终段。中间ETW终段后仍沿明确范围读取下一来源，范围末段必须为终段。`segmentExhausted` 表示当前段全部行已消费，`nextCursor=null` 表示已消费冻结范围的已核终段。

回执仅含实际坐标、计数、prefix及规则身份，不输出全量原包。`apiUnclassifiedRows` 是已核验已遍历但不符合原规则准入的包；`apiEvaluatedRows` 是真正求值的分类观察；`etwEvaluatedRows` 是每条ETW观察实际求值数。`truthCounts.original.*` 与 `truthCounts.source.*` 互不混计，unsupported/budget可能与Unknown重叠。Sigma已知不适用的False沿原引擎快捷分支；不把这些计数当实际逐条谓词执行次数或CPU热点比例。

此视图覆盖现有API单观察分类/行为/原文规则，以及ETW原文和适用Sigma事件规则。YARA字节规则缺少选区字节输入，native-stop/映像内容/网络/覆盖流不在本视图；`allRuleFamiliesCovered=false` 始终保留。完整遍历不等于全部规则家族可求值，也不授予现场控制、采集覆盖或攻击确认。坏段不发布该段快照，坏规则页不推进cursor；前页已发布只代表其对应已核验前缀，最终失败不能称整段或全历史完成。

项目关闭或成功重新打开会清空当前段快照和规则缓存；cursor仅属于原控制器、原只读项目及冻结规则身份。规则每页仍真实读取原字节，变化返回stale，读取失败不借用旧成功库。没有跨进程持久缓存、自动重启或失败重试。


### 完整归档选区的映像内存扫描

```text
KswordCLI.exe analyze memory image-scan --project PATH --sample UUID --ordinal N [--references BASE:FILE_ORDINAL,...] [--json]
```

本命令只读已归档证据，不访问活进程或原文件路径。`--ordinal` 是正整数 `raw-memory` 段号；从第一段核验到该段，分析该次原采样范围内的全部页记录，保留每页原映射、读取时钟、错误、SHA、序号和记录偏移。完整选区扫描不是整进程枚举，也不是原子快照。

未给出参考时，扫描映像头异常、非映像执行区及可写执行区；这些是待核查事实，不能排除正常 JIT、CLR、WOW64、热补丁或其它合法变更，不进行恶意定性。

`--references` 为一个或多个 `分配基址:raw-file段号`，以逗号分隔。例如 `--references 0x140000000:1,0x7ffb10000000:2`。数字沿用 CLI 的十进制或 `0x` 解析；重复基址、零值、所选快照未记录的基址会拒绝。参考文件必须来自同一 sample 已有的 `raw-file` 检查点，不新建文件采集，不自动按同名路径匹配原装载文件。可以将参考用于已记录的非映像分配，检查与所选 PE 参考的实际差异，但该选择本身不认证原模块文件身份。

参考比较复用同一个共享 `PeImageMap`，支持 PE32/I386 的标准 HIGHLOW 重定位，以及既有 PE32+/AMD64 重定位和 DVRT 不可比较区间。按每份映像的可选头选择目录偏移、32/64 位地址范围及 4/8 字节 IAT 槽宽；WOW64 中两种格式分别判断，不按采样宿主位数推断。PE32 的 DVRT/CHPE 字段非零时明确报告 `UnsupportedArchitecture`，整映像内容不可比较，不套用 x64 动态修正格式，也不补零冒充归一化成功。其它架构仍明确未支持。

遍历头部及全部可比较节，包含可写节与明确的零填充初始值；保留全部实际差异区间及完整 expected/observed 字节、原页坐标。IAT 与可写节差异单列，不归入不可变代码差异；未建模的 delay-IAT、TLS、CLR/JIT、WOW64 与合法运行时补丁仍需人工解释，不自动隐藏。无法归一化、缺页、未采到的范围、畸形节、文件不完整及不支持的架构都有明确缺口，未读取字节不填零。零填充参考仅表示 PE 初始值，不表示磁盘里存在对应字节。

`reviewCandidateObserved` 是当前检查的核查候选；`referenceComparison.differenceObserved` 是相对于显式参考的真实差异；`referenceCandidateBytes` 统计参考头部、只读节和执行节的差异字节。没有参考的映像另列 `imageAllocationsWithoutReference`，不能据结构检查无异常宣称内容未被修改。页权限与参考节权限不一致、头部页可写或可执行也单列为核查候选，须考虑页粒度及合法变更；权限事实不依赖该页成功读取字节，不由权限反推内容。

`attribution` 中写者、写前捕获、映射/内容连续性、执行、CPU fetch 和恶意性仍为未知；这些未知不阻止报告已经观察到的内容差异。既有原写→follow→enter→fresh-read 控制来源链保持原接口和证明边界。

退出码：`0` 表示本次支持的检查完成，不表示进程干净；`6` 表示快照、参考比较或映像头检查不完整，或用户取消；`3` 表示请求/项目/归档核验失败。取消不发布半份成功报告。文件容量沿正式 `raw-file` writer/reader 当前契约；超限参考保留原不完整状态，不回读当前文件补齐。

### 完整文件归档与显式映像参考

`analyze file list/detail/export` 继续读取所选 sample 的正式 `raw-file` 证据。`detail/export --ordinal N` 的 N 为正的 uint64 文件证据编号，不再限制为 1..1024。文件证据编号与物理 raw 段号分别保存；完整文件可跨多个段，不把页、块或段当作完整文件。JSON 中 `firstRawOrdinal/lastRawOrdinal` 指明物理范围，`contentSha256` 核对完整文件，`archiveSha256` 与 `endOffset/lastSequence` 对应最后一个已核 raw 段；此前各段也由各自检查点及 strict/SHA 核验。

正式文件来源不再设置 2 MiB 单文件、32 MiB 同 sample、1024 项或 1 秒读取的业务固定预算。文件按固定块流式读取、散列和归档，必要时继续写下一个原 raw 段；原封装块与段的边界检查保持，不扩展其它采集数据的容量。可采文件不要求是 PE；支持范围仍为既有的明确绝对本地固定卷普通文件路径，身份/权限/分享冲突、重解析点或离线文件限制保持。磁盘、分配、地址空间、取消、序号表示范围或 I/O 失败明确报错，不截断后冒充完整文件。

原成功 WriteFile/CopyFile/ETW 完成事件仍保存 `file-artifact-v1` 及原来源坐标。旧单记录 inline 档案继续严格读取，旧 `too-large` 或预算不足记录保留原不完整状态，不从当前同名路径补采或改写旧档结论。

产品组合功能可借唯一项目写租约调用：

```cpp
ProjectResult CaptureSelectedFileReference(
    ProjectDocument& project, std::string_view sampleId,
    const std::wstring& path, FileArtifact& out,
    const std::atomic_bool* cancel = nullptr);
```

这是用户明确选择参考文件的当前稳定快照，不要求本次发生一次成功写事件。参考使用独立的 `file-reference-v2`、`operation="selected-file-reference"`、`contentMeaning="user-selected-reference-snapshot"`；`source:null` 表示所有原事件坐标未采，`eventIdentity:null`、`completedBytes:null`、`eventIdentityVerified=false`。它不表示文件在历史时刻已被装载，不认证为某个进程的原装载文件，也不等于发现映像踩踏。

成功返回正式文件证据 ordinal、同一源对象身份、读时钟、完整长度/SHA、归档端点及重新 strict 读取的完整 `out.bytes`；既有 `ReadFileArtifact` 可读取事件文件和显式参考。`VisitFileArtifact` 为不需要完整拥有型字节的消费者提供流式核验；list/detail/export 不需要构造完整文件副本。PE 归一化等需要完整拥有型内容的上层仍按真实可分配资源工作，分配失败返回失败，不降低参考范围或静默截断。

显式参考失败时返回错误且 `out.complete=false`；`archiveDiagnostic`、物理段范围及已核端点保留实际归档回执。`published=false` 表示没有最终文件提交标记；坏尾/取消/未提交分段阻止继续跨越。若最终文件已提交而完整 bytes 交付失败，`published=true`、`completeArchive=true`、`bytesDelivered=false` 明确区分两件事；调用方不得把失败的 out 用作完整扫描输入。不会重试、重读任意历史路径、另建 collector 或保存第二份参考文件。

本节对应待整合源码能力，没有新增 CLI 命令；进程映像扫描组合命令由其独立模块登记和说明。


### 实际进程映像扫描与严格归档

```text
KswordCLI.exe analyze memory image-scan-live --project PATH [--sample UUID] --pid PID --creation-filetime N --confirm [--allocation-base ADDR] [--title TEXT] [--json]
```

使用现有R3内存及文件读取器，对明确授权进程的映像分配与可执行分配进行一次扫描。省略`--allocation-base`时枚举本次进程地址空间中的全部映像和可执行分配；给出该参数时，仅选择枚举中同一分配基址对应的完整分配范围。PID必须同时提供创建FILETIME；调用期间一直持有原进程句柄，退出或身份失配明确返回失败。`--sample`追加到现有采样；省略则在项目当前修订上创建新采样。

每个分配沿正式内存采样器读取并保存到`raw-memory`，随后严格读回，复用映像完整性分析。映像模块路径作为本次显式参考选择，使用原文件读取及`raw-file`归档接口保存参考，再比较完整已采字节。参考文件不是历史装载文件身份认证；映像差异、正常可变范围、缺页、参考失败及不支持架构分别保留，不把缺参考解释为内容干净。

无需目标写入、保护修改、暂停、驱动加载或第三方组件。扫描不是进程原子快照，也不是持续写监控：枚举完成后的新增映射不属于本轮冻结选择，逐页读取时间及映射核验以原档为准。没有固定分配数、页数或文件大小业务配额；API类型溢出和真实资源失败明确失败。退出0仅表示本轮选定范围完整处理，不代表没有候选或恶意性判断；退出6表示取消或覆盖不完整，归档与分析故障退出3。已保存的段可用同一采样进行严格离线读回。


## 显式持续栈分析（单目标原Into，源码接线待验）

`analyze breakpoint session`的单目标会话新增下列交互方法。会话必须已配置`--project`，且不使用`--condition`或`--cooperative-pair`。启动分析必须由用户显式提交；打开会话、命中入口或附加成功本身不启动持续单步。

先用`status`／`control.query`取得当前完整Held停点及`originThread`，按同次回执的stopId、stateRevision、强threadId、TID与线程创建FILETIME启动。新入口不从历史档、裸TID或另一次现场查询补授权。

REPL：

```text
stack-analysis STOP_ID STATE_REVISION THREAD_ID TID CREATION_FILETIME
stack-analysis-status stack/N
stack-analysis-cancel stack/N
```

`STATE_REVISION`、`TID`、`CREATION_FILETIME`使用无前导零的正十进制。REPL自动分配本会话的`stack/1`、`stack/2`等分析ID，返回`control.stackAnalysis.requestId`；查询与取消使用该原ID。`originThread`缺失、手动中断助手、非完整Held、恢复未清或线程身份不匹配时拒绝启动。

JSONL启动示意（所有占位符必须替换为同次真实回执的原值）：

```json
{"schemaVersion":1,"requestId":"stack/1","method":"control.stack-analysis.start","session":{"id":"SESSION","epoch":"EPOCH"},"expected":{"stopId":"STOP","stateRevision":"REVISION"},"params":{"threadId":"THREAD","tid":1234,"threadCreationFileTime":"CREATION"}}
```

`tid`必须是UInt；`stateRevision`、`threadCreationFileTime`必须是规范正十进制字符串。`params`恰有上述3项，`expected`恰有上述2项，必须带原session。`stack/N`是独立递增流水，从1开始；它不消费客户端`step/N`或`continue/N`流水，内部原Step仍使用会话共享的原生继续序号。只保留最近一次分析及永久高水位；同ID同参数重发只回当前状态，同ID不同参数冲突，过期ID不得再次执行。

JSONL查询和取消使用普通请求ID、原session，无`expected`，`params`恰有原分析ID：

```json
{"schemaVersion":1,"requestId":"stack-query-1","method":"control.stack-analysis.query","session":{"id":"SESSION","epoch":"EPOCH"},"params":{"requestId":"stack/1"}}
{"schemaVersion":1,"requestId":"stack-cancel-1","method":"control.stack-analysis.cancel","session":{"id":"SESSION","epoch":"EPOCH"},"params":{"requestId":"stack/1"}}
```

运行中只接受状态查询、帮助、持续分析查询／取消和`quit`／`controller.shutdown`。普通Step、Continue、Pause、API同步采集、范围或绑定修改等动作先拒绝，避免另一请求改变正在分析的停止证书或长时间阻塞取消输入。持续会话的状态亦出现在`control.query`返回的`stackAnalysis`中，协议能力出现在`stackAnalysisProtocol`中。

每个调度Tick最多提交一次原`NativeDebugOwner::Step(Into)`。运行中等待原票据；结束后要求原资源恢复、同一强目标与线程、同一原生请求及当前stop证书。原指令窗口先经同一个`NativeExecutionJournal → NativeExceptionArchive → NativeStackInstructionArchive`完成正式raw-native写入、刷盘、strict读回与原队首精确ACK。ACK的event、requestId及recordSequence必须与本窗口完全相同；旧空队列、旧ACK或入队失败不能解锁下一步。

每个成功归档且精确ACK的窗口会向原stdout JSONL／REPL输出一帧`type=stack-analysis-record`。其中包含分析ID／状态、原事件序号、原nativeStepRequestId、原recordSequence、正式ordinal、SHA256和原档中同一份`behaviorAnalysis`（含原冻结规则库求值结果）。通知不重新读取现场、不加载另一份规则、不重新生成结论。只有这帧成功交付原输出队列后，下一Tick才可继续。最终`type=stack-analysis`回报终止状态与当前真实控制回执。通知不存在额外持久队列；输出失败即停止分析并进入原清退，已写档及原ACK不撤销，仍可按正式ordinal／SHA回查。

无业务固定步数上限；`maximumWindows=null`。原Into的真实指令完成、完整写宽、同值写入、原CALL所建返回槽及其退休／失效规则全部沿已有事实实现。普通局部写只有命中原活帧控制槽时才产生对应规则事实；不把正常局部数据或单纯计数当栈破坏。原受支持REP窗口如实际返回`iteration-observed`，按同一规则逐窗归档和推进；NX／页模式原拒绝仍保留，本功能没有新增REP路径或样本。

出现以下情况停止提交下一步：

- 用户取消、所选线程或目标退出。
- 原Into拒绝、应用异常中断、其他线程／断点竞争、停止证书或强身份变化。
- 原事实`gap != None`、缺完整指令／迭代证据或`lifetimeContinuous=false`。包括未观察CALL的RET、栈切换／映射变化、不支持编码、完整操作数不可采或结果不符。
- 实际分配、序号／计数、输出容量、归档、strict或ACK失败。

原Into在Prepare已拒绝的未知指令不会被本入口改成Continue；原可选事实在执行之后才确认缺口的窗口可能已经执行了一条真实Into，随后立即停在该缺口，不自动越过或重启旧帧资格。没有指令完成证据的窗口不得计为完成，`windowsAcknowledged`与`instructionsCompleted`分别计数。

取消不等于原生已恢复。若尚未提交当前下一步，取消直接停止调度并保留原Held停点；有一步在途则调用同一原请求的`CancelStep`，等待实际终态、TF／DR／同伴暂停恢复及该窗口归档ACK。完成与取消竞态不再提交下一步；目标真实退出优先报告退出。正常停止后`status`显示当前原stop，可用原`continue STOP_ID STATE_REVISION`明确恢复运行，或`quit`清退。分析从未自动普通Continue跳过缺口。

恢复失败、运行中归档失败、输出丢失、EOF或关闭均由原Close／End路径接手。原Close仍可能遇系统恢复失败，届时保留真实owner、writer、首错与未清责任，只接受原状态查询和显式再次`quit`／`controller.shutdown`；不伪填clean、不销毁未清owner、不自动重试失败写事务。正常Held停点是公开可恢复的控制状态，与未归还TF／同伴暂停债分别报告。

分析范围仅为本次明确选中的强目标／线程在原owner认证的连续受支持Into窗口。原窗口会临时暂停目标同伴并逐步恢复；调度、时间敏感／线程同步业务会受到干扰。其它线程的栈不被同步分析，外部进程／内核写者不在覆盖内；未观察的早期CALL、异常展开／longjmp／fiber／栈或区域切换不会借同址接续为可信帧。

`elapsedWallMs`是从接纳分析起由单调系统时钟测得的会话墙钟时长，包含用户等待、步进、采集、原归档及输出等待。没有相对正常运行的性能基线、吞吐量、CPU开销或端到端告警延迟承诺。当前本批仅交源码补丁，尚未应用、构建或运行；不能把此说明或入口源码当作三项CLI验收通过。

### 连续返回槽快照与指令语义（slotObservation revision 1）

既有 `control.stack-analysis.start/query/cancel` 的命令、参数及独立请求序号保持。新正文可携带 `facts.slotObservation`：prepare、实际dispatch及post三个阶段均按原CALL账中的全部槽读取8字节，保存原读回执。没有固定槽数配额；任一读取或资源失败使本轮观测失败，不能拿前缀代表全量。

语义decoder返回Unsupported时，原`facts.gap`及`instructionCompleted`保持原解释。若原runtime可安全执行该Into且实际单步完成、强线程与事件连续、资源已恢复、槽读取完整，连续入口可在原writer严格读回及精确ACK之后提交下一Into。长度decoder或TF安全门槛拒绝的指令仍在执行前停止。

Unsupported后历史槽的`lifetimeCertified=false`；后续字节比较是原CALL来源地址的快照差异，不能表示原帧仍存活、同一映射代次、实际写入、写者或恶意。原语义模块的实际槽写与CALL/RET事实保持独立。新认证CALL才可创建新帧；地址或字节恢复旧值不能恢复旧帧。返回消费、已观察SP变化、异常、新线程、控制或映射事件、普通Continue及连续性缺失会清退相应资格。

每窗通知仍使用同一原record、ordinal/SHA和实际ACK；原规则结果不因快照差异自动升级为槽写命中。取消、失败、归档重试和恢复资源继续由原owner负责。尚未作运行验证，不能据源码宣称几乎全部栈破坏覆盖。

### 映像扫描的 PE 头字段解释

`analyze memory image-scan` 和 `analyze memory image-scan-live` 的实际差异行保留完整 expected/observed 字节、原页坐标及候选计数；若差异位于映像头，新增 `headerFields` 给出相对于显式参考布局的结构解释。跨字段的同一变化区间拆为多个字段交集，记录完整字段 RVA/长度、变化部分的 RVA/长度及字段内偏移。

布局复用共享 `PeImageMap` 已验证的参考 PE32/I386 或 PE32+/AMD64 事实，不按固定绝对 RVA 猜字段，也不让已变化的内存头重新决定解释布局。范围包括 DOS、COFF、可选头、数据目录及节表；未建模扩展和头部留白明确标为 `Header.unassigned`。Security 目录地址为证书表的文件偏移，与其它目录的 RVA 分开。

数值按字段实际宽度作无符号小端解释并保留原十六进制，安全与节权限标志列出已知位及其余位。CheckSum 只是 PE 文件校验和元数据，解释它不等于核验内容完整性；标志位也不证明运行时安全策略已生效。结构解释不自动判良性、恶意或忽略该差异。

完整 observed 字段值仅由本次归档内已获 sampled/映射稳定资格的页面拼接，缺页、短返回或不稳定页使完整字段值保持不可用；不补零、不重采，也不改变原内容比较资格、Partial 结果或退出码。跨页字段来自各页原观察窗口，仍是非原子观察；原完整页清单保留其来源坐标与时钟。写者、历史装载文件绑定、执行和连续因果链的证明边界保持。

### 内存读取的独立原前缀

`analyze memory read` 在存在新格式原读取观察时，分别返回稳定采样的 `validLength`、未取得稳定资格的 `observedReadBytes`，以及独立观察记录的序号、偏移与原元数据。计划显式声明 `readObservationFormat`，结束记录核对观察字节总数；旧档没有这些字节时不补造。

`analyze memory image-scan` 和 `image-scan-live` 可对归档中的实际原前缀单独输出 `unqualifiedReadComparison`。该比较不计稳定采样、完整范围、候选数或写者／执行归因，始终不宣称比较完整。映射变化、部分读取及原错误保留；普通连续导出仍拒绝失败页。采样只使用原一次读取，不为观察分支补采、换保护或更换来源。

### 未列入模块清单的映像参考

`analyze memory image-scan-live` 对MEM_IMAGE优先用原进程句柄查询映射文件名，再通过当前固定磁盘的真实设备别名选择本地文件参考，不依赖该映像是否列在模块链中。原模块路径或错误、映射查询错误、路径转换错误和前后映射检查分别保留。映射名或盘符解析不可用时，只有前后映射检查相同且原模块路径查询成功才使用原路径备用；取消或实际映射变化不启用备用，不会被报告成“没有差异”。

此路径只选择当前文件，复用原文件固定句柄、完整采集和严格归档。不认证历史装载文件、映射持续身份、写者或恶意性。无盘符、删除或不能安全打开的文件保持参考不可用，不增加设备／网络文件采集或改变目标内存。

### Security-Mitigations 进程级原报告（security-mitigations-process-v1）

在已打开的可写项目中，原 `session.open` 支持显式 `providerId=fae10392-f0af-4ac0-b8ff-9f4d920c3cdf`；REPL 的 `open` 同样接受该 UUID。它选择原 ETW provider，沿用本次请求的唯一会话、队列、范围、raw/records、检查点和关闭路径。此能力不在默认目录追加该 provider，也不自动启动另一会话。原 WER-Diag CFG 配套行为仍由既有配置负责。

新段在 `providerIds` 中保存实际选择，并写入 `processMitigationProfile=security-mitigations-process-v1`。已有、未声明该字段的历史段保持旧解释。来源在同条回调冻结 `TRACE_EVENT_INFO` 及真实错误码；读侧只消费原档，不向当前 Windows 补查模板。解码同时匹配 GUID、完整 descriptor、属性顺序、输入类型、长度引用及整个载荷；仅名称或事件号相同不授予报告事实。

支持的已知 profile 为 ROP 19–24/v0，以及 CET 25–28/v0、v1；同名未来模板或不同 descriptor 保留原事件与具体 `decodeStatus`。原档的载荷与 TDH、来源代次、QPC/FILETIME、真实坐标和 SHA 仍是详细分析依据，未成功解码不会丢成一个无解释的 Unknown。

| 报告类别 | 原报告结果 | 解释边界 |
| --- | --- | --- |
| ROP stack-pivot / caller-check / simulated-execution | `would-block-api` / `blocked-api` | 只解释对应 API 检查，不推导实际写者、恶意或任意 CPU store。 |
| shadow-stack-return-mismatch，25 | `allowed-continue` | 允许继续；audit mode 未知。 |
| shadow-stack-return-mismatch，26 | `termination-intended` | 原消息的终止意图，`actualExitObserved=null`。 |
| set-context-ip-validation，27/28 | `would-block-context` / `blocked-context` | 设置上下文的 IP 校验，不改称实际 RET 违规。 |

受影响进程来自完整已解 payload 的 PID 与创建 FILETIME；报头 PID/TID 单独保存在 `reporter`。零值或缺失保持未绑定，原值仍在 payload；不查询当前 PID，也不使用报告者身份填补受影响进程。ROP 的 `reportedTid` 只表示原 payload 值；其线程创建时间未知。CET 模板没有目标 TID，保持 null。以上均可作为独立防御报告进入进程级/未绑定观察规则，不要求先进入强线程 `StackBehaviorEvidence`。

`StrictMode` 按事件区分为 shadow-stack strict mode 与 set-context-validation strict mode，缺字段为 null；它不是完整策略快照。`ProcessProtection`、模块名称与 `ContinueType` 保留原字段，不解释成 audit/enforced、RIP/RSP/SSP 或未知枚举。

正式提交后通过原采样 capture 事件页、`archive inspect SAMPLE_ID raw|raw-etw ORDINAL graph ...` 读取 `protectionReport` 与 `behaviors`；`archive inspect ... rule-history etw ...` 遍历原范围并统计该生产规则命中，仍按原契约要求显式段 SHA、只读项目和精确转交游标。规则 ID 以 `ks.etw.mitigation.` 开头，类别独立。`session.findings` 仍使用原 API 入口，不将其描述成此 ETW 报告的查询命令。

报告保留原段 source 回执：Enable 状态、callback/队列错误、未知或已知丢失及终段状态分别呈现，session loss 不归因成单一 provider 的丢失。partial 或正常关闭不会撤销已核验原报告；它们也不证明未见事件不存在。未知模板仅在原报告者范围已准入时保留；完整目标身份可用时按 payload 的进程授权窗口准入，不借报告者扩权。读取/strict/SHA 失败仍不发布草稿或推进原游标。

源码接入与实际事件验收分开：这份 profile 和纯值归档 fixture 不证明已经收到真实系统回调，也不代表三项 CLI 总体验收完成。

### CALL 保存地址端点差异的正式行为分析（behaviorAnalysisRevision=3）

原 `analyze breakpoint session` 的显式 `stack-analysis` / `control.stack-analysis.start` 继续使用唯一 NativeDebugOwner、原 Into、唯一 CALL 账和原 writer→strict→精确 ACK。新记录已有 `facts.slotObservation` 时，`behaviorAnalysisRevision=3` 在原语义分析后逐槽追加 `slotContent` 分析；stdout `stack-analysis-record.behaviorAnalysis` 与已提交原档一致。没有隐式开始分析、现场补读或新的控制资格。

| 正式 finding / 规则 | 必要依据 | 只表达的事实 |
| --- | --- | --- |
| `saved-address-content-changed` / `ks.stack.saved-address-content.v1` | 同次原 dispatch/post 两端的完整可比 8B、同源身份、strict 重算 | 保存地址在两端读到不同内容。 |
| `return-slot-content-changed` / `ks.stack.return-slot-content.v1` | 上述字节差异及唯一 CALL 账的 `lifetimeCertified=true` | 原认证活返回槽的内容变化。 |

每个原槽都进入分析，没有采样槽数或固定业务数量上限。分析保留 `slotIndex/totalSlots`、原 CALL 完成事件、stackInstanceId、原本地 regionVersion、dispatch/post 事件及三次读取的错误/QPC 回执、完整两端字节与原 fact/observation gap。全量结果不是变化计数或 Unknown 汇总。

ISA `InstructionUnsupported` 不抹除已有可比字节差异；该语义仍为 Unsupported。失去活帧认证的地址标为 `historical-call-address`，只命中保存地址变化，返回槽变化保持 Unknown。`recordedRegionVersion` 只是原 CALL 账字段，不证明 OS 映射代次。缺字节、缺前序、原来源绑定失败及资源失败保持原失败/Unknown，不返回截断成功。端点相等可令 `savedAddressContentChanged=false`，它不证明中途未写、未写后恢复；变化也不证明实际写指令、写者或恶意，不填充或提升 `slotWrites`、原 lifetime 及下一 Into 资格。

离线入口仍是 `analyze execution read --project PATH --sample UUID --ordinal N --current-stack-rules --json`，以及 `analyze execution history --project PATH --sample UUID --after N --limit N --current-stack-rules --json`。它们在原同次 strict 前序扫描中从空的原 CALL 账重放；`stackReplay.currentBehaviorAnalysis` 走上述正式分类器和共享表达式规则。原 `native.behaviorAnalysis` 保留采集时正文与规则来源。分页仅限制返回记录数，不裁槽数或跳过认证前序。

旧无修订档继续按修订 1 校验，原显式修订 2 继续原解释；新正文不能删除/降级 marker 冒充旧正文。旧档如果实际保存了可严格重放的 `slotObservation`，显式当前规则读取可输出独立新分析；没有该观察就不补造字节。`ruleEvaluation` 继续保存原规则字节 SHA、加载错误和预算状态；即使规则文件失败，内置事实分级也保留已核验内容差异。

此功能使用原生栈行为规则链，不属于 API/ETW 的 `rule-history` 或 `session.findings`。它不启动采集，不改变历史来源窗口或控制授权，也不迁移 GUI。


### 映像写后 follow 保留原写关注

已成功安装的映像页写 watcher 在原写完成后执行 `follow-image`，继续保留原来范围的撤写保护及同伴线程目录，并在原监控线程范围内叠加精确入口 DR0。`retainedImageWriteWatch` 保存原范围的 address、bytes、allocationBase、regionBase、regionBytes 与 regionProtection；当前精确入口地址不覆盖这份范围。原 WRITECOPY 拒绝、保护与 COW 语义继续适用。

后续同范围写保存独立的写前、写后或完成未证记录；同值写也保留。精确入口保存该次 Held 事件中的 fresh-read，包括实际变化、短读和失败返回的前缀。follow 时的历史字节仅作对照，不要求后续内容与其相等。原写 → 原 follow 票据 → 后续观察的控制来源可以关联；这不证明同一个 OS 映射实例、CPU 实际取指字节或恶意行为。

`native-image-write-continuity-v1` 使用原 raw-native 串行归档与异常队列精确 ACK，不新增采集通道。观察类型为 follow-installed、write-before、write-completed、write-interrupted、entry-read、application-exception、mapping-invalidated、thread-exited、process-exited、cancelled、recovery-required、retiring、restored、continue-failed。cancelled 表示已受理取消请求，实际恢复状态由独立责任字段与 restored／recovery-required 记录表达；write-interrupted 不补造写后内容。API 来源的失效 anchor 是原 owner 最后已见事件，不能当作 API 发生时刻。

新记录沿原 `native-execution read` 历史入口读取；`imageWriteContinuity` 投影保留每份原文和原段坐标／SHA，以及原写来源关联是否成立。缺原写、冲突或未知来源不会抹去后续实际字节观察。旧档缺这类事实时不补造连续性。

刷盘、严格回读或 ACK 失败时，原队列项和归档事务保持待处理；显式重试沿用原成功坐标，不能重复推进段序号。恢复、取消和退休不清除未 ACK 事实；后续控制票据必须包含当前完整 `retainedImageWriteWatch`，不能用旧令牌缺字段授权混合绑定。

### 显式选定栈地址的有限监测

`analyze breakpoint session` 新增 `--stack-watch-id`、`--stack-watch-expected`、`--stack-watch-lease-ms`、`--stack-watch-rsp-min`、`--stack-watch-rsp-max`，以及可选成对的 `--stack-watch-object-base`／`--stack-watch-object-bytes`；须结合已有强进程／线程创建身份、`--address`、`--watch-write-bytes` 和 `--project` 显式登记。会话通过 `control.stack-watch.query`／`save`／`end` 查询、保存或按原 leaseId 结束，REPL 对应 `stack-watch-status`／`stack-watch-save`／`stack-watch-end LEASE_UUID`。

范围仅为事前声明的 1／2／4／8 字节栈地址及有限观察租约。普通 Continue 保留物理关注，真实写后读取与 expected 比较形成三值约束；对象语义寿命、实际写指令范围、其它线程覆盖和真实溢出保持 Unknown。历史沿正式 `analyze execution read/history` 读取 `native-selected-stack-watch-v1`，不从旧档补造声明或授予控制权。完整参数、JSONL、清退和证据边界见 CLI 显式选定栈地址有限监测补充。

### 选定栈监测的恢复与精确 ACK 回执

原 `control.stack-watch.query/save/end` 与 `controller.shutdown` 返回新增 `selectedStackEvidence`、`pendingSelectedStackEvidence` 和证据归档状态；正式历史新增 `native-selected-stack-evidence-v1`，区分原恢复操作、精确 ACK 与后续清退完成事实。实际恢复前值、提交值、可选回读、同伴自有暂停责任和 ACK 原档坐标分别保真；缺失回读保持 Unknown，退役档的历史 `recoveryPending` 不回写。字段、JSONL 路径及覆盖边界见 选定栈监测恢复与精确 ACK 回执补充。本增量尚未完成构建与运行验证，原正常生命周期通过不代表新增回执已通过。

### 内核线程v3只观察采集与严格读回

新增 `analyze thread-notify capture/read` 入口。capture 仅借用原已运行的 v3 来源，不启动或停止服务、monitor，不接入 Handoff，也不授予目的执行资格；read 对正式 `raw-thread-notify` 档案执行独立严格读回。详细命令、输出路径与覆盖边界见 内核线程v3只观察CLI补充。当前仅源码交付，尚待构建与运行验证。


## 提前接管目标的新线程执行边界（源码差额，待构建运行）

`native-debug-thread-entry-v2` 携带实际已建立调试关系回执；只有精确附加完成事件实际 Continue 成功后才有资格。附加补发 CREATE、v3 来源通知及通用 Armed 不授予新线程出生屏障。v1 仍可读取，不补 live 资格；独立执行尝试及指令完成仍须各自证据。详情见 提前接管线程边界补充。本次仅源码释放，尚待构建与运行；没有新增正式命令或 help 变化。


## CREATE 实际 Continue 后置证据（源码差额，待验证）

新增 `native-debug-thread-continue-v1` 保存 CREATE 实际 Continue 的后置证据，引用原 v2 来源及原 owner 强对象、事件和 group-stop；原 v2 档不回改，旧档缺项保持 Unknown。事实失败与原恢复债分别保留，独立执行仍须自身证据。命令不变，本次仅源码释放，尚待构建与运行验证。详情见 CREATE Continue 回执补充。


## 映像 NX 载荷范围选择修因（待验证）

映像 NX 提取按本次命中的原目录项及其修订选择范围；目录追加后，旧命中仍取旧修订，不借用最新目录。原单点 DR 和私有映射范围不扩大，driver 缺失仍保留 partial。详情见 提前接管边界 partial 原因与范围修因。本次仅源码释放，尚待范围纯值差额及 CLI 增量验证；不重采现场，没有新增正式命令或 help 变化。


## 直接附加的异常前序与线程观察接续（待构建运行）

显式 Process 无地址附加沿原强线程成功 Continue 回执关联后续异常前序；auto-transfer 对已认证、已归档普通跨进程线程操作的成功返回，按双强目标接续原线程观察。附加后观察不证明附加前执行或栈破坏。详情见 直接附加异常前序 与 迁移附加观察接续。本批仅源码冻结，NOT_BUILT / NOT_RUN；没有新增正式命令或 help 变化。


## 普通 Process 附加的初始映像完整性扫描（待合批验证）

普通 Process 附加默认在原根身份核验后、Agent 配置发布前进行一次初始扫描；与独立 `image-scan-live` 复用同一主体，覆盖已加载映像及可执行分配，沿原 mapper、raw-memory 与文件参考保存结果。扫描为非原子、非持续观察，不证明精确写者或扫描间隙中的变化。完整报告由 CLI 输出，历史通过 `imageIntegrity-index` 字段定位，避免把整幅报告塞入单条索引记录。详情见 直接附加映像完整性补充。本次合批尚无构建或现场结论。

附加后的默认映像快照、变化历史及 analyze memory image-follow 用法见 CLI-process-image-follow-append.md。

## 既有线程停止／恢复追踪后的普通返回观察（源码差额，待构建运行）

`--auto-transfer` 对已认证并正式归档的跨进程 APC、Context、Resume 等成功返回，仍沿原双强目标线程观察链推进。若该线程先前成功的 API 观察已因停止追踪正常撤权、责任全部清退，而同一兼容共享原生 owner 仍活动，恢复追踪后的新原包坐标可建立新的观察 job；旧坐标保持幂等，旧 job 和原首错不改写。失败 job、清退未结、线程退出、owner 已清退／替换及不兼容线程绑定均不自动重试或扩围。来源与目的线程均按原包时间核停止区间，停止／恢复前的旧尾包不能趁范围重开补授资格。新 job 重新核双强对象、Agent 范围 Applied 与 owner Ready，只从新的授权时刻观察；不补录停止期间或附加前执行，不证明 APC 投递、Context 应用、目的取指或执行前屏障。详细接线见 已有线程迁移观察覆盖闭包。本批 NOT_AST / NOT_BUILD / NOT_RUN；暂无新现场结论。

## 短寿命来源返回的目的观察接续

`analyze api-evidence attach --auto-transfer` 接受原 Hook 的成功跨进程线程创建、APC、Context 或 Resume 返回时，若原包具备完整且稳定的目标进程／线程双创建身份，根来源和递归来源都会在原采集 worker 上立即提交当前 API 批次。仍须原 writer 刷盘、逐字节严格回读及发布检查点，之后才按真实包坐标排入原目的线程观察 job。该提交边界避免已接收返回继续滞留普通 1000ms／256包批次，直到来源先退出、来源认证关闭才错过目的观察入队。

此处不重开已退休来源、不回填来源会话或身份，不改变前置筛选、原调用前事务、当前追踪意图及原包时刻的停止／恢复历史。目标仍重新核双强对象，等待 Agent 范围 Applied 和原生 owner Ready；来源自然结束不等于目标观察结束。精确入口已有前置执行监测的，继续走原独立 native 事件与执行关联；没有可读 IP 的返回只建立观察，不证明 APC 已投递、Context 已执行、首次执行或执行前屏障。归档失败、取消、清退及晚于退休才收到的尾包保留原处理，不因新检查点恢复准入。该行为增加这些成功返回的同步封批次数，不承诺实时延迟或覆盖 direct syscall／绕 Hook 调用。详细边界及必要安全消费者见 迁移目的观察接续。本批仅源码，尚未构建或运行。

普通PID附加的异常分析当前输出 `stackBehavior.exceptionContext.revision="3"`，从同一次原异常的 SP、TEB `StackLimit/StackBase` 和已观察 `AllocationBase` 联合给出 `spWithinAllocationEnvelope`、`spBelowStackLimit`、`guardWithinAllocationEnvelope` 与 `stackBoundaryAssessment`。`analyze execution history` 的 `native.stackBehavior.exceptionContext` 与 `analyze execution read` 的 `document.stackBehavior.exceptionContext` 保留同一正文，规则命中位于对应 `stackBehavior.ruleEvaluation`。SP离开 `[AllocationBase, StackBase)`、包络内 guard、`STATUS_STACK_OVERFLOW` 且 SP 低于 StackLimit 分别作为独立诊断；包络内 guard 不解释成栈耗尽或已确认正常增长，SP留在包络内也不认证安全。修订3中，非零 `contextError` 所伴随的IP/SP仅保留原异常中的地址原文与错误码，不作为可用寄存器参与诊断或规则，派生寄存器状态为 `readFailed`。TIB完整读回后的base/limit在后续allocation查询失败时仍保留，可判断提交范围故障关系及SP是否低于StackLimit；分配包络关系保持Unknown。TIB本身读取失败或字段缺失则不补范围，已知零值与未采值分别保留；包络关系不证明整个保留区连续、对象边界、写者、返回地址完整性或恶意。旧修订1、2与无扩展原档保持原有字段及解释，不按新修订重写。CLI无需新增参数、目标地址、源码插桩、重编或重启目标。

异常回溯新增 stack.unwind.step 末步回执，保留本事件输入／输出PC-SP、展开BOOL结果、返回地址及失败阶段；只有成功展开、无回调错误、可信帧有效且平坦返回地址明确为零才按自然终止处理。旧档与旧Partial不据此升级，WOW64仍unsupported。

## 短寿命来源：已接收返回与尚未送达返回的边界

`analyze api-evidence attach --auto-transfer` 的立即封批只消费原可信管道已接收、通过原当前及历史范围检查的成功返回。原应用 API 返回成功、Hook 已将事件放入异步发送队列、控制器正式接收并归档是不同事实；来源退出前未送达或未通过准入的返回，不能根据外部 caller 输出、已知目的 PID／TID 或当前目标状态补造原包、检查点或观察 job。来源退休后新到的返回仍不重开准入。

自动接续开启时，成功线程创建／APC／Context／Resume 的稳定跨进程双强目标返回，在原最终包入队后、返回应用之前服务既有唯一 Agent sender：复用原队列 drain，协作预算200ms，不另建 writer、发送线程、管道或远端 ACK。加载器通知期间或无法查询该上下文时不等待；入队拒绝、超时或排空期间已观察发送丢失也不充送达成功，原 `TransferReturnDeliveryIncomplete` 内部通知被控制器收到后进入原 capture errors并保持partial，不虚增精确丢包数。原 API 返回、调用耗时及 Win32／WSA 错误保持。同步系统调用本身仍须返回，200ms为原drain协作预算，不声明硬实时上限。

根强进程自然退出后，控制器在撤销来源资格之前，先沿原已连接 reader 的原session及历史scope消费尾包；只用原观察期限和既有清退预算，不等待新连接、不重开PID、不保活来源。此接点处理源端worker可能来不及执行退出排空、控制端有限读包后可能将尾包留到撤权后再读的源码窗口；不据此倒推某次旧档缺包的唯一原因。退出排空不伪造HooksRemoved；来源正式退休后的新包仍不重开准入。强制终止、加载器上下文跳过、有界排空失败及管道错误仍可能缺返回，未收到诊断也不能据0已报告丢包推出无丢失。

已在来源退休前通过原来源会话和双强身份检查、经原 writer 严格读回并入队的目的责任，继续由既有 Handoff／ExplicitTargets 和原 capture worker 推进；来源自然退出本身不撤销该责任。控制仍受原 session、原包时刻的历史 scope、当前停止／撤权意图、取消和恢复账约束，直到原期限、责任自然结清或明确取消。没有可读 IP 的普通返回仍只证明观察来源；Agent／owner Ready 不证明目的取指、首次执行或同步屏障。异步源端在退出前未送达的窗口仍属于覆盖限制，不能以这项封批修复宣称已经闭合。

### Resume 返回发送顺序与原档诊断

原唯一 Agent sender 先处理业务 FIFO，coverage 每发完一包检查业务并让位。成功双强跨进程返回的200ms协作预算只等待该原包的实际完整管道写入水位，不再要求整份coverage修订也发送完；原API结果、耗时、Win32／WSA错误、loader通知不等待及原准入门保持。一个已在途的coverage写入仍须完成；该预算不保证调度、强制退出、Hook旁路或管道故障下必有返回。缺原业务包不能由清退、caller成功、计数或空档strict成功替代。

`analyze api-evidence replay --project PATH --sample UUID --coverage 1 --packet 1 --limit 100 --json` 沿原独立coverage档核完整SHA／检查点链。除CoverageBegin／Item／End外，新Agent会保存原Internal包 `ResumeProducerState`，`producerState` 解码其ARPS1累计计数：实际入口、TLS不可用、内部旁路、重入、观察、类别关闭、停止／暂停／scope拒绝、构包、格式不符、可靠返回等待资格、入队／拒绝、完整写入／失败、未确认等待。两种API分别报告；计数独立采样，不能当成某个caller的OS调用、精确loss或完整快照，缺包／旧快照／零计数均不能证明最后一次调用已被观察或送达。它复用原1000字节协议、唯一sender和writer，不建立新队列、采集器或远端ACK。

普通API的同次strict终档在 `captureIntegrity.captureStatus.processes[].resumeReceiver` 保留原reader实际收到、核验回调返回及接收端preFilter计数；`captureIntegrity.resumeRootAdmission` 分别保留两种Resume在原根Handoff范围拒绝及业务writer前preFilter拒绝计数。回调返回不等于范围接受或正式提交；已归档AATR1原包／EvidenceRef仍是业务证据。新计数为可选字段，旧档继续按原契约读取，缺项保持未知。若source在业务写入或最新诊断写入前退出，R3原管道不能恢复未发送内容；不通过保活、延窗、重采或放宽认证补足该边界。

### API 采集同步边界耗时

为区分实际产包后的活采延迟，`analyze api-evidence attach` 的 `lifecycle.workerTiming` 和正式终档strict读回的 `captureIntegrity.workerTiming` 提供八个固定边界的实际调用次数、累计耗时和最大单次耗时：`control-poll`、`scope-publication`、`pipe-dispatch`、`resident-poll`，以及其中同步调用的 `coverage-archive`、`stack-symbols`、`api-archive`、`api-derived`。`pipe-dispatch` 包含包核验回调，`api-derived` 包含文件整理、候选和规则求值；这些边界存在嵌套，不能相加当CPU时间。耗时使用单调时钟；最大调用的 `maxBegin100ns`／`maxEnd100ns` 为当时FILETIME，仅用于对照延迟窗口，不证明具体caller、管道写入时刻、事件因果或丢包。

数据复用原controller、writer和终档，不新增采集来源、线程、队列或参数。未调用边界的起止值为null；旧档无此字段时保持null，不补零。终档耗时快照不包含该终档自身后续写入／派生，最终CLI生命周期回执可能再包含这些完成的调用。新终档由原strict验证固定字段、计数及耗时一致性；读回成功不代替真实AATR1、目的Ready或迁移及时性验收。取消／停止后归档的原包继续保留，但不因此重新取得目的观察准入资格。

### 映像扫描期间继续服务API管道

活采的后续映像扫描在无归档事务的安全边界交还共享内存游标，再由同一个capture worker推进原控制、线程范围发布和已认证管道收包；完成后借回最新游标。地址枚举按10ms间隔让出，原分配与比较边界继续让出。不递归启动resident扫描，不新增线程、队列、来源、命令或参数；根capture结束后不保存该服务回调、不重开根reader。原取消、期限、来源有效性、session、双强身份、scope、停止准入及严格归档规则不变。此修复针对长扫描中只推进控制而不读业务管道造成的延迟；单次读取及归档事务仍须完整结束，不保证硬实时或首次目的执行前屏障。业务是否及时建立目的观察仍以同次AATR1正式归档、目的owner／Agent Ready及退出撤权验证。

## WOW64原停点异常回溯（源码能力补充）

普通`analyze api-evidence attach`既有异常观察入口不新增参数。仅在原DEBUG_EVENT尚未Continue时，复用已持有的原进程／强线程句柄、冻结的`WOW64_CONTEXT`和目标FS／NT_TIB32提交栈范围展开。`Wow64SetThreadContext`等API请求中的上下文不是异常现场来源。

I386可信caller仅接纳目标已映射PE32中覆盖当前PC、明确为`FRAME_NONFPO`且无SEH、PC已越过序言的FPO项。逐步精确读取原EBP处的保存EBP／返回地址两个DWORD；DbgHelp使用I386和独立WOW64上下文副本，栈回调限定当前帧记录及其四个参数槽。成功输出必须与该记录一致，非零caller还须位于目标PE32的实际可执行页，SP严格递增且保持在原栈分配／范围内。没有逐槽搜索返回地址、宿主CONTEXT代用或Continue后的补采。

与AMD64共用256帧、256KiB累计请求和50ms协作检查预算及唯一DbgHelp锁。单次同步Windows／DbgHelp调用必须返回后才能完成取消，不承诺50ms硬上限。读取失败、缺失／坏元数据、预算／取消和BOOL失败保存已有可信前缀及实际诊断；BOOL失败不因LastError缺失变成自然结束。

`execution read`的`stack.unwind.wow64Frames`和`execution history`的`stackBehavior.unwind.wow64Frames`保存每条接纳边的`functionStart/functionBytes/prologBytes/frameAddress/savedFrame/returnAddress`。元数据范围与原EBP记录、caller PC／SP和真实末次`step`由正式strict核对。完整限定终止需要成功平坦DbgHelp输出和该帧精确读取的零返回值；零EBP、缺元数据或进程退出不是终止证明。Continuation保持原冻结正文。

没有映射FPO资料的常见PE32、优化FPO、特殊／SEH帧、无法核对的序言／输出及JIT／私有代码不承诺完整展开；已采前缀和现有Unknown保留。旧18键I386首帧档不补新字段、不提升结论。成功回溯仅描述本事件所用的展开来源，不认证返回地址完整、栈未破坏、异常恢复或三核心整体完成。

本补充为独立UTF-8源，供主协调按原文档编码追加；本次未改写`CLI使用文档.md`。

## Wow64SetThreadContext 真实返回与目的观察

`api detail`、`archive inspect ... graph`及采样事件的原包文档复用AACT1字段解释。`apiContext`新增`callerArchitecture`与`wow64Request`：专用x64 Agent记录的`Wow64SetThreadContext`为caller `"64"`、context `"32"`、`wow64Request=true`。普通原生AACT1保持原编码，其caller与context同宽。三个字段描述请求来源及结构位宽，不表示上下文已生效。

专用Hook在原输入线程句柄上复用现有强身份采集，保存来源进程创建代次、目标进程及线程创建代次，并在原BOOL返回后复核稳定性。读取使用`WOW64_CONTEXT`自身布局：flags可读则保留；只有包含`WOW64_CONTEXT_CONTROL`且Eip／Esp均安全读成时才发布32位请求寄存器。输入指针和句柄仍保留64位caller原位模式，不按目标位宽截断。读取失败或缺CONTROL时`requestedIp`／`requestedSp`为null。

原BOOL的任意合法32位非零值均按成功解释，零值保持失败，成功值与非零独立状态矛盾时不准入。名称登记或摘要不提供成功与身份。新WOW64请求位与API名必须一致，context位宽、DWORD寄存器及CONTROL声明也须通过codec；原包的固定1000字节包布局和AACT1的15字段顺序不变。旧读侧不能识别新有效位时拒绝类型解释，不应把它当成原生AMD64请求。

同次真实返回经正式writer检查点提交及严格读回后，成功、稳定、强身份齐全的跨进程调用可进入既有目的线程观察。观察不要求CONTROL或IP，按原session认证、历史与当前scope、停止意图、同事务去重、强对象Ready及退出撤权处理。该API观察job使用既有WOW64“只观察”准入；非零执行站点与其它执行请求仍遵守原AMD64门槛。

`requestOutcome=accepted`只说明原API接受请求。`contextApplied`／`execution`继续为null；不会申请执行交接或把32位请求拼为AMD64现场。源端Hook绕过、身份查询权限不足和字段读取失败均保留真实缺项，不由当前PID／TID查询或摘要补认历史。

本批仅完成源码。生成、编译、离线归档差额和live结果须分别记录；本说明不增加任何live通过结论。原普通Resume有限PASS、短source的NOT_VALIDATED和旧FAIL保持。CLI三核心验收先于GUI的顺序不变。

# image-follow：已观察写返回的后续映像采样

本改动接续已有显式整进程附加的 image-follow，不新增 CLI 参数、采集器或目标。原 CLI `analyze memory image-follow` 仍离线读取原轮次；原 `analyze memory read` / `export` 仍使用实际 raw-memory ordinal。

## 来源与实际接线

仅接受原强类型 `WriteProcessMemory` / `NtWriteVirtualMemory` 返回。必须具备已核源创建代次、稳定的强目标身份、实际成功完成长度、有效非空范围及原会话。部分成功只使用实际完成范围，不用请求长度补齐。既有 MW1 同次返回后查询必须实际观察到非空的 committed MEM_IMAGE 前缀及 allocationBase；查询失败且无前缀、缺 MW1、未知长度、普通摘要或其它映射类型均不触发。

原 Cooperative worker 对合格返回立即封原 API 批次。仅在 CommitApiCheckpoint 成功后，使用原 packet、原 EvidenceRef、原检查点 SHA 和该 worker 的历史 scope 快照交给 ProcessImageFollowScan。源线程与根目标进程均须在原包 header UTC 的原授权窗口内。原采样环境 machineId / bootId 缺失时不建立写后采样关联。原 sourceEpoch、session、实际 raw/source 序号保持，不按接收时刻重造。

CooperativeApiCapture.cpp 属于协调所有者；精确整合增量在 `tools/behavior_analysis_validation/native_image_follow_scan_closure/next/observed-write-integration.patch`，本作者不直接覆盖该源文件或 service。ApiTransferEvidence / Handoff 迁移区域未写。

## 调度与归档

待采观察可以提前原 1000ms 的普通轮次间隔。仍先完成整份 Inventory；仅当前 Inventory 同址仍含 image 的完整 allocation 进入优先通道。优先通道与原 baseline/discovery 通道交错，不改变普通通道的轮转游标，不缩为单页。

Inventory 完成后及无事务的分配边界可吸收新提交观察。`admittedAfterOrder` 保存提示进入未采后缀的位置，strict 按相同位置重建顺序。已采分配随后收到的新写返回留待下一轮，不能引用先前快照充作写后采样。完整分配采集、文件参考、归档及 strict 事务仍不可抢占；期限不足按原逻辑保留 deferred / Partial，不延长采集窗。

轮次新增 `observedWritePriority`，每项保留 allocationBase、完整观察列表、`currentInventoryImage` 与 `admittedAfterOrder`。每条观察含原 EvidenceRef、API 检查点 SHA、采样环境、历史 scope、强源/目标身份、session、原 header UTC / enterQpc / returnQpc、请求与实际完成范围，以及 MW1 已观察前缀和查询状态。行上的同名布尔字段只标记实际优先调度，不代替原证据。索引原流按 `process-image-follow-write-v1` 逐观察写入，header 以 `observedWritePriorityFormat=per-observation-record-v1` 声明格式，footer 核实际观察行数；strict 还原同一完整列表，避免把全部观察塞进一个 header 记录。

只有轮次索引真实提交并严格回读后才消费队列前缀；deferred 保留原观察，边界期间新增的队列尾保留。完整 Inventory 已不含当前 image 时，原观察以 `currentInventoryImage=false` 存档，整体保持 Partial，不能宣称完成写后采样。未处理队列进入最终 `pendingObservedWriteAllocations`，使结果保持不完整。

image-follow 单轮 strict 与历史 strict 连续核验原 API 检查点并从真实 raw 位置解码原包，重新构造观察并逐字段匹配；当前目标状态不参与离线认证。存在快照时，还核对同 machineId/bootId 的强目标及其采样 beginQpc 不早于原 returnQpc。旧轮次没有新字段时维持原义。

## 能力边界与本批状态

当前只接已有 image-follow 根进程，跨源写入必须指向同一强根对象；不给迁移目的进程另造映像会话。MW1 是同次返回后的查询，Inventory 是后续查询，两者均不能认证写入时的映射。只查询到前缀时，未知尾部不扩张为其它映像 allocation。

这条链表示“已观察成功写返回 → 原查询到 image 的分配提示 → 后续采样”，不证明映射/内容持续性、全部写者因果、瞬时改回、CPU fetch、实际执行、恶意性或执行前屏障。不变快照仍不能用作踩踏正控。

当前 SOURCE_ONLY：未 AST、构建、运行、采集或创建新样本。既有 CF9B 的完整 Inventory、15 次重访、共同页两次 export/逐字节比较，以及 A53D 索引拒读后纠正读取结果直接沿用，不重跑。后续先由统一构建安排本批新增 `BehaviorAnalysisOfflineDeltaFull.exe --image-write-priority-only` 纯值差额；真实正例只能复用既有获准无害来源，未观察到合格写返回时明确 NOT_VALIDATED，不另造映像写入或绕过保护。

# image-follow：跨 deferred 轮次的真实内容比较

## 生产缺口与实现

原调度会保留已经实际采样的 baseline：例如第1轮采到 allocation A，第2轮完整 Inventory 仍含 A，但因期限不足将 A 标为 deferred，第3轮再真实采到 A。原 `CompareProcessImageFollowRounds` 只读取第2轮 A 行的 memoryOrdinal；该行没有快照，因而固定输出 `snapshot-unavailable`。即使第1轮与第3轮已有可核验字节，真实变化也没有进入内容差异检测。

本改动在原比较器接入已经保留的实际快照，不修改 baseline/discovery 调度，也不引入新的采集机制。新 scanner 声明 `contentComparisonSource=sampled-baseline-after-deferred-v1`；仅当上一轮 A 确实 deferred 且无快照、本轮 A 有实际快照时，比较器使用本轮 `revisitOf` 指向的较早已采样baseline。该引用还必须与上一轮保存的 `revisitOf` 完全一致。

真实来源仍是 `CaptureSelectedMemory` 使用原准入强对象完成的只读采样、正式 `WriteSelectedMemorySnapshot` 与 `ReadMemorySnapshot`。两份实际快照按同sample、强目标、原ordinal、SHA、范围回读，并核先后QPC和相同频率。有效Partial快照缺少有序时钟时，保留坐标并输出 `snapshot-unavailable` 及 `retained-read-windows-unordered-or-unavailable`，不把缺来源冒作归档损坏或补成可比较。新分支检查原页的 mappingBefore / mappingAfter；可观察的映射属性不同仍归为原有 `same-address-mapping-change-clue`，不将同址视为映像实例。缺快照、失败页、范围变化、原档错误与取消沿原失败/Partial路径收口。

实际字节比较继续复用 `ComparePassiveImageBytes`。输出 `before` 是真实使用的较早memory坐标，`after` 是本轮坐标；`precedingInventory` 保留相邻deferred行的坐标，`baselineSource=retained-sampled-revisit` 与 `interveningContentObserved=false` 明确该间隔未采。没有将deferred行变成字节或补齐未知内容。

现场Publish在比较前复用原跨轮schedule状态核验，离线history从原轮次链重建同一schedule，验证baseline未被缺席Inventory删除后重新冒用；原reader继续核后向ordinal、源SHA和强对象。新标记只接受已支持的值且必须具备allocationSchedule。旧档没有新标记，仍按原相邻轮比较，原现场classificationCounts及Partial不会因新代码回放而改义。

## 原调用方与CLI

原 `ProcessImageFollowScan::Publish` 和 `ReadProcessImageFollowHistory` 调用同一修复后的比较器；无Cooperative、Owner、Handoff、Agent或共享工程改动，无新源码需登记。CLI命令及参数保持：

```text
KswordCLI.exe analyze memory image-follow --project PATH --sample UUID [--round N] --json
```

内置help追加新轮次比较语义。主CLI混合编码大文档不直接修改；本文件为可由协调统一追加的独立UTF8说明源。CLI help沿其既有英文机制，不经过主程序Qt语言包；没有主程序用户文本或语言包变动。

## 真实验收条件与边界

本批仅源码，未AST、构建、测试、运行或创建运行目录；未新增fixture、runner或样本。17/0及旧重访、两页导出、索引恢复原结果直接采用，不重读或复测。

后续统一构建后，由原作者在下一次已经获准的正常只读采集中复用自然产生的证据：同一强allocation在至少三轮中有“已采样 → deferred且引用保留 → 再实际采样”，新轮次标记、真实两坐标和原字节比较一致。只核自然满足条件的来源，不主动耗尽期限、改样本、延长窗口或为凑正例重采。若自然未出现该条件，本分支真实验证标NOT_VALIDATED。

自然两份内容相同只证明这条真实读侧恢复路径，不证明映像变化或踩踏。只有获准安全来源自然留下实际差异，才可报告 observed-content-difference；缺少安全真实变化正例时，该正例仍未验证。已暂停的映像再写、.data再写、COW、改保护和远程载荷路径不恢复。

这项修复补齐“已采内容经deferred后仍参与后续实际变化检测”。它不建立入口事件，不把轮询差异转换成写者身份、写时映射、映射/内容持续性、瞬时改回、CPU fetch或执行前屏障。入口关联仍必须使用原native事件及其真实entry read，缺该来源时保持未证。

## English capability note

New image-follow rounds can compare a real sampled revisit against the retained sampled baseline when the immediately preceding inventory row was deferred and had no snapshot. The retained coordinate must match the preceding row's saved revisit reference. Both original snapshots are strictly read, bound to the same strong target, and ordered by their original sampling clocks. Observable mapping-layout differences keep the existing mapping-change classification.

The result retains the actual before/after coordinates and the intervening inventory coordinate. Deferred passes never contribute bytes. Legacy rounds retain their original adjacent-round semantics. This change adds no collector, target write, timer, entry event or CPU-fetch claim. Live validation requires the pattern to arise naturally in an already authorized safe read-only capture; an unchanged page cannot serve as a positive image-change or stomping result.

# 普通API返回在正常detach后重新准入观察

以下为主CLI文档的UTF8追加源；主文档沿原编码接入。本批没有增加产品命令或参数。

`analyze api-evidence attach --auto-transfer`原有`--transfer-control PATH`支持对同一
PID＋创建FILETIME提交`StopTracking`、`ResumeTracking`。恢复追踪意图本身不会重新附加目标。
当先前成功的普通API观察已完成撤权与正常detach、原目标进程和线程对象仍存活、没有恢复
故障或待清退责任时，恢复之后的**新成功强身份原返回**可以重新走既有目的观察准入。

来源仍是Agent实际采集并由原writer提交、严格回读后的线程创建/APC/context/resume原包。
新原包须通过原来源会话、当前和历史scope/stop门，并重新核验同一目标进程/线程创建代次。
正常detach的原生owner必须有明确Detached回执；进程退出、失败清退、未知清退及尚未结清
责任均不满足条件。原API returnQpc还须晚于worker实际接纳恢复意图的同机QPC，不能以队列
延迟、稍后接收或稍后归档将旧返回重新解释成新来源。缺少原返回计时不允许此重开分支。

新job仍等待Agent Ready、精确线程范围应用ACK及新原生owner Ready。相同正式source/raw
坐标保持幂等，不复活旧job；旧job和旧owner历史保持原身份。再次停止/恢复也保留每一代的
正常detach回执，不把旧成功历史永久当作目标占用。既有兼容共享owner仍存活的观察分支保留。

实时`transferHandoff.apiThreadTargets`以及原终段的同字段分别保留旧、新job的正式来源
坐标和owner身份；`retiredTargets`保留已重开的旧owner最终回执。通过原
`analyze api-evidence replay --packet 1 --json`按source/raw坐标核原包，或在read-only项目
使用`archive inspect SAMPLE raw ORDINAL graph LIMIT AFTER EXPECTED_SHA256`核终档生命周期。
清退、Agent/owner Ready和产品partial状态分别检查，普通API成功或恢复追踪不能代替它们。

此能力从新的实际授权时刻开始观察，不恢复停止期间记录、不保证第一次目的执行，
也不赋予预执行屏障、上下文已生效、APC已投递或指令已完成等结论。

# 映像真实内容到入口：原入口RPM映射观察与时序修复

## 修复的主链接点

原 `AnalyzePassiveImageContent` 使用两次原held-event的MEM_IMAGE快照比较前后字节，再核同owner的后续native入口及entry read。复用 `imageEntryRead` 时，它只核binding的moduleBase；入口RPM自身没有持久化映射查询结果。旧binding能定位原站点，不能代替该次读取的实际MEM_IMAGE事实。

原转换映像入口还有实际时序漏检：`AdoptBreakpointHit` 调用 `VerifyBoundSite`，后者可能已经用 `ReadImageEntry` 完成该事件的RPM；之后才给 `record.timing.eventObservedQpc` 取值。消费者要求事件观察不晚于RPM开始，因而该分支会被自身较晚的观察时间拒绝。

本批在原强进程句柄和原held-event内实现两项直接修复，不改变目标内容、保护、控制动作或已登记范围：

1. `ReadImageEntry` 仍只执行原来的一次RPM；可选观察存在时，前后各做一次 `VirtualQueryEx`，冻结实际区域、allocation、state/type、allocationProtection/protection、结果/error及各自QPC窗口。查询失败不代替RPM返回值，也不阻止其原数据/错误保存。
2. `AdoptBreakpointHit` 在调用Verify前冻结本次观察QPC，原PauseRecord使用这一实际值。后续Verify完成的RPM和普通初始映像补读均排在该观察之后。缺QPC仍缺，不拿归档时间补齐。

## 来源、严格归档与产品消费

`NativeImageEntryRead.mappingQueries` 是同一次读取的可选typed值。`NativeImageEntryReadDocument` / `ReadNativeImageEntryReadDocument` 是唯一序列化及strict入口，原execution-v5的imageEntryRead、复用的executionEntryRead.memory、原入口验证失败及continuity档自动沿现有调用携带。复用正文仍需完全相同；原完整owner、强进程/线程、event、group/stop/revision、地址、请求与实际count/bytes仍由原strict核验。

查询失败保真实error与空属性；不可用或逆序时钟保原值，不冒作坏档。实际字段形状、枚举和查询区域包含地址由strict核，只有成功、有序、覆盖实际返回字节、两次均为相同MEM_COMMIT/MEM_IMAGE allocation及属性的查询，才允许映像入口字节资格。相等只表示两个查询端点属性相同，不认证中间映射实例或内容持续性。

`NativeImageEntryMappingGap` 是两条既有映像消费者共用的实际查询资格检查：

- `CompareNativeImageEntryBytes` 保留原write/follow控制来源链与实际before/after/current交集。明确撤权但原控制来源已核对时，保留交集计数，状态为association-invalidated；映射查询缺失、失败、无序、非image、allocation不符、范围不足或属性变化时，比较状态为image-mapping-unqualified，具体entryMappingGap保留。两者都不能成为合格映像字节匹配。
- `AnalyzePassiveImageContent` 保留原前后快照差异和实际入口交集后，再核原入口查询，删除旧moduleBase替代查询的分支。缺查询或查询不符时，observationRelationQualifiedAtEntry=false；不丢实际字节，也不授入口关系。
- 当前 `PassiveImageBehaviorRules` 同样从原entry read核查询，不仅信任传入report的资格布尔值。旧报告没有查询时，当前规则不能沿旧布尔值获得新的合格入口结论。

原 `NativeExecutionFromOwnedStop` 继续只认本次held事件的完整强身份和停止修订；`WriteNativeExecution` 写后flush/strict再推进原坐标。现场原Query和历史的同一association builder使用同一不可变读取，CLI execution read/history自然携带原查询与同一比较结果；image-content使用原完整有序native/内存前链。history不查询目标、不重读入口，不建新writer或分析状态。

原loader的UNLOAD、同址新LOAD、退出、mapping invalidation和冲突仍按原事件边界撤资格。新的读侧查询不重新授权owner、不覆盖原恢复债、不复活已撤来源。晚于历史入口的终档仍保留历史比较并撤未来资格；缺查询的旧档仍可strict读取，但当前映像入口资格不从binding补造。

## 接件及CLI

映像作者已安装消费者、共享entry-read codec、当前规则和CLI help/schema改动；协调已将Owner的h/cpp接点安装到共享源码，精确补丁来源为：

```text
tools/behavior_analysis_validation/native_image_follow_scan_closure/next/entry-read-mapping-integration.patch
```

这是仓库apply_patch格式的源码补丁，现已安装并定点读回；包含typed尾部扩展、原RPM helper查询和观察QPC冻结三部分，不覆盖Owner其它工作。没有Cooperative或Handoff修改，无新生产源文件或工程登记。schema仅扩展原native-image-entry-read-v1可选字段；没有新命令/参数。内置execution read/history/image-content help已同步；本独立UTF8文件供协调统一追加主CLI文档，不改写其混合编码正文。没有主程序Qt用户文本或双语包改动。

## 安全真实验收条件和未支持范围

当前仅源码：NOT_AST / NOT_BUILD / NOT_TEST / NOT_RUN / NOT_GIT；未创建运行目录、目标或配置，正式CLI A3FCE851、Agents AA23BC27/9772D1AB及Offline118B38E1未替换。无fixture、runner、门禁或性能项目新增。已有17项、重访/导出/恢复和上一批两轮结果不复查；retained三轮分支仍NOT_VALIDATED。

全体源码Freeze且Owner补丁安装、统一必要合编后，可以使用既有获准普通映像入口监控来源：原正式 `BehaviorAnalysisNativeStackMemoryExchangeChild.exe` 的scratch-same普通调用及NsmxCall入口，沿原 `analyze breakpoint session --attach-image --module ... --export NsmxCall` 和正常save/shutdown。只核本次新entry receipt的同一强对象/event、原RPM前后真实查询/QPC、原字节及正式read/history，正常归还原owner/强句柄/管道/lease。现有固定first目录不得覆盖，旧adapter不能因本说明自动重跑；具体一次新执行与日志路径由协调在实际【3】安排，不新增runner或重编样本。

这一安全普通调用只能验证“真实入口读取及其映射查询/时序/归档消费”，不作为映像变化正例。完整前后变化→入口匹配仍要求既有获准来源自然留下两次同held上下文的完整image字节、共同环境/有序时钟、原loader前缀及随后同owner的真实入口读取。缺这条安全来源时，真实变化到入口关系仍NOT_VALIDATED；Verify中复用RPM分支若没有安全自然来源也保持未验证。不得为该分支恢复映像写、.data再写、COW、改保护、写后续验或远程载荷，不改名重试。

Follow轮询快照不是held-event快照，本改动不把两者仅凭同址拼成入口链。API成功返回不是写前字节；映射端点相同不是写时映射、持续性、瞬时改回覆盖或CPU fetch证据。入口事件仍仅为execution-enter-attempt；字节匹配不授指令完成、写者归因或恶意结论。

## English capability note

Entry RPM observations now carry the actual VirtualQueryEx results immediately before and after that same read, using the original strong process handle. Image-entry byte qualification requires ordered query/read windows, committed MEM_IMAGE observations for the expected allocation, equal recorded mapping attributes and coverage of the returned prefix. The site binding alone cannot provide these observations. Query failure or missing legacy queries preserves actual byte counts but cannot qualify an image-entry relation.

The event observation QPC is frozen before verification can perform the entry RPM. Existing native serialization, strict replay, current image rules and CLI consumers share the same original observation. Revocation keeps source coordinates and available intersection counts without restoring eligibility. Matching query endpoints or bytes does not establish continuous mapping/content identity, CPU fetch-time bytes, instruction completion or maliciousness. Safe validation can exercise an existing ordinary image call; a real image-change-to-entry positive remains unvalidated without an already authorized natural source.

## 已有调用前事务的原返回与独立native入口

线程创建、APC、Context、Resume的既有调用前事务，只有在原返回经过同一writer提交和严格
回读后，才可发布`originalThreadExecutionEvidence`。`originalThreadApiArchive`保存该原返回的
project/sample、source/epoch/sequence及raw segment/sequence；关联内的`originalApiReturn`
引用同一坐标，`nativeEntryObservation`引用独立严格归档的raw-native段及SHA、原owner会话/代次。
原返回须与实时全文相等；相同操作号的矛盾正文、返回位或会话撤销关联并使capture保留partial。
终批可在清退后补齐已冻结的历史，不重开追踪、不放行停点，也不查询当前映射来替换原事件。

关联同时核对同owner、原映射代次、精确请求地址、目标进程与线程双创建代次；请求中已知
目标线程身份也须与原返回相符。原native观察QPC早于实际API enterQpc，或缺原调用/观察时钟，
均不能进入这条关联。native观察可在API返回前发生，因此不要求observedQpc晚于returnQpc。
回执的`nativeObservationTiming`区分`during-api-call`与`at-or-after-api-return`，是owner的观察
时点关系，不是CPU精确取指顺序或API因果证明。缺IP的普通返回仍只准入后续观察。

原`api-evidence replay --packet 1 --json`可严格读API原坐标；原native历史入口严格核其段及SHA；
read-only `archive inspect ... graph ... EXPECTED_SHA256`的`captureIntegrity.transferHandoff`
保留最终同一关联。离线`analyze execution entry`仍只提供地址/强实例一致性候选，不能
凭离线同址结果替代这条已冻结的生产关联。进入尝试不等于指令完成、首次执行或APC实际投递；
迟于返回的观察附加、未有调用前事务、缺目的IP/独立执行事件及direct syscall仍不提供该结论。


# Resume：实际目标架构与恢复前上下文资格

本补充修复 `ResumeThread` / `NtResumeThread` 恢复前观察路径把 caller 的 `sizeof(void*) * 8` 当作目标上下文执行资格的问题。`contextArchitecture` 仍只表示源 Agent 所用 `CONTEXT` ABI；它不证明目标进程为该架构。本批无新增 CLI 命令或参数。

源端复用现有 `queryProcessMachine(HANDLE, ...)`：优先 `IsWow64Process2`，旧系统沿既有 `IsWow64Process` 与 `GetNativeSystemInfo` 回退。查询只申请 `PROCESS_QUERY_LIMITED_INFORMATION`，同一进程句柄在读取上下文前后核对原目标创建 FILETIME；原输入线程句柄在读取前后核对 PID、TID 和线程创建 FILETIME。只使用原线程句柄现有权限，不重开线程、提升权限或改变目标状态。原 loader、Ready、scope、强身份及执行接管门保持原职责。

实际 machine 必须与所取 `CONTEXT` ABI 匹配才读取并发布 IP。x64 caller 对 I386 / WOW64 目标撤销本次上下文执行资格，不读取其 native RIP 后称作32位 EIP，也不补造 WOW64 上下文。x86 caller 取得的匹配 I386 上下文仍可作为原观察字段，不能进入现有 AMD64 精确执行关联。当前线程的 `GetThreadContext` 不可靠，继续拒绝该 IP。

AATR1 保留原十二字段顺序，追加三项：`targetMachine`、`contextStatus` 和 `contextError`。新有效位 `ApiThreadResumeContextTargetMatched` 只在实际 machine 匹配、原线程上下文读取成功且读取前后强身份均一致时设置。包大小、返回位、调用时钟和原传输通道不变；旧十二字段原包继续严格可读。

原包详情的同一 `apiThreadResume` 文档新增：

| 字段 | 含义 |
| --- | --- |
| `targetMachine` | 实际查询到的 IMAGE_FILE_MACHINE，无查询值时为 null。 |
| `contextTargetMatched` | 本次有效上下文已与实际强目标架构匹配；旧档未记录时为 null。 |
| `contextStatus` | 真实观察结果：`captured`、`strong-identity-unavailable`、`current-thread-context-unreliable`、`process-open-failed`、`process-identity-query-failed`、`target-identity-changed`、`target-architecture-query-failed`、`target-context-architecture-mismatch`、`context-api-unavailable`、`context-read-failed` 或 `thread-identity-query-failed`。旧档为 `not-recorded`。 |
| `contextError` | 对应观察阶段失败的原 Win32 错误码，未发生 API 查询失败时为0，旧档未记录时为 null；与原 Resume 返回状态独立。 |

打开或查询权限不足、目标退出导致查询/上下文读取失败时，记录失败阶段及原错误，`observedIp` 不获得有效位。原 Resume 仍调用一次，保留原 DWORD / NTSTATUS、旧挂起计数及 LastError / WSA 错误；不把观察失败改成原 API 失败。原调用后稳定的完整强身份仍可沿已有成功返回观察路径准入，不授予执行站点或调用前屏障。

实时执行资格与 `analyze execution entry` 共用新核验条件：实际匹配的 AMD64 上下文、完整稳定身份、原调用成功、有效 IP 和 `previousSuspendCount=1`。旧 AATR1 缺目标架构核验时保留原 IP 和返回的展示，但不再作为新的精确执行候选。候选行增加 `resumeTargetMachine` 和 `resumeContextTargetMatched`；调用前事务及独立 native 证据仍是生产完整关联的另外必要条件。

本次仅源码完成并冻结，未构建、AST检查、运行纯值用例或目标。既有 `ApiThreadObservationTests.cpp` 补最少纯值差额：匹配 AMD64、caller64/目标I386拒绝、查询/读取错误不吞原 NT/Win32 返回、匹配I386不进入AMD64执行、矛盾正文拒绝和旧十二字段兼容；原快照fixture仅修其合法输入字段，不要求重跑旧容量场景。随后只需合批必要的双 Agent、CLI 与既有 OfflineDeltaFull 增量，以及受影响的 `--api-thread-observation-only` 纯值入口和两个相关 help；不需要新目标、附加、采集或执行样本。

这是错误资格修复，不是跨进程目的执行正例。三核心整体仍未验收；CLI 达标前不迁移或验收 GUI。本文件为 UTF-8 追加源，主协调可按主 CLI 文档原编码接入，避免重写其既有混合编码正文。


## 普通断点异常的显式 Held 与逐事件处置

本节是 `docs/CLI使用文档.md` 的 UTF-8 追加内容。主文档正文及原字节前缀由协调保留，整合时只追加本节。当前交付为源码，尚未构建、运行纯值差额或实测。

`analyze breakpoint session` 增加无值开关 `--hold-breakpoint-exceptions`。它只作用于本次明确授权的单进程原生会话，与 `--cooperative-pair`、线程限定及选定栈租约互斥。集合 `analyze execution-group session` 的每个站点可配置 `holdBreakpointExceptions:true`，省略或 false 保持旧策略；`observationOnly:true` 站点也接受此可选布尔字段，Start 和 members-append 共用解析入口。配置仅冻结到该成员的原 owner，不增加附加会话或采集器。

原 attach／loader 责任完成、真实进程及同事件强线程身份核验成功后，受跟踪且不属于自有助手的普通 `STATUS_BREAKPOINT` 可形成独立 Held。单目标返回 `stopReason:"breakpoint-exception"`，集合完整票据中新增枚举值为 5，旧 0–4 保持原值。Held 绑定本次真实 DEBUG_EVENT 的 backend/event、stopId、groupId、stateRevision 和原事件强线程；前一个 CREATE 或执行入口票据不能继续这个异常。该事件没有执行 origin、breakpointHit 或推测的线程 start IP，不参加执行／数据写条件或命中联停，也不提供 Step 资格。

自有 attach、中断、初始入口、内部 DR/NX/TF 与恢复责任继续先走原归属路径。不开启此策略时，普通外部断点仍直接按 `DBG_EXCEPTION_NOT_HANDLED` 分派。开启后不能取得强身份或尚未完成原准入的事件不授予 Held 控制资格。该选项不扩大 loader、Ready、scope、helper 认领或权限范围。

单目标 REPL：

```text
continue STOP_ID STATE_REVISION [default|handled|unhandled]
```

JSONL 的 `control.continue` 保留当前 session 和精确 `expected:{stopId,stateRevision}`，`params` 接受旧的空对象，或只含 `exceptionDisposition` 的对象：

```json
{"exceptionDisposition":"handled"}
```

取值仅 `default`、`handled`、`unhandled`；不接受任意 DWORD。缺省与显式 default 相同。普通断点 Held 的 default／unhandled 使用 `DBG_EXCEPTION_NOT_HANDLED`，handled 显式使用 `DBG_CONTINUE`。其它停止类型拒绝非 default 处置；旧请求继续使用原类型自己的缺省策略。

集合 REPL：

```text
continue execution/N all|selected TOKENHEX[,TOKENHEX...] [default|handled|unhandled]
```

集合 JSONL 的 `control.continue` 使用 `params:{scope:"selected",exceptionDisposition:"handled"}`，保留原完整 `expected:{collectionId,stops:[...]}` 或 `expected:{collectionId,sessions:[...]}`。旧的仅 scope 请求兼容。非 default 处置要求所选每个成员都是该原 owner 当前的普通断点 Held；混入运行、CREATE、执行、主动暂停或其它停止会在任一 Continue 前拒绝整批。需要不同处置的成员分别显式提交 selected 操作。

处置选择进入原账本及 CLI 重放签名。同 request ID、原令牌、修订和处置的重复请求只回放原回执，改变处置产生冲突；过期或已滚出窗口的请求不能再次调用系统。集合继续保持逐成员调用，实际调用阶段可能部分失败，各原恢复责任独立保留。

原调试线程在唯一一次 `ContinueDebugEvent` 前预留异常回执节点；返回后先冻结实际 BOOL 和原始 GetLastError，再发布同事件 `native-exception-continuation-v1`。handled 与 unhandled 复用原异常队列、writer、raw-native ordinal、严格回读和精确 ACK。新逐事件控制回执的 `continuation.release` 保存 groupId、stopId、requestId、expectedStateRevision、issuedRevision、有限 exceptionDisposition 和 eventThread，事件及 owner 来自同份外层原事实。`control.release.exceptionDisposition` 回显账本中的选择。

strict 校验实际系统 disposition：`65538` 只允许普通断点及对应 handled release；`2147549185` 保持原未处理语义。旧的未处理回执没有 release 扩展仍可读，不补造旧停止身份。成功要求 error 为 0；失败保留原错误，包括实际为 0 的情况，不伪造错误或成功。失败后原事件债和不确定状态保留，重复请求不会再次调用 Continue。schema 片段为 `schemas/behavior_analysis/native-exception-continuation-v1.schema.json`，只描述 continuation 对象，外层关系及 u64 上界由生产 strict 检查。

关闭、EOF、取消、期限及目标退出仍沿原 owner 的恢复和脱离责任；普通断点缺省交还应用，不隐式吞异常。成功 handled 只证明本次 Continue 被系统接受，不证明应用恢复、指令完成、迁移或其它执行链。业务线程创建 API 强返回、独立 native 入口与此异常处置是不同事件，不能拿断点地址填补原始线程起点。

本批既有离线入口为 `BehaviorAnalysisOfflineDeltaFull.exe --native-exception-context-only PROJECT_PATH RULES_PATH`，扩展原账本／队列／正式归档差额源码。它构造纯值并模拟系统返回，不调用调试 API，不证明真实 Held 或正常 DebugBreakProcess 双路关联。源码 Freeze 后由协调集中决定必要 CLI／Offline 增量、此受影响入口及相关 help；双 Agent 和既有 71/0 不因本批重跑。正常 DebugBreakProcess 验证尚未运行，本批未创建样本或载荷。


## auto-transfer 原会话的普通断点处置

`analyze api-evidence capture`、`attach` 和 `launch` 增加无值开关 `--hold-breakpoint-exceptions`，要求同时使用 `--auto-transfer`。不指定时保持 false；仅启用自动迁移不会自动开启断点停留。选项在原 owner 创建前冻结，传入进程范围观察、执行站点和合法重新准入；线程限定站点保持原线程范围，不开启此策略。

普通 `STATUS_BREAKPOINT` 形成自己的 Held 后，自动跟踪以及全局、成员 Resume 都保留该事件。要继续，复制当前 `transferHandoff.targets[].sessionToken` 的完整票据，向原 `--transfer-control FILE` 写入独立 execution 文档：

```json
{"execution":{"revision":2,"action":"Resume","sessionToken":TOKEN,"exceptionDisposition":"handled"}}
```

`TOKEN` 表示产品当前输出的完整 JSON 对象，不能直接使用示例占位符。修订按 backend 递增。`exceptionDisposition` 只接受字符串 `default`、`handled`、`unhandled`；省略时仍为 default。只有 Resume 接受该字段，BindImage、Step 和 CancelStep 即使指定 default 也拒绝。非 default 必须对应当前普通断点异常，旧 CREATE、执行入口或其它事件票据不能代用。原 worker 在实际 Continue 前再次核验 owner、事件、修订、归档和独立暂停责任。

相同修订、规范化票据、动作和处置重放只返回原请求，不再次入队或执行 Continue；同修订改票据或处置则冲突。`transferControlInput.publishedExecutions` 仅证明发布成功；实际结果查看 `transferHandoff.executionControls` 的 completed/error/stage、exceptionDisposition、sessionToken 和 release。release 保留实际 requestId、issuedRevision、result、win32Error，缺回执时为 null，不补成功。

处置选择沿原 `group.Continue` 执行。异常观察、实际 Continue 返回及原队列 ACK 由同一 writer 归档，保持 strict 读取；它们与业务执行证据是不同事件。`handled` 不表示目标恢复，也不证明线程入口、首次执行或 API 因果。loader、helper、Ready、scope、强身份和原清退规则继续生效。

本批只验证产品接线、请求重放和原离线归档。没有执行新目标、调试中断或受控栈失败样本；跨进程完整真实关联仍须独立生产证据。


## 映像同源有界续扫与有限只读采集

`analyze memory image-scan-live` 新增可选 `--duration-ms N`：N为正uint64，表示包含设置、扫描、比较的整场有限寿命。此模式创建一个新sample，不能与 `--sample` 或 `--allocation-base` 合用；默认不提供该参数时仍执行原单轮扫描。

```text
KswordCLI.exe analyze memory image-scan-live --project PATH --pid PID --creation-filetime N --confirm --duration-ms 25000 --json
KswordCLI.exe analyze memory image-follow --project PATH --sample UUID --round N --json
```

有限采集复用一个实际核验的进程句柄、同一project/sample、冻结的本机machine/boot、原raw-memory游标及file writer，不启用Agent。常驻轮次（含API附加的初轮）采用内部100ms工作间隔，在完整allocation采集/归档/分析事务之间检查，每轮有候选时至少尝试一个、最多32个事务；这里的工作间隔包含当轮inventory。单次inventory、完整allocation、文件参考或比较是同步操作，可以越过工作间隔或整场期限，不截断页或事务来满足时间。比较和索引发布耗时不计入当轮采样间隔；下一轮仍在上一轮发布完成至少1000ms后开始，不追赶补跑。没有公开的轮预算覆盖参数。

`roundBudget`保留maximumAllocations、maximumWorkMs、observedWorkMs、attemptedAllocations、exhausted和resumable。只有正常轮预算耗尽可继续；取消、期限结束、来源终止、查询/采集/写入/strict失败不会重新开启该source或延长期限。`allocationSchedule.pendingAllocations`记录前次严格发布轮的deferred顺序；仍在本次完整inventory内的旧pending先执行，新增和新写优先项排在旧pending之后。完整inventory已不再选中的地址从后续pending和baseline移除，这不证明卸载事件或映射代次。执行中的优先项仅能进入尚未处理的后缀。

本轮未采集的allocation显示captureDeferred和deferredReason，轮预算原因为`round-allocation-budget`；没有新的memoryOrdinal/memorySha256。保留的revisitOf只指向同一source已经正式发布的真实采样。实际重访时，image-follow通过正式strict reader和原字节比较器消费保留baseline，输出baselineSource=retained-sampled-revisit及precedingInventory；deferred本身不表示内容未变。名称/布局相同不证明连续映射、内容版本、写者、入口执行、CPU取指或恶意性。

持续命令每次轮发布后向stderr输出一行`image-scan-live-progress-v1` JSON，imageFollow内的latestRoundBudget、latestSampledAllocations、pendingAllocations和原索引SHA/段号均来自已发布轮；失败的尝试可能只返回停止诊断而没有新增round，须以rounds/lastRoundOrdinal识别新增发布。stdout仍是单个正式终态结果。exit 6/JSON status=partial保留覆盖不完整、预算deferred或中断事实；后续实际比较成功也不抹去旧轮的partial。真实失败使用exit 3，不作为可恢复预算让出。

### SetThreadContext：请求 ABI 与实际目标架构

`SetThreadContext`、`NtSetContextThread` 和 x64 专用 `Wow64SetThreadContext` 的 AACT1 原包分别保留请求 `contextArchitecture`、`callerArchitecture` 和实际查询所得 `targetMachine`。原生 CONTEXT 的 32／64 位仅表示输入结构 ABI，不能证明目标进程架构；64 位 Windows 上对 WOW64 目标提交 native CONTEXT 也不能获得已核验 AMD64 的执行资格。

生产观察沿原线程句柄和已有强线程／进程创建身份，使用 `PROCESS_QUERY_LIMITED_INFORMATION` 查询句柄及项目现有 `queryProcessMachine`（`IsWow64Process2`／原兼容回退）读取实际 machine。查询前后核对该进程句柄的 PID／创建时间及原线程句柄的 PID／TID／创建时间；持有同一只读进程对象至原 API 返回，再复核原身份。没有重新打开线程、调整权限或修改目标寄存器、挂起和保护。

`api detail`／`api-evidence replay` 的原 `apiContext` 字段文档增加：

- `targetMachine`：实际 `IMAGE_FILE_MACHINE`，无查询值为 null；AMD64 为十进制 34404，I386 为 332。
- `contextTargetMatched`：实际目标 machine 与请求 ABI 是否匹配；独立于 CONTROL 分组是否读取完整、原 API 是否接受及调用后身份是否稳定。
- `contextStatus`：`not-recorded`、`matched`、`strong-identity-unavailable`、`process-open-failed`、`process-identity-query-failed`、`thread-identity-query-failed`、`target-identity-changed`、`target-architecture-query-failed` 或 `target-context-architecture-mismatch`。
- `contextError`：上述查询阶段的原 Win32 错误，与原 BOOL／NTSTATUS／LastError 分开；旧档未记录时为 null，已记录的实际零错误保留为零。

调用前 Context 执行准备及返回后的 `originalThreadExecutionEvidence` 关联，必须有匹配的实际 AMD64 目标、完整 AMD64 CONTROL 请求和原强身份；返回关联还要求原调用成功及调用前后目标稳定。`execution correlate` 的 native context 一致性及 `execution entry` 的历史请求匹配使用相同资格，输出 `contextTargetMachine`／`contextTargetMatched`。原 owner／Ready／映射／归档及独立 native 入口检查继续适用。查询失败、架构不匹配、身份变化或缺核验均不能取得执行准备／关联资格。

上述失败保留原 API 返回、原请求寄存器和可用强线程观察。来源写入→上下文请求候选继续表示已报告的请求关系，不因缺架构核验而伪装成执行确认。`Wow64SetThreadContext` 即使实际 I386 目标匹配，仍只沿既有观察能力；不会扩成 AMD64 执行跟踪。输入参数、原 API 的单次调用、BOOL／NTSTATUS 及 LastError／WSA 错误语义保持。

固定 1000 字节事件 ABI 和 AACT1 前缀不变。旧 15 值正文严格向后只读；新正文在原 15 个十六进制 16 位宽值之后，追加 `|targetMachine(4位)|contextStatus(2位)|contextError(8位)`，总长 277 字符，保留既有 KST1 栈尾记空间。新有效位 bit7 表示目标匹配；旧 15 值正文只允许原 flags 0..127，读取时不补 machine／匹配位。缺核验的旧请求可继续显示、解释原成功／失败和强线程观察，但不能授予新的 native 执行资格。扩展状态、匹配位、machine 或错误互相矛盾时拒绝结构化正文，不由原 API 成功补齐。

本改动只修目标架构资格。源码准备、纯值验证或构建均不能代替真实 API→独立 native 入口的跨进程强关联正例，也不证明上下文已经采用、指令已经执行或因果关系。

## 已有进程／线程：显式模块路径＋RVA执行入口

`analyze api-evidence attach` 与运行采样的 `analyze api-evidence add-target` 现在可对已有 `process` 或 `thread` 使用 `--module ABSOLUTE_DOS_PATH --rva NONZERO_UINT32`。两个参数必须成对；与裸 `--address` 互斥，不省略 RVA、不回退 PE 入口。路径沿用现有模块选择约定：盘符绝对 DOS 路径，CLI 将 `/` 规范为 `\`；相对路径、UNC 路径不支持。原 `image` 启动目标的 `--exe/--rva` 语义保持原样，不能另加 `--module`。

```powershell
# 所有占位值均来自当次真实进程／线程身份及已核模块，命令不查询或猜造它们。
KswordCLI.exe analyze api-evidence attach --project PROJECT --title TITLE --target-kind thread --pid PID --creation-filetime PROCESS_CREATION --tid TID --thread-creation-filetime THREAD_CREATION --module MODULE_ABSOLUTE_PATH --rva RVA --confirm --target-control CONTROL_FILE --agent-etw 0 --duration-ms 30000 --capture-progress 1 --json
KswordCLI.exe analyze api-evidence add-target --target-control CONTROL_FILE --sample SAMPLE_UUID --request-id 2 --target-kind thread --pid PID --creation-filetime PROCESS_CREATION --tid TID --thread-creation-filetime THREAD_CREATION --module MODULE_ABSOLUTE_PATH --rva RVA --confirm --json
```

Thread 输入沿原真实线程句柄解析所属进程及双创建 FILETIME，并核用户提供的身份；worker 再独立核验。站点携原 `monitoredTid/monitoredThreadCreation`，不扩为 process scope。Process 可使用同一模块选择，但仍为其原进程范围。模块选择不能与 shellcode、启动参数、`--whole-process` 或 `--hold-at-start` 混用。

worker 在原强进程句柄下解析实际已加载模块、AMD64 PE、RVA 范围和可执行节／`MEM_IMAGE` 映射，然后复用原 `AttachImageExecution` 单地址 DR 后端。已有目标不等待未来装载：缺模块保留 `ERROR_MOD_NOT_FOUND`，坏 PE／架构和不可执行／越界 RVA 保留原解析／准入错误，不转私有地址或扩大线程范围。只有相同真实模块基址、绝对入口、RVA、冻结区域属性及强线程范围的普通映像 DR 绑定才兼容；另一模块的相同 RVA、同一路径文本或尚未安装的绑定均不能代替它。

`add-target` 只发布控制文档，不表示原生 Ready。请求 JSON 新增拥有型 `modulePath`，沿用 `executionRva`，保留完整进线程身份；旧文档缺 `modulePath` 时仍按原选择语义解析。相同 requestId 不重复执行，不同输入不能替换同一流水。`transferHandoff.explicitTargets` 分别显示用户的 `modulePath/executionRva` 和现场解析的 `moduleBase/address`，并保留原 `sessionId/epoch/backendInstanceId`、`ownerReady/agentReady/executionArmed`、`active/error/cleanupComplete`。排队时不填造基址；解析后仍可能因附加失败而没有 Ready，须分别读状态。原生执行事实继续进入同一 raw-native writer，由 `analyze execution history/read` 严格读回。

同强线程范围的 observation-only owner 可沿原 Close 完全清退后升级；不同执行站点或不同线程范围的活 owner 保持冲突拒绝。普通 Resume 保留原绑定及 owner；StopTracking／ResumeTracking 不重放此显式请求、不复活旧模块身份，清退／重新接纳继续受原请求和恢复门槛约束。结束采样或取消未完成请求沿原 group Close 恢复／脱离；保留原模块选择、失败和清退状态，不终止用户选择的既有进程／线程。

本入口只提供用户显式选定位置的后续原生进入观察。它不证明首次取指、装卸连续性、系统映射代次、调用投递或完整跨进程迁移关联；不改变私有页准入，不增加中断／冷 owner 接管机制。源码阶段 `NOT_BUILT / NOT_RUN / NOT_VALIDATED`；必要差额及唯一 baseline 验收步骤见 `tools/behavior_analysis_validation/migration_thread_snapshot/EXISTING_TARGET_IMAGE_SOURCE_FREEZE.md`。


## 显式映像页写的有限持续监控

在原 `analyze breakpoint session --image-write-pages` 上增加 `--image-write-monitor-ms 1..120000`。选择已有AMD64进程的强创建身份、4096字节对齐的真实MEM_IMAGE范围，并提供项目；无需目标插桩、重编或重启。以下仅为产品用法，当前源码阶段不执行：

```text
KswordCLI.exe analyze breakpoint session --pid PID --creation-filetime FILETIME --address BASE --range-bytes BYTES --image-write-pages --image-write-monitor-ms 5000 --project PROJECT --sample UUID --confirm --disposition resume-detach --input jsonl
```

保持stdin打开；EOF立即取消。JSONL的 `control.query` 和 `controller.shutdown` 使用原session id/epoch、空params和普通请求ID；持续模式不开放手动Continue/Step/Pause/转换/API采集等其它命令。REPL提供 `status`、`help`、`quit`。默认未指定持续时长时保持原手动保存和继续。

后端复用原撤W机制，保留原读/执行权限；不是PAGE_GUARD，也不是靠周期内容比较识别写入。仅接受无保护修饰位的RW/RWX/WRITECOPY/EXECUTE_WRITECOPY映像页。实际写AV产生写前停点；可靠解码的唯一操作数需完整落在所选页内，宽度1/2/4/8/16/32/64字节，最多跨两页。原owner核验完整写前字节及指令，暂时开放实际涉及页，以原TF推进，先重新撤W并回读，再归还原同伴暂停增量。每个写前、写后停点沿同一个项目raw-native writer刷盘、strict读回后才提交一次原Continue。

普通读取和执行不被记录为写入。相同值写入可产生真实完成事实，但不等于字节发生变化。非REP单元素MOVS/STOS沿原字符串证书处理；REP、掩码/散射、多目标和其它不可靠解码保留真实写AV，停止自动推进，不填猜测宽度/after。实际合法写、COW表示变化和常量变化均不直接归类为恶意踩踏或栈溢出。

stdout新增 `type: "image-write"` 帧，`result.saved` 是原writer的正式ordinal/SHA/stop/event/原写文档回执；`result.monitor` 与查询/终态的 `control.imageWriteMonitor` 相同。监控状态包括strategy、reason、durationMs、elapsedMs、armedObserved、savedBefore、savedCompleted、pendingWrite、incomplete和lastAttemptedEvent。计数只累加已保存且通过连续推进资格核验的原事务；不支持的已归档AV仍可在saved回执中看到，不伪装成完整事务数量。elapsedMs在首次停止自动调度时冻结，不含后续恢复耗时。

时长在Arm前开始；Arm、刷盘和恢复可能使实际墙钟超过请求时长。到期时保留当前已经Held的写观察并保存，不再提交新的Continue；若存在未证明完成的写或未观察到Armed，返回6并显示incomplete。应用异常/意外停点、Continue/解码/归档/保护核验错误结束自动推进，原Close负责恢复；失败不自动变成定期扫描成功。已有异常档失败锁只由显式quit/shutdown解锁一次，不因Tick或EOF重试。

原保护请求与实际COW回读分别保留，不把WRITECOPY的恢复请求改成READWRITE，不声称物理页已复制。目标保护被替换、已观察卸载/取消映射、失去原页资格时撤销覆盖；同址同属性查询不证明映射实例连续。原事件/控制边界及空闲owner保护核验之间存在检测间隔，异步保护修改可先于发现；外部进程、内核和其它别名写入不在保证范围，也不承诺跨核无窗口。

取消、到期、目标退出、输出丢失和归档失败均使用原owner Close；逐页原保护、TF/DR和逐强线程原暂停增量独立结算。原页消失只能凭同强对象MEM_FREE/真实退出结束相应责任；替代映射、冲突或恢复失败不向新地址写旧保护，保留原恢复债/首次错误，不能宣称clean。持续状态的incomplete与真正原生clean分开。

正式历史仍使用既有 `native-image-write-v1` 与可选 `native-image-write-protection-v1`；没有新增原始lane、第二writer、CPU模拟或从旧档补造保护事实。旧缺保护档继续可读，但不能据其授予新的自动推进资格。`analyze execution read` 沿原严格读侧读取保存事件，历史不授活控制权限。

## 映像页持续监控的最终保护恢复回执

`analyze breakpoint session --image-write-pages` 的 `control.query` 和最终 summary 在原 `control` 中发布 `nativeResourcesClean` 与 `imageWriteRestoration`。原 `clean`、`sessionCleanupComplete` 和 `attached` 继续报告各自实际资源状态。保护值是否逐位恢复，要单独查看恢复回执，不能从 `clean=true` 推出。

`imageWriteRestoration` 为 `native-image-write-restoration-v1`，逐页保存最初冻结的 `originalProtection`、`armedProtection`、原 allocation 与 owner 本地 `mappingGeneration`，以及按实际顺序追加的最终 Restore 尝试。该尝试与每次写指令的 open/rearm 回执分别保留；COW 表示变化不改写最初的最终恢复请求。

每次尝试中的 `change` 保存 `requested`、`expectedBefore`、`observedBefore`、`nativeAttempted`、`nativeSucceeded`、`nativeError`、`returnedPrevious`、`observedAfter`、`queryError`、`error` 和 `verified`。`beforeQueryError` 对应恢复前的原页核验；`change.queryError` 对应实际保护调用后的原页核验。若恢复前已经精确等于原保护，则不调用原生 Set，前后字段沿用同一次成功核验。未实际调用或原生调用失败时，不填有效的 `returnedPrevious`。

三个结果分别解释如下：

| 字段 | 含义 |
| --- | --- |
| `pageResponsibilitiesComplete` | 页保护责任已经结清，且恢复回执没有分配失败；页消失或真实进程退出也可能结清责任。 |
| `originalRequestMatched` | 最后一次实际恢复请求仍为冻结原保护，成功回执和原页核验支持请求与读回匹配；没有原生调用时必须已精确等于原保护。 |
| `exactOriginalProtectionRestored` | 在上述恢复证明成立的基础上，活体读回保护还与冻结原保护逐位相等。 |

对于已核验的同一 MEM_IMAGE 页，本端原生 Set 成功、`returnedPrevious` 与实际恢复前保护相等、随后原页读回成功时，RW/WRITECOPY 或 EXECUTE_READWRITE/EXECUTE_WRITECOPY 的允许表示匹配可使 `originalRequestMatched=true`，同时 `exactOriginalProtectionRestored=false`。请求值、读回值和这个精确差异继续保留；这不证明物理 COW，也不承诺恢复完全相同的保护位。

失败或部分恢复保留原页责任和所有尝试；重试不会覆盖先前错误。已撤销或冲突的映射不再写旧保护，只能在原句柄查见覆盖整页的 MEM_FREE，或收到真实进程退出后结清资源责任；这两种结果不补造活体精确恢复成功。`receiptError` 非零表示恢复回执分配失败，即使之后资源已清，整体恢复回执仍不标完整。

原终态 loader journal 通过同一项目 `raw-native` writer 刷盘并严格读回这些恢复回执。`analyze execution history` 返回对应字段，`analyze execution read` 返回原完整正文及物理坐标。loader 日志不完整时，顶层恢复回执仍可独立校验，但 `imageLoads` 保持 null，不构造可重放 loader。旧档缺少或显式 null 的恢复字段继续表示未知；严格读回重算派生状态，拒绝成功与错误矛盾、结债后再尝试，以及冲突后再次写旧保护。

本次没有增加新的公共命令或选项。此段为独立追加材料，由协调附加到 `docs/CLI使用文档.md`；源码准备不代表运行验收通过。原 `baseline-first` 的 FAIL、`protectionRestored=false`、原始保护差异和 history/strict 未执行状态继续保留。

### 来源规则：四条 Sigma 受审增量（2026-12-07 源码冻结）

共享验证入口和工程登记已整合；下述六规则集合是下一次统一CLI构建生成与验收的目标，尚未生成或运行。当前已验正式包仍为YARA2/Sigma0、转换许可隔离2095。

正式默认入口读取EXE同目录 `profiles/behavior_analysis_source_rules.json` 发布描述符及其引用的完整 `behavior_analysis_source_release/<manifest-sha256>/` 版本目录。下一包默认六条为Sigma四条和既有YARA两条，2097条研究输入保持不变，2091条已转换规则继续许可隔离；13540条语法/映射不支持及232条含无可靠来源字段分别报告。许可决定只来自 `reviewed-bindings.json`，许可标签、工具根许可和研究旁包占位不能启用其它规则。默认加载每次核必需材料，缺失/变更时明确失败且不借旧缓存，显式开发入口仍保留原研究IR语义。

四条Sigma均来自固定提交 `635f1c3ae68b35600caa2868b03edf44345e2ffb`，保留原IR、AST、作者、source及固定URL：

| 规则 | 原条件 | 原status |
| --- | --- | --- |
| ZxShell `sigma.f0b70adb-0075-43b0-9745-e82a1c608fcc` | Image以 `\rundll32.exe` 结束，且CommandLine包含 `zxFunction` 或 `RemoteDiskXXXXX` | test |
| Winnti Pipemon `sigma.73d70463-75c9-4258-92c6-17500fe972f2` | CommandLine包含 `setup0.exe -p`；或包含 `setup.exe` 且以 `-x:0`、`-x:1`、`-x:2` 之一结束 | stable |
| Conti Volume Shadow Listing `sigma.7b30e0a7-c675-4b24-8a46-82fa67e2433d` | CommandLine同时包含 `vssadmin list shadows` 和 `log.txt` | test |
| Small Sieve `sigma.21117127-21c8-437a-ae03-4b51e5a8a088` | CommandLine以 `.exe Platypus` 结束 | test |

事件必须是来源与准入质量已知且 `eligible=true` 的 `process.start`，来源为原 `ksword-etw-v1` 或严格关联 `ksword-etw-process-create-correlated-v1`。关联读侧先核同project/sample、PID＋100ns创建时间、创建者/报头、冻结授权窗口、完整UTF-16回调命令行和双侧原档引用，再提供可匹配投影；命中依据保留双侧引用。API创建请求、进程名和当前宿主查询不能补事实。缺失/截断匹配字段保持Unknown，已知错误来源或不准入为不适用，预算耗尽为Unknown；命中只表示原条件成立。

下一包保留四份原YAML、固定Sigma根LICENSE及DRL 1.1历史全文的原字节，运行时标题/摘要追加原作者，包内IR不改。保留历史全文身份不表示目标Sigma根显式选定外仓commit/tag/校验值；批准仅限这四条。既有BlueLight的BSD和Snake Indicators的DRL批准及已验结果继续沿用。

此增量没有新增产品命令、别名或参数。内部验证器的 `--sigma-source-release-only` 不属于KswordCLI命令。源码范围、共享接线和唯一后续差额见 `tools/behavior_analysis_rules/rule_sources/SIGMA_SOURCE_FREEZE.md`；关联纯值正例不替代真实归档关联或采集验收。


### Security-Mitigations ROP 线程范围与授权窗关联（v2）

显式选择既有 Security-Mitigations provider 的新采集计划写入 `processMitigationProfile=security-mitigations-payload-thread-v2`，strict 后生成 `process-mitigation-report-v2`。ROP 19–24/v0 使用完整载荷中的 PID、进程创建时间及 `ThreadId` 核对原授权范围；只有线程授权时也可准入对应报告。排除先于进程和线程授权并集，目标身份完整时不能退回报告者绕过范围。

`affected.reportedTid` 仍是 provider 的原载荷值。只有整个事件时间桶落入唯一同进程、同TID、同线程创建代次的可信授权窗，且排除、身份失败、重叠复用及时间矛盾检查全部通过，报告才设置 `scope=thread`、`affected.strongThread=true` 和真实 `threadCreationFileTime`。`threadAssociation` 同时保留来源标识、快照修订号、事件UTC/分辨率及完整授权窗，供原档重验。进程授权本身、报头TID及没有进入快照的单纯Pin都不产生线程身份；它们不妨碍已有可靠来源支持的进程级报告。

`scopeAuthorized` 表示载荷目标按当前profile获准的进程/线程授权并集；`affected.processScopeAuthorized` 单独表示进程级范围判定，不能用它代表线程授权。统一事件页仅在强线程关联成立时显示目标TID及线程创建时间；原报头身份继续留在 `reporter`。规则字段、behavior依据、archive graph、sample capture和完整rule-history保留同一来源。

CET 25–28没有目标TID，继续为进程级或未绑定观察；报头TID不能补成其目标线程。线程关联只认证原授权线程实例与provider报告的对应关系，不代表真实写者、实际栈破坏、攻击成功、恶意或全线程覆盖。

旧 `security-mitigations-process-v1` 计划在采集strict和读回中仍使用原进程级准入，生成原 `process-mitigation-report-v1`，线程创建时间仍为null、strongThread仍为false。旧v1正式schema原样保留。缺marker的旧档不启用此投影；未知marker拒绝，不按新语义解释旧raw。

## 普通应用异常的前置归档观察（源码冻结，未构建／未运行）

```text
KswordCLI.exe analyze exception session --pid PID --creation-filetime N --project PATH --archive-before-continue --confirm --disposition resume-detach --input jsonl [--backend r3]
```

该入口在已有可写项目中创建一个新采样，按原 PID 和进程创建 FILETIME 显式附加一个 AMD64 进程。仅观察应用异常，不设置执行／数据断点、不选择线程、不保留用户 Held 停点，也不提供 Step、handled 处置或 cold-boundary 权限。`--archive-before-continue` 为本入口必须明确给出的选项；原 Owner 请求中的 `archiveApplicationExceptionsBeforeContinue` 默认仍为 `false`。

异常发生后，原 Owner 保留同一待处理事件，`NativeExceptionArchive` 完成原 observation 事务的写入、刷盘和严格读回，再调用原队列精确 ACK。ACK 前必须仍为原 pending event、`Accepted`、Win32 `997` 和 `application-exception-archive-pending`，且没有用户停点责任。Owner 随后以 `DBG_EXCEPTION_NOT_HANDLED` 将同一异常交给应用原有处理器。ACK 返回只证明队列确认；真正的 Continue 成功／失败以同事件 `native-exception-continuation-v1` 原始返回及终态 coverage 为准。

输出使用现有 JSONL 会话，`hello` 返回本次 `session.id`、`session.epoch`、`projectId` 和新 `sampleId`。控制请求必须带原 `session`、空 `params`，且不带 `expected` 停点令牌：

```json
{"schemaVersion":1,"requestId":"status-1","session":{"id":"原hello中的id","epoch":"原hello中的epoch"},"method":"control.status","params":{}}
```

支持 `control.status`、`archive.retry` 和 `controller.shutdown`。`archive.retry` 仅用于原归档事务的显式恢复；相同 requestId 不重复安排恢复。普通轮询不重试失败归档，不跳过坏尾、不另写 observation，也不重新触发应用异常。`controller.shutdown` 先返回请求回执，只有原 native owner 实际 clean／已脱离且归档 writer 可以释放后，才输出带同一 shutdown requestId 的 `summary`。summary 之后还应核实际 CLI 退出和输出排空。

`pre-ack` 帧中的 `application-exception-pre-ack-v1` 是调用精确 ACK **之前**取到的原 pending event、队列 key、实际 ordinal／SHA256／flushed 边界和 QPC。`strictVerified=true` 来自既有归档事务的刷盘和严格读回；`ackCalled=false` 表示该边界尚未调用 ACK。此帧先入输出队列，不承诺其到达调用方早于应用恢复；应将它与同事件后置 continuation 及原应用处理器结果联合核验。缺帧或输出失败不能补造此前见证。

写入、strict、ACK 或输出异常保留原事件和冻结事务供显式恢复；EOF／shutdown 不绕过未归档异常。没有可用请求输入且存在恢复责任时，原进程可能继续保留 owner 和 writer，不以进程退出或丢弃事务伪装完成。`summary.incomplete`、原控制诊断、归档错误与 coverage 分别保留，恢复收口也不会抹去先前错误。

原档仍通过 `analyze execution read --project PATH --sample SAMPLE --ordinal N --json` 严格读取。普通应用异常 observation／continuation 是历史异常事实，不是执行入口证据，不证明栈耗尽、栈破坏、ROP／CET 缓解攻击或三核心整体验收通过。

本入口及配套单次普通可继续异常样本当前状态：`NOT_BUILT / NOT_RUN`。样本仅在本进程主线程产生一次私有码 `0xE04B5341`，由原同线程 SEH 接住，正常 `FINISH` 或 EOF 协作退出；未新增第三方采集、Agent 或其它目标。


## API 自动跟踪：可选内核线程通知来源（2026-12-08）

`analyze api-evidence capture`、`attach`、`launch` 在 `--auto-transfer` 下接受 `--kernel-thread-source 0|1`。默认 `1` 保留原内核通知及严格不完整判据，驱动不可用仍报告不完整；显式 `0` 只使用 API 发现，输出 `transferHandoff.captureKernelThreads=false`、`kernelThreadSource=null`，不提供内核通知覆盖，也不补造缺失 API。此选项与 `--agent-etw` 独立。其它值或未启用 `--auto-transfer` 时明确拒绝。

示例：在既有 capture/attach/launch 参数中添加 `--auto-transfer --kernel-thread-source 0`。完整说明见 `docs/CLI-kernel-thread-source-append.md`；目的执行、原 API 归档、规则及清退仍各自判断，不因关闭一项来源改判其它失败。

映像页撤写监控不接受与可写共享 PE 节重叠的范围：系统在撤写后恢复 RW/XRW 可能改为 WRITECOPY/EXECUTE_WRITECOPY，不能保证原共享语义逐位归还。生产在改保护前返回不支持；现有非共享映像页及只读内容比较沿原入口。


### 2026-12-09 自动迁移的无驱动默认值

从本次版本起，analyze api-evidence capture/attach/launch 的 --auto-transfer 默认使用无驱动 API 发现（--kernel-thread-source 0）。只有显式 --kernel-thread-source 1 才请求已有内核线程通知；请求后驱动不可用仍报告不完整，不自动降级。输出 captureKernelThreads 和 kernelThreadSource 保留实际来源选择，其它失败、缺档、目的执行、规则与清退判据不变。此更新取代上文历史版本的默认 1 描述；--agent-etw 仍是独立选项。


### 2026-12-09 API 启动目标的标准输入输出

`analyze api-evidence launch` 新增 `--stdio pipe|console`，默认 `pipe`。这是直接 CLI 命令的参数；`analyze session` 的 REPL／JSONL 控制器仍独占自己的协议输入与已有缓冲，不会将控制命令作为目标 stdin。

- `--stdio pipe`：把本次直接命令的 stdin 转给目标。重定向字节流按原字节转发；Windows 控制台输入转成 UTF-8，Ctrl+Z 后回车表示输入 EOF。目标 stdout、stderr 通过原有界 stderr 队列输出 `kind=launch-target-output` 的 JSONL 帧，即使没有开启 `--startup-progress` 或 `--capture-progress` 也会交付目标输出。CLI stdout 保留最终单份结果 JSON。
- `--stdio console`：目标保留原来的独立控制台，本条直接命令不消费 stdin；需要真实控制台交互的目标可显式选此模式。
- `--explorer-parent` 必须与 `--stdio console` 一起使用。指定父进程的句柄继承来源是该父进程，因此 `--explorer-parent --stdio pipe` 在创建目标前明确拒绝，不会静默丢弃 Explorer 父进程选项。

在原 launch 参数后加 `--stdio pipe --duration-ms 0` 可保持直接命令输入，向目标发送其支持的普通业务文本。若选择 Explorer 父进程，则使用 `--explorer-parent --stdio console`，在目标自己的控制台交互。项目、目标、授权、采集与自动跟踪的其它必需参数继续沿原用法。

每条 `launch-target-output` 帧保留目标 `pid`／`creationFileTime`、`stream`（stdout 或 stderr）、`byteOffset`、`byteCount`，以及 `encoding=base64` 和原始字节的 `data`。`text` 只在当前分片本身是合法 UTF-8 时提供，否则为 null；需要完整输出时按各 stream 的 byteOffset 拼接解码后的 data，不能只拼 text。输出帧通过有界队列尝试交付；队列满或交付故障时继续排空目标管道，并记录实际入队与丢帧数。

管道输入 EOF 会关闭本桥持有的目标输入写端，使正常读取 stdin 的目标得到普通 EOF。Ctrl+C、采集结束或失败清退也会关闭该写端，并取消、等待本桥的输入线程退出。已放行目标有最多 5 秒的普通 EOF 退出与输出排空等待；不会因其忽略 EOF 而强制终止它。超过等待期限会保留真实的 `processExited=false`／`outputDrainTimedOut` 等结果，尚未放行的启动失败仍沿原启动清退处理。

最终响应的 `targetStdio` 独立报告 prepared／started、inputBytesRead／inputBytesWritten、inputEof／inputClosed／inputPeerClosed、输入读写错误、stdout／stderr 字节数及 EOF／读取错误、outputFramesEnqueued／outputFramesDropped／outputDrainTimedOut，以及冻结的目标身份、processExited／exitCode／exitQueryError。仅实际创建过输入线程或复制过观察句柄时，才报告相应 inputWorkerJoined／processObservationHandleClosed；未创建的对应字段为 null。`complete` 需要实际启动、结束并满足该桥的完整判据。

标准流错误、丢帧、排空超时或目标未退出会使原本成功的整体 CLI 结果成为 partial（退出码 6）；已有非零采集错误继续保留。`targetStdio` 的观察结果、`captureProgress` 的 stderr 实际交付、原 API 采集事实与归档终段分别判断，不以队列入队或普通 EOF 代替目标退出、停钩或归档完整性。


## API启动会话、时长与停止（2026-12-09）

本节补充前文启动/标准流说明。API采集不再设任意120秒上限：`--duration-ms`/`durationMs`为0..4294967295毫秒，0持续到主动停止、目标退出或真实来源结束，正数在原Ready之后采集有限时长。直接命令保留默认3000毫秒；结构化API会话默认0。ETW及本地API归档跟随的session.open省略时长或显式0均持续跟随，正数有限。时长类型、负值和溢出独立报`invalid-duration`，不会混入PID/FILETIME身份错误。启动和清退各自有限timeout保留，不由采集时长替代。`completedInterval`只说明有限采集区间实际完成；duration=0不置真，实际elapsed、cancelled、partial、终段发布和cleanup分别查看。

普通身份启动仍先用已核验的非提升主令牌调用CreateProcessAsUserW。该API明确失败后，非Explorer父进程路径只用同一令牌尝试一次CreateProcessWithTokenW；备用调用用普通STARTUPINFOW，保留原三个标准流句柄、CREATE_SUSPENDED、Unicode环境及桌面，去掉AsUser的属性列表和EXTENDED标志。`createAsUserError`保留原575等错误，`createWithTokenError`保留备用实际结果，`creationStep`指明实际最后调用；不会用管理员身份替普通启动。Explorer父进程属性不能在备用调用中静默丢弃：原创建失败即返回。CLI的`--stdio pipe`仍为默认，`--stdio console`显式保留目标独立控制台；Explorer父进程要求console。GUI/原生入口未请求标准流桥时保持原控制台语义。

### 同一controller内启动、就绪、控制和清退

运行`analyze session --input jsonl --output jsonl --backend r3`，先通过原project.create/project.open取得实际projectId和revisionId，再调用`session.api.open`。REPL使用`open-api API_CAPTURE_JSON TITLE`。同一controller、同一项目仅有一个API worker借用原ProjectDocument写租约；不会重开项目、增加采集writer或把协议stdin交给目标。采集中项目操作返回busy，原worker实际结束后才归还借用。

`params`为`projectId`、`title`和`apiCapture`，`expected`为实际`revisionId`，open不带session。`apiCapture.mode`为`launch`、`attach`或`cooperative`，必须`confirm:true`。launch恰选`exe`或`powerShellCommand`；attach/cooperative须给实际`pid`和十进制字符串`creationFileTime`。共用原生产CLI参数语义：`durationMs`、`autoTransfer`、`captureAgentEtw`、`captureKernelThreads`、`holdBreakpointExceptions`、`filterFile`、`optionsFile`、`networkTraffic`、`networkFilterFile`、`etwFilterFile`；attach可选原`targetKind/tid/threadCreationFileTime/address/module/rva/holdAtStart`，launch可选`arguments/administrator/explorerParent/holdAtStart/rva/stdio`。布尔值是JSON布尔；PID/TID/RVA/时长为uint32 JSON整数；创建FILETIME、地址和路径等保留原字符串语义。launch的stdio缺省pipe，显式`"stdio":"console"`保留目标控制台，并是`explorerParent:true`的前提。console不提供target-input桥。

以下每行是一份JSONL请求。大写占位值必须替换为本次响应的实际身份/修订；示例路径须替换为已授权目标：

```json
{"schemaVersion":1,"requestId":"api-open-1","method":"session.api.open","params":{"projectId":"PROJECT_UUID","title":"owned launch","apiCapture":{"mode":"launch","confirm":true,"exe":"E:\\Samples\\OwnedSample.exe","durationMs":0}},"expected":{"revisionId":"REVISION_UUID"}}
{"schemaVersion":1,"requestId":"api-status-1","method":"session.query","session":{"id":"SESSION_ID","epoch":"SESSION_EPOCH"},"params":{}}
{"schemaVersion":1,"requestId":"api-input-1","method":"session.target.input","session":{"id":"SESSION_ID","epoch":"SESSION_EPOCH"},"expected":{"stateRevision":"CURRENT_REVISION"},"params":{"text":"finish\r\n","eof":true}}
{"schemaVersion":1,"requestId":"api-stop-1","method":"session.stop","session":{"id":"SESSION_ID","epoch":"SESSION_EPOCH"},"expected":{"stateRevision":"CURRENT_REVISION"},"params":{}}
```

open的受理响应不是Ready。`session.query`（REPL `status`）默认返回简明实际状态：`capture/ready/agentBarrierReady`、根`rootTarget`的强进程/线程身份及Ready/Held/放行/cleanup事实、来源`sourceTarget`、目标活动/持有/未清理计数、原启动阶段和错误、`targetStdio`、独立cleanup摘要、workerCompleted和writerBorrowReleased。未取得的sampleId/退出码/清退回执保持null。持有根入口的launch可在ready=true、根active/ownerReady/agentReady/heldForUser实际成立后显式release，不能根据stderr文本、TTY是否有输出或固定睡眠猜Ready。

控制请求携本次session.id/epoch和最新`expected.stateRevision`；stale时重新query，不能把旧显示直接用于当前控制。`session.stop`仅设置同一原取消位，保持协议响应；清退pending时新requestId的stop显式重试同一原cleanup责任，不轮询重写归档。待`workerCompleted:true`、原writer借用归还后，`session.close`以空params释放该session；REPL分别为`stop`、`close`。归档终段、原first-error/终态和独立恢复后的cleanup分别保留，cleanup成功不会重写首次partial或制造已完成区间。

`session.target.input`仅向当前Ready的pipe launch排队UTF-8 `text`及/或`eof`。JSONL文本字节精确，REPL `target-input TEXT [eof]`在TEXT后加换行。eof在已排队字节后关闭输入；至多64KiB待写，满/停止/无桥时明确拒绝。accepted只表示队列受理，written仍为null；实际`inputBytesRead/inputBytesWritten/inputBytesUnwritten/inputEof`从targetStdio核对。协议命令、JSONL帧、Transport既有读缓冲绝不当目标输入。直接launch仍按原桥转发直接命令stdin；EOF/取消关闭输入、join自有输入线程，并至多等5秒回读目标自然退出和输出EOF。目标忽略EOF时不强杀已放行进程，真实processExited=false、drain timeout及丢交付使本来成功的结果partial(6)。

`session.target.add`以`params.target`提交既有ApiTargetRequest完整文档，REPL `target-add TARGET_REQUEST_JSON`；`session.target.release`以`params.requestId`提交原放行请求，REPL `target-release REQUEST_ID`。二者复用原ApiTransferControl及强身份核验。launch/attach根占requestId=1，新增使用2及以上；排队受理不表示纳入成功，query原targets的实际Ready/Held、错误和cleanup。现有控制文件add-target/release-target入口仍可用于直接命令。

### 有界状态详情、输出和原回执

默认status不附完整Handoff或目标输出正文。`details:"targets"`用`targetAfter`/`targetLimit`分页（条数1..32，还受128KiB正文预算），沿真实nextTargetAfter接续；`details:"output"`用`outputAfter`/`outputLimit`分页（1..4）。目标输出每帧仍有精确base64、stdout/stderr、byteOffset/byteCount；分别按流解码拼接。消费者确认已取得的nextOutputAfter后再请求下一页，队列保留最多64帧，满时继续排空目标管道并累计真实outputFramesDropped；丢失序号不伪造正文，nextOutputAfter可越过已声明丢失。目标输出是否完整与原API档是否完整分开判断。

完整原快照通过`details:"snapshot"`读取，`snapshot`选`startup|launch|cleanup|transfers|ready|control|checkpoint`。transfers保留同writer发布的完整Handoff控制票据、Ready/Held、强身份及各配套来源，cleanup保留独立实际恢复回执；不为摘要删原控制字段。首请求`snapshotOffset:0`且不带snapshotRevision，`snapshotBytes`为1..16384（默认16384）；响应snapshotChunk为精确UTF-8 JSON字节的base64，并给revision/totalBytes/nextOffset。继续时保留snapshot名称和返回的snapshotRevision，按nextOffset取下一块；此间复用该拥有型冻结快照，不混入后来轮次。每次只保一份详情快照，切换/重取后旧revision明确过期。REPL status可接受同一查询JSON对象。

worker完成后，`resultOffset:0`/`resultBytes`读取完整冻结终态（每块1..16384字节），按resultChunk.nextOffset拼接base64解码后得到原`exitCode/data/diagnostics` JSON。该原终态与独立cleanup和状态摘要分别保留；不从摘要恢复完整回执。每个status页只选目标、输出、快照或最终result中的一种正文，避免单帧挤爆。API只读query/findings不累计4096条/32MiB请求账本；所有写、target-input、add/release及控制仍保原幂等与ID冲突规则，不用改requestId重发同一已生效写入。

controller.shutdown、EOF或Ctrl+Break沿原worker停止/清退后才join和释放文档。输入仍打开时可以query/显式stop重试；物理stdin已经EOF后不能再经已关闭stdin查询，只继续原worker实际清退、controller tick和新Ctrl+Break显式signal重试。输出丢失也不能提前销毁仍被原清退责任借用的writer。原目标自然finish与产品Agent/Handoff/归档清退是不同事实，不能互相代替。

### native-bound API与映像监控时长

既有native-bound `api-capture`现在立即回running回执，主Transport保持可用，只有一个API worker与apiCancel。REPL `api-status`、`api-stop`和JSONL `control.api.query`、`control.api.stop`使用空params、当前session且不带expected；stop只设置取消位，不关闭native。在途status以`controlSnapshotRole=before-api-capture`标明原native冻结快照，`apiCaptureTask.running/stopRequested`报告实际API任务；其它写/条件泵保持busy。结束join后才归还原writer。终态type为`api-capture-complete`，api-status可回读原result和独立cleanup；完成后再次api-stop仅重试原API cleanup，不要求Close native。duration=0的completedInterval保持false，elapsed、partial和cleanup独立；启动/清退timeout仍有限。

映像`--image-write-monitor-ms`也为0..4294967295。选项显式0表示持续，未传选项仍是原手动流程；到期、主动停止和elapsed不伪造有限区间完成。

## 长记录API规则回放与逐段会话分页（2026-12-09）

`analyze replay-api-rules --project PATH --sample UUID [--profile grouped|by-category] [--rows clues|calls] [--offset N] [--limit N] [--max-segments N] --json` 是无状态兼容入口。`--max-segments` 默认1024、范围1..65536；每个offset请求仍从第1段严格核验，`--limit`只限制返回线索（1..100），不会限制总I/O。每段原有限制512KiB/256包保持，内存不保存全历史。`coverage.scanBudget`返回配置段数、实际已验证段数及字节；预算耗尽仍exit6/verified-prefix-only，保留firstUnverifiedSegment和真实limitExceeded。pageVerified/pageComplete说明本页，historyComplete说明档案是否确实核到终段；规则只对返回页求值，nextOffset=null不能单独证明历史完整。此改动不是分页I/O优化。

长记录主路径为同一只读`analyze session --input jsonl --output jsonl --backend offline`中的`archive.inspect`：`view:"rule-history"、archiveKind:"api-follow"、stream:"raw"、details:"api-behaviors"、profile:"by-category"|"grouped"`。保留既有projectId/sampleId、ordinal、throughOrdinal、expectedSha256、afterSequence、limit。首请求ordinal1/afterSequence0、不带cursor；throughOrdinal取冻结原档终段号，各段expectedSha256来自该原档checkpoint。marker是预期值，不直接授verified；正文、SHA、原链和终段全部由正式reader核验。严格原包坐标、behaviors、ruleDiagnostics（包括typed资格）及当前/录制规则身份随matches返回。没有分类的包仍在coordinates/counts中推进，不伪造规则命中。

只按真实nextCursor接续（cursor/ordinal/afterSequence三字段）；同段继续使用其SHA，跨段换成下一原checkpoint SHA，保留throughOrdinal/details/profile。limit最多100个原包位置而非100条命中；maxResultBytes可选4096..260096，默认260096。条数或实际JSON字节边界都是正常页，继续nextCursor；页内单行放不下或规则/证据错误时保留游标位置，错误不是成功空页。每段只核验一次，页间复用当前段拥有型快照，rawCheckpointReads首段页为1、同段续页为0；跨段接上一真实成功checkpoint，不信任任意start跳前链。

游标绑定项目代次、sample描述、通道、终段范围、details/profile及两份规则SHA；关闭/重新打开项目、改规则或错位游标不能继续旧资格。historyComplete仅在冻结终段已核验且全部位置已消费时为true，之后nextCursor=null；pageVerified或finalSegment单独不能表示全历史求值完成。旧默认details=counts计数视图及其协议保持。

REPL在原`archive inspect SAMPLE raw ORDINAL rule-history api-follow THROUGH SHA AFTER LIMIT`后可加`CURSOR api-behaviors grouped|by-category [MAX_RESULT_BYTES]`；首请求需指定详情时以`-`代替缺省CURSOR。

rule-history只保最后成功页的有界重放窗口；同requestId同参数可重放最近页，同ID异参拒绝，下一成功页替换旧窗口，失败不覆盖。更旧游标不自动重扫或复活，所有写/控制命令原账本维持。

测试仅下阶段恢复原A147/B741，不重采，当前尚未构建/回放。

### 项目入口错误与恢复

同一session同时只打开一个项目。`project create PATH TITLE [NOTES]`的PATH须为已有父目录下尚不存在的新叶目录；不会自动创建父目录、覆盖现有目录或关闭当前项目。当前已有项目时先`project status`核对，再显式`project close`后创建/打开另一个。创建/打开失败沿原结构化error输出请求路径、可解析的绝对请求路径/父目录、真实原阶段及Win32原因，再给对应恢复动作；权限拒绝不当作路径不存在。系统报告缺少组件时先人工建立预期父目录；报告叶已存在时选新叶，只有原有效项目才用`project open`。其他错误按真实系统原因处理，重试前核对可能部分创建的目录，不自动清理或覆盖。

JSONL必须检查对应requestId的`error`，REPL检查当前命令的`error:`；失败时`result`仍null。后续controller.shutdown使session进程exit0仅说明该次会话正常收尾，不会把此前project子命令失败变为成功。动态message为拥有型文本，缓存/重放不借临时路径指针。


### Held小查询与详情续取资格补充

API session的`details:"held"`仅按原ApiTransferControl.ReadExecutionEntries发布的当前typed值列出native Held owner，`heldAfter`为上一页backendInstanceId，`heldLimit`为1..32（默认16），沿nextHeldAfter继续。每行保留原sampleId/sessionId/epoch/backendInstanceId、PID/creationFileTime、原停止原因、group.stateRevision及错误。默认摘要的nativeHeldCount/currentControlCount来自同一原发布目录；启动入口的heldForUser仍分别从rootTarget和target-request目录回读，不把两种持有混为一票。

对任一当前owner，用小查询`{"details":"control-ticket","backendInstanceId":"ACTUAL_BACKEND_ID"}`直接取得完整原`execution_group::SessionToken`（owner+control），不需先拼接几百KiB Handoff。票据包含原停止组、event、membership/state revision、强线程、绑定与恢复字段，不删字段、不按PID重建；必要停止及原target-release依旧走原session和动作校验。若单票据本身超过128KiB，响应controlTicket为空而controlTicketBytes和snapshotRead说明该票据已单独冻结，使用`details:"snapshot",snapshot:"control-ticket"`、同backendInstanceId及返回的snapshotRevision/snapshotOffset/snapshotBytes继续，不转读整个Handoff。

一份详情开始分块后，原冻结快照保持到该次续取完成；worker后续Publish不会使其stale。进行中的新首取/切换详情明确拒绝并保留原快照。snapshotRead总是报告name/revision/backendInstanceId/totalBytes/inProgress；首响应丢失时可凭此元数据从offset0携原revision重读。末块返回nextOffset=null后方可开始下一份快照；旧完成快照在被显式替换前仍可按原revision回读。票据来源标为current-worker-published，`archiveQualification=status-does-not-establish-archive-commit`；状态查询不能授予“当前已归档”资格，执行原动作时仍核对真实owner/epoch/event/revision，迟到票据按原规则拒绝。

### 规则历史大终态续页（2026-12-09）

`rule-history` 保持原 `maxResultBytes`（4096..260096；本轮原档恢复仍用 JSON UInt65536）。当前段的完整 `terminal` 能放入整页时仍原样内联；放不下时，`terminal=null`，由可选 `terminalRead` 返回同一完整终态 JSON 的 UTF-8 字节分块：`byteOffset`、`byteCount`、`totalBytes`、`encoding:"base64"`、`data`、`nextOffset`。解码并按偏移追加所有字节，直到 `nextOffset=null` 才解析完整 JSON；`captureIntegrity` 及其原有字段全部保留，不裁剪数组、不跳过终态。

三字段 `nextCursor` 形状不变。终态续页仍使用当前原段 SHA 和同一已核快照，`ordinal/afterSequence` 可以保持不变，成功交付字节后 `cursor` 会轮换；调用方必须完整转发实际三字段，不能只比较原包序号或复用已消费的旧 token。原包行计数只累计 `coordinates/counts`，终态块不增加事件或规则命中。最后一页行已经返回但终态仍待交付时，仍停留在原段；零原包终段也直接进入终态续页。

`segmentExhausted=true` 要求该段全部原包行和完整终态均已交付；`historyComplete=true/nextCursor=null` 还要求到达明确冻结范围的真实终段。`pageVerified`、`finalSegment` 或原包已耗尽都不能提前表示全历史完成。`rawCheckpointReads` 按本次真实 Load 调用报告，段首成功页为1，终态续页为0，即使这些页的 `afterSequence` 都是0。块编码、预算、规则或证据失败不推进原游标；同 requestId 重放最近成功块仍返回相同内容，新 requestId 不能复活已消费的 token。所有页继续按包含 base64 与信封的实际 JSON 字节限制执行，不提高预算。

此变化只属于 CLI 只读历史投影，不改变原归档、checkpoint、Qt/Light 离线字段文档或规则包。`cli_full_history_performance/run.py --api-behaviors` 在完整重组后，仅对原末段 Stored end 元数据做一次只读逐值比较，验证完整终态与原字段一致；默认 API+ETW 完整性能模式不增加 Python 原正文读取。旧 A147/B741 首失败及 continuation-01 保留，修复后的恢复使用新的明确 continuation。


`analyze breakpoint session --image-write-process` 以 `--pid PID --creation-filetime FILETIME` 选择已有强实例，复用同一个原生 owner 枚举并设防实际可接纳的可写 `MEM_IMAGE` 页；无需指定地址或范围，仍须 `--confirm --disposition resume-detach`。它与 `--image-write-pages`、地址／范围、映像站点、数据关注、启动／合作目标及条件选择互斥。可选 `--project PROJECT --image-write-monitor-ms N` 复用原自动写前／写后归档和继续流程。实际覆盖以成功准入及设防的页面为准；保护转换区间明确记录缺口，外部／内核／别名写入和未观察到的映射替换不能视为已覆盖。

普通 API attach 的仅 PID 原生 x64 根 Process 入口沿原 owner 监控主映像写页，保存写前／完成并严格归档核验后一次继续；不覆盖后续 DLL，WOW64 保持普通异常观察。原 15 秒两线程数据写及首次清退已有限通过，保护循环 05 的保护与内容已有限通过；CLI 仍返回 `capture-partial`／退出 6，产品修改内容实际执行未证明。此前失败及缺证保持原结论。完整范围与回执见 `docs/CLI-image-write-process.md`。

完成写的 `imageWrite.storeAnalysis` revision 2 新增 `contentChange`，报告实际变化字节与 PE 节的精确交集：`changedExecutableSectionBytes`、`changedNonExecutableSectionBytes`、`changedHeaderBytes`、`changedUnclassifiedBytes` 及完整 `ranges`。`executableSectionContentChanged=true` 表示已观察到可执行节字节变化，不依赖执行结论；仅写入跨度经过代码节、实际只改数据时为 false。无法排除未分类变化时保留 null；同值写为 `status=unchanged`，未完成或不可用为 `status=unavailable`。该字段不证明历史基线恢复、映像实例、内容版本或修改内容执行。revision 1 原档严格按原字段读取，不回填 revision 2。归档字段见 `schemas/behavior_analysis/native-execution-v1.md`。

