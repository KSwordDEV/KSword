# 条件与 API 观察预置

`PreparePredicateExpression(source, phase, catalog)` 用当前 `predicate-expr-v3` 准备新条件。读取冻结配置时使用四参数重载，传入配置保存的 profile；`IsSupportedPredicateExpressionProfile()` 判断版本是否已登记，不能把任意旧版本重标成当前版本再解析。

| Profile | 实际准入 |
| --- | --- |
| `predicate-expr-v1` | 原字段对显式常量比较、布尔组合、括号、文本函数、`isNull/isComplete`。 |
| `predicate-expr-v2` | v1 加 `isKnown` 和 `quality(field) ==/!= "规范质量名"`。 |
| `predicate-expr-v3` | v2 加有限 u64 数值子树、字段对字段比较、类型化 `?:` 和布尔非短路 `& ^ |`。 |

v1/v2 保留原解析路径：拒绝数值算术、位操作、数值括号和字段对字段比较。v1 拒绝 v2 的质量函数。旧 JSON `FieldTest` 继续调用原 `PreparePredicate()`。

v3 条件输入还支持 `$root.member`、`//` 和 `/* */` 注释。变量只在准备阶段绑定成当前字段目录已有的 canonical ID，运行时继续使用同一 AST 与同一份样本，不追加别名字段、不查询现场。NativeStop 的 `$process.pid/$thread.tid/$register.rax` 分别绑定 `stop.pid/stop.tid/stop.thread.rax`；API 观察的 `$process.pid/$thread.tid` 分别指调用方 `actor.pid/sandbox.tid`，API 参数中的目标身份不会改写成调用方身份。未知成员、当前来源未提供的字段及未终止注释给出原文位置诊断。原配置和旧 profile 不重写。

`ExpressionVariables` 提供完整变量元数据，`RuleVariableCatalog` 为三端提供同源静态目录视图；CLI 可用 `analyze condition-fields --context stop|api --json` 查阅，Qt 条件输入展开时使用同一目录生成变量按钮、补全与结构定义。目录的 `available` 表示可绑定，事件值缺失仍是 Unknown。未支持的集合或函数保留展示类型和原因，不声明可执行标量类型。

同包栈输入提供已存地址数量、预算上限、首末地址、前四个地址及采集状态。`$stack.count`（兼容 `$stack.Count`）是存储数量；`$stack.depth`（兼容 `$stack.Depth`）只在预算已知、未失败且未截断时发布。旧KST1没有完整性元数据，depth/truncated/complete保持未知；KST2明确声明采集失败时failed=true、complete=false，即使预算未知也保留已知失败。关闭采集或缺少尾记保持缺失，不作为成功空栈。原生停点复用R3栈和同owner符号会话，`$stack.Symbols/Modules/Frames` 借用同停点不可变名称快照；API地址栈没有已采名称时不能据地址产生名称命中。

API 活采在 EXE 侧复用 `NativeStopStackSession` 的本地 R3 地址解析器；Agent 不加载符号或执行规则。同一采集所有者按 PID、创建时间和管道 session 保存强句柄及有界正负名称缓存，退场先 `SymCleanup` 再关闭句柄。解析前核对进程创建代次、存活和原包时间，逐地址核对 MEM_IMAGE、模块实际范围和加载 PE 的时间戳/校验和；本地 DbgHelp 映像身份不符或名称缺失时不发布该名称。名称文档 `stackNames/api-stack-names-v1` 与原包保存在同条归档元数据中，逐帧地址、调用方创建代次、session、原包时间和独立的 `resolvedTime` 共同绑定；它表示接收时对已采地址的解析观察，不声明 Hook 时刻的模块加载历史，也不再次展开栈。名称较多时提前封原批次，沿用既有段大小上限。

`$stack.Symbols`、`$stack.Modules` 在 API 条件中分别绑定 `stack.symbols`、`stack.modules`，供已有 `Regex.AnyMatch` 使用。逐帧缺名称保留空索引，匹配到已知名称可为 True；没有命中且任一名称缺失、KST1预算未知或采集截断时仍为 Unknown。CLI API 详情和 Qt/Light 规则回放只读同记录名称；没有 `stackNames` 的旧档继续只有地址，不以当前同 PID 或当前模块补造历史名称。解析时间与事件时间不同，进程在收包前已退出、权限不足或不支持的映像均可保留地址而无名称。

有界正则支持 `Regex.IsMatch(textField,"pattern")`、`Regex.AnyMatch($stack.Symbols,"System")` 及有限 `$stack.Frames.Any(f => Regex.IsMatch(f.Symbol,"System"))`；`FunctionName/ModuleName` 分别是 `Symbol/Module` 别名。模式最多256个ASCII字节、512个NFA状态，匹配沿原工作预算执行，无回溯或运行时正则编译。任一已知帧命中为True；无命中但栈不完整或存在缺名称帧为Unknown；完整且全部名称已知才能False。不支持任意lambda、CLR方法或用户函数。

准备与求值由EXE承担；同一观察在规则循环前投影一次，变量目录按来源只构造一次静态元数据。已准备表达式沿用8192 UTF-8字节、512节点和既有执行工作预算，目录说明不随断点生成新的样本、栈或符号会话。Qt展开编辑器按页面惰性复用，候选模型最多64条，摘要每条最多256字符；这些结构限制不替代真实多断点运行的内存测量。

`PredicateInput` 借用同次不变的字段视图，一次检查字段ID、递增顺序及唯一性，无字段副本或堆分配。API分类循环、行为与沙箱规则循环及离线窗口的两个选择器复用该输入；API逐行投影同时复用本页字段容器容量。每个谓词仍按原标准扣除完整ID校验工作量；预算不足以完成校验时按原顺序处理，保留首个故障及 `workUsed`。字段类型、质量、UTF-8与文本长度仍在实际读取时检查，不提前访问短路或条件未选分支。输入及其ID/文本存储在全部求值完成前必须有效且不变，换事件或重投影后重新构造；不缓存跨事件结果，不更改原 `EvaluatePredicate(span)` 单次入口。本次仅源码改动，尚无新增构建或实际多断点性能结论。

v3 数值常量支持十进制、`0x/0X` 十六进制及 `0b/0B` 二进制，后缀为 `u64` 或大小写 `UL/LU`，数字内部可用 `_` 分隔；旧 v1/v2 仍只接受原十进制、`0x` 和 `u64`。所有基数完整检查 u64 范围，不截断溢出。优先级从高到低为 `! ~ +`、`* / %`、`+ -`、`<< >>`、关系比较、相等比较、`&`、`^`、`|`、`&&`、`||`、`?:`。普通二元操作左结合，`?:` 右结合；数值位运算两侧须为 u64，因此 `(mask & 1u64) != 0u64` 必须明确括号。没有赋值、自增自减、用户函数、任意对象方法或指针读取；正则仅限上文登记的有界调用。

v3 显式无符号转换只支持 `(byte)`、`(ushort)`、`(uint)`、`(ulong)` 及 `(System.Byte)`、`(System.UInt16)`、`(System.UInt32)`、`(System.UInt64)`，大小写敏感；不支持裸 `Byte/UInt16/UInt32/UInt64`、有符号类型或自定义类型。转换与一元运算同优先级、从右向左结合，只接 u64 子树，保留低 8/16/32/64 位，结果仍是 u64，后续算术不会按窄位宽环绕。例如 `(byte)256u64 == 0u64`，但 `(byte)255u64 + 1u64 == 256u64`。这八个类型名对应的 `.MaxValue` 是 u64 常量，分别为 255、65535、4294967295、18446744073709551615，可参与比较、算术和条件分支；转换前的数值字面量仍须在 u64 范围内。没有 CLR 类型系统、整数提升、`checked/unchecked` 块或任意系统成员调用，v1/v2 拒绝本段新语法。

v3 的 `string.IsNullOrEmpty(field)`、`String.IsNullOrEmpty(field)`、`System.String.IsNullOrEmpty(field)` 仅接受一个当前阶段已登记的文本字段，不接受字符串字面量、嵌套表达式、bool 或 u64 字段。完整 Known 空文本或显式 Null 为真，完整 Known 非空为假；缺失、Truncated（包括非空前缀）及其它未知质量均为 Unknown，不按缺失推断为空。复用原文本形状、UTF-8、长度和工作预算检查，坏输入或预算故障仍为带故障 Unknown；v1/v2 拒绝这三个调用。此处转换、MaxValue 与空文本检查只完成产品源码，构建和运行由后续定向验收确认。

`WriteFile` 返回 `FALSE` 且原错误码为 `ERROR_IO_PENDING (997)` 时，预置释义独立标为异步等待，不把调用返回布尔值误写成最终 I/O 失败，也不推测完成字节数。同步成功的零字节、部分和全部完成沿独立计数字段解释。

`condition ? whenTrue : whenFalse` 的条件必须为 bool，两个分支同为 bool 或同为 u64；顶层仍要求 bool。准备阶段检查全部分支的字段和类型，执行时条件为真／假只读取所选分支，未知条件直接返回 Unknown，不读取两个分支或推断相同分支。示例：`(stop.firstChance ? stop.thread.rax : stop.thread.rbx) == 0u64`；`stop.firstChance ? true : stop.thread.rax != 0u64`。未选择的除零分支不产生故障，选中分支沿用 `division-by-zero`。v1/v2拒绝三元语法。缺 `:`、非布尔条件、分支类型不同分别返回 `expression-expected-conditional-colon`、`expression-expected-boolean-condition`、`expression-conditional-branch-type-mismatch` 及源码位置。本次三元扩展仅完成源码，未构建或运行。

加减乘按 unchecked u64 环绕，右移为无符号右移，移位计数只取低六位。不支持一元负号。字面量越界在准备阶段拒绝。未知操作数传播未知；已求值的零除数使结果为 `Unknown + DivisionByZero`，稳定 ID 为 `division-by-zero`。`&&/||` 按三值逻辑从左到右短路，未进入的分支不产生算术故障。所有新数值节点受 512 节点、32 深度和运行计费预算限制。

v3 的 `&`、`^`、`|` 也接受两个 bool 谓词，按 C# 优先级从左到右求值两侧，不使用 `&&/||` 的短路。bool 与 u64 混用在准备阶段拒绝。bool `&` 中假值决定假、bool `|` 中真值决定真，其余未知按三值逻辑保留；异或任一未知即 Unknown。即使左侧已决定真值，右侧发生的除零或预算故障仍使整体为带故障 Unknown。例如 `(stop.pid == 42u64) & isKnown(stop.thread.rax)`；`false & (1u64 / 0u64 == 0u64)` 会求值右侧并报告 `division-by-zero`。数值位运算语义不变，v1/v2继续拒绝这些运算符。该布尔扩展仅源码完成，未构建或运行。

主程序“监控 → 行为分析 → 行为规则草稿”使用相同解析器。草稿顶层可显式设置 `expressionProfile`；未设置时按 v2 读取，新的内置草稿明确使用 v3。字段类型从 `BehaviorRuleFields()` 取得；合成草稿输入和归档预置字段分别列出，不把 API 字段冒充合成事件输入。

v3的 `==`、`!=` 支持两个bool字段或任意bool子树，如 `stop.firstChance == isKnown(stop.thread.rax)`、`(stop.firstChance & isKnown(stop.thread.rip)) != false`。两侧按左到右求值；任一未知即Unknown，包括两个未知值，不把未知当false或彼此相等。bool大小比较及bool/u64混用拒绝；旧 `field == null`／`!= null` 仍是原字段null测试，v1/v2维持字段对显式常量语法。新增源码未构建、未实测。

v3还支持两个已登记文本字段的 `==`／`!=`，例如 `file.path == file.sourcePath`。两字段必须属于当前事件阶段，区分大小写，不归一化路径；文本大小比较、跨类型比较和将文本字段当函数模式均拒绝。双方完整Known时比较原UTF-8值，两个显式Null相等，Null与已知空字符串不等；缺失、截断、拒绝访问及读取失败均为Unknown，同字段未知也不折叠为相等。两侧从左到右读取，沿用原UTF-8、长度及工作预算，坏字段故障不能被布尔短路之外的比较隐藏。Qt草稿、CLI预置及Light回放共用此准备器，不扩大各入口的字段目录；没有文本字段的停点目录仍拒绝该示例。v1/v2与原字段对常量文本比较语义保留。本增量仅源码，未构建或运行。

`profiles/behavior_analysis_api_rules.json` 保留 `schemaVersion:1`，新增可选 `expressionProfile`；旧文件省略时为 v2。结构见 [API 预置 schema](../../../schemas/behavior_analysis/api-rule-presets.schema.json)。数据库仍冻结实际读取字节的 SHA-256，修改文件不替换已加载采样的准备结果。

`sandboxOriginalRules.displayText` 按来源原 ID 配置产品显示文案，每项包含非空的 `title`、`titleZh`、`summary`、`summaryZh`。未知 ID 或不完整文本使整份配置校验失败；未配置的规则沿用来源原文。CLI、Qt、Win32 的规则目录与实际命中使用同一冻结文案，来源 `document`、`originalRule`、原条件和 `fileSha256` 不改写。完整配置的 `sourceSha256` 会随显示文案变化，不能再宣称与旧配置相同；文案不进入规则求值或来源元数据。

`BehaviorPresetFields.cpp/.h` 是规则专用投影，不建立跨事件候选链。`ReadApiPresetEvidence()` 调用专用协议严格读侧与普通强类型返回读侧；`ProjectApiPresetFields()` 只发布有效位、精确返回或通过严格 formatter 格式核对的字段。全部字段处于归档观察阶段；`evidence.phase == "return"` 只由通过返回核验的协议产生。缺字段为 `NotCollected`，不回填零、不做 raw substring 匹配、不解引用请求指针。API 报告的身份与返回不认证历史生产者，也不授予活控制权。

`ResumeThread`／`NtResumeThread` 的 `AATR1` 使用共享 `ReadApiThreadResumeFields()` 与 `ApiThreadResumeCallOutcome()`，按精确 API、模块及原 DWORD／NTSTATUS 约定核验，不经过普通返回约定或文本 formatter 猜测。专用核验通过后，同包返回观察另发布 `result.returnBits`、`result.status` 和 `result.statusDomain`：`ResumeThread` 的 DWORD 原值与 Win32 错误域分开，`NtResumeThread` 保留 NTSTATUS 低32位与 `ntstatus` 域；可据此编写访问拒绝等复杂条件，不只剩成功／失败布尔值。声明了 AATR1 marker 或前缀但协议／返回非法时，不降级成 legacy 已知计数；没有 AATR1 声明的旧包仍保留原 ResumeThread 返回及 NtResumeThread 语义，不补造计数或 IP。三端原包详情复用同一 typed 投影：源进程代次、目标进程及线程强身份分别按有效位进入已有 `actor.creationFileTime`、`target.pid/creationFileTime/tid/threadCreationFileTime`，稳定性进入 `target.stable`；`thread.resumeIp` 仅在控制 IP 有效位存在时发布，`thread.resumeContextArchitecture` 保存实际 CONTEXT ABI 位数（32／64）。IP 是原恢复调用之前读取的值，不是设置上下文请求地址或真实取指证据；失败仍可保留已采调用前身份和 IP。

`thread.previousSuspendCount` 对 AATR1 只在 outcome 成功且原计数有效位存在时发布，真实零值保留，缺失不补零。正式双语 AATR1 规则位于旧通用返回之前，按首次命中分别解释原计数 1、大于 1、0、成功未采计数及失败：1 仅说明递减最后一层挂起计数，不说明线程已调度或执行；大于 1 说明本次没有解除全部计数；0 说明没有计数被递减；成功未采计数不判断最后一层；失败不发布成功计数，也不把调用前 IP 当作恢复成功。该增量仅源码，未构建、运行或 GUI 验收。

`CreateProcessA/W` 的同包 `APC1` 通过共享严格读侧进入同一规则投影。`actor.creationFileTime`、`target.pid/creationFileTime`、`target.tid/threadCreationFileTime` 分别按原句柄身份有效位发布；`process.creationFlags` 保留成功或失败调用的原请求标志，包括真实零值。可用 `(process.creationFlags & 0x4UL) != 0UL` 判断请求含 `CREATE_SUSPENDED`，但不能推断当前仍挂起、子进程Agent Ready或入口已执行。原普通返回与已完整解析的应用／命令行参数继续保留；长摘要缺参数时，独立尾记身份仍可使用。旧包、坏尾记或缺有效位保持未采，不按摘要PID重建强身份，也不发布没有独立有效位支持的 `target.stable`。三端使用相同规则目录、准备器和历史字段显示，本增量未独立构建或实测。

自有词条包括内存／线程八类、注册表查询／写入、进程枚举、模块／系统查询、进程创建、文件打开／复制／写入、服务管理、名称解析／网络会话／HTTP 请求。具体条件及双语释义以外置配置为准。AAIM1／AAAP1／AACT1／AASM1 仍按独立协议投影；跨进程词条要求双方创建代次、目标稳定和不同 PID，APC/context 还要求目标线程代次。所有词条由 KSword 自行编写，未复制第三方规则或修改原有许可。

目录与加载使用同一配置和字段目录，CLI `api-rule-catalog` 同时给出兼容 `fields` 列表及 `typedFields`；Qt／Light 回放只把既有归档行已核验的协议值交给相同准备结果。无返回证据的包只分类，不生成返回层级释义。

CLI、Qt 和 Light 的项目及独立归档 API 回放共用生产字段投影。规则加载或求值失败时 CLI 仍返回同源 typed `observedFields`；Qt／Light 对命中、未命中和失败行均从当前原始归档行展示已知字段，并用 `bool`／`u64`／`text` 标明类型。未知、未采集值不转换为空字符串或零。详情不重读系统状态或重新求值规则。三个入口显示当前与采集时规则集标识及规则 SHA；两份摘要都存在时明确报告一致或不一致，缺摘要或当前规则加载失败时保持未知，旧档采集身份显示未记录。

普通强类型参数由 `ApiBehaviorObservation.cpp/.h` 消费已有采集格式，而非执行上游脚本。读侧要求同模块、精确 API、类别、Strong、非零源会话、显式返回标记，并按 API 分别解释 BOOL／HANDLE／LSTATUS／NTSTATUS／GetAddrInfo 返回。`StatusUnknown` 不发布错误码；GetAddrInfo 的错误来自函数返回，不能把包装器残留的 WSA LastError 当成原因。返回字段可独立存在，参数无效不回填假值。

`NtQueryInformationProcess` 独立归类为 `process-query`，由同一 `ReadApiPresetEvidence()` 发布真实 NTSTATUS 返回观察；32位返回位和原包状态必须一致，按 `NT_SUCCESS` 解释。`process.informationClass` 只来自完整 `process/class/size` 数值布局中的请求信息类；旧摘要继续兼容，末尾 size 可能是输出长度或输入容量，不发布为结果。新版 Hook 只对 ProcessDebugPort（7）、ProcessDebugObjectHandle（30）、ProcessDebugFlags（31）在成功且长度充足时安全读取标量，并追加 `outputValid`、`outputBits` 和有效时的 `output`；7/30 使用调用端 ABI 指针宽度，31 是 32 位 ULONG。有效零值与非零值分别保留；未读到输出时保留显式有效位 0，不补造数值，旧摘要及其它信息类也不回填字段。ProcessDebugFlags 的零值表示 NoDebugInherit 位未置位，即没有禁用调试继承；它不是 NTSTATUS 失败值。双语规则只描述本次返回标量及位语义，不从单次查询推断调试器存在、调用方结论、目标身份或恶意意图。

`IsDebuggerPresent`／`CheckRemoteDebuggerPresent` 的 Strong Hook 独立归类为 `process-query`。`IsDebuggerPresent` 的返回槽是规范 0/1 查询结果，`result.succeeded` 恒为 true，状态码必须为零；FALSE 表示本次查询报告无调试器。读侧直接从显式返回槽发布 u64 字段 `process.debuggerPresent`，不把它当成失败，也不依赖摘要恢复结果。

`CheckRemoteDebuggerPresent` 的 BOOL 返回表示调用是否成功；其 detail 为 `process=0x... outputValid=0`，或成功安全读取 PBOOL 后的 `process=0x... outputValid=1 debuggerPresent=0/1`。`process.debuggerOutputValid` 保留独立的 0/1 有效位，只有成功且有效位为 1 才发布 `process.debuggerPresent`；失败、输出不可读、缺失或无效布局不能产生“无调试器”结论。数字布局必须短于生产摘要下限 64 字符。正式双语预置分别描述存在、不存在、成功但未采到输出与调用失败，Qt／Win32／CLI 复用同一投影和规则，不据请求句柄补造目标强身份。这批源码须由真实 Hook 及正式规则聚焦验收确认，不借旧 NtQueryInformationProcess 样本作通过结论。

原通用包的文本没有独立完整性位。本读侧仅接受具名字段完整布局，文本必须有已核验后继字段，生成包装器还须有签名对应的完整 `arg1...argN` 十六进制尾部。满缓冲、无终止符、可见不可读标记、非法 UTF-16、控制字符使参数不发布；文本里可以有 `=`、`<`、`>`（网址查询串、命令行重定向很常见），但后继字段的前缀在剩余文本里出现两次时边界不唯一，整条不发布。ANSI formatter 未归档代码页，仅接受 ASCII；W 版用严格 UTF-16 转 UTF-8。配置缩短摘要导致缺尾时，返回事实仍可保留，缺参数的规则为 Unknown。没有把 NUL 结束等同于独立的完整性有效位，也未给末尾无分隔文本创建类型字段。这里的 Known 表示按已登记 formatter 语法解码成功，不是独立采集完整性认证：配置截断可能落在最终数字中；恶意输入若伪造后继布局且真正尾部又被剪掉，旧包无法与完整布局区分。除下述受生产摘要下限保护的 WriteFile 计数外，不发布最终尾数字作为业务字段，也不据此声称采集文本在对抗输入下完整可信；需要独立长度或完整性协议才能关闭该边界。

`file.requestedBytes`／`file.transferredBytes` 只在 WriteFile 成功返回且完整 `handle/request/transferred` 数值布局通过时一起发布，分别是请求及安全读回的完成字节数。布局还必须短于现有 MonitorConfig 的最小摘要限制64字符；达到64字符及更长时均不发布计数，保守拒绝可能截短最终数字的包。现有 HookedWriteFile 仅非 OVERLAPPED 调用成功且安全读取输出时写完成数字；失败、异步成功及输出不可读的 `transferred=unknown` 不补零，也不单独发布请求计数。规则按零完成（包括零请求）、正数部分完成、正数全量完成依次置于原通用返回释义前，缺计数或不符合三种关系时保留原 fallback；这些计数不证明文件路径、内容或持久落盘，不关联后续异步完成包。

`registry.path`/`registry.pathLower` 仅来自 RegOpenKey 的明确 HKLM/HKCU 根，或 RegGetValue／RegSetKeyValue 的预定义根 HKEY 加子键。普通句柄不查当前系统、不做历史映射。`*Lower` 仅折叠 ASCII 大写，不变换斜杠、不展开环境变量、不删除 `..`；目录里的 ASCII 键路径可用精确相等或明确分支前缀匹配。完整 formatter 布局内的空文本现在保留为已知空字符串，包含通过 `value= type=` 等分隔明确采到的默认值名；`string.IsNullOrEmpty(registry.valueName)` 因而可以判断这类已知空值。不可读、`<null>` 标记、缺字段和格式失败仍不补空值。`registry.valueNameLower` 同样保留空串并按 ASCII 大小写匹配。RegSetValueEx 的键路径与写入数据由采集端在调用之后现场还原（`path= cut= data= end=1`），旧记录没有这一段，仍不能命中 Run 键规则。

默认行为覆盖虚拟化软件／服务／ACPI 键查询的成功与拒绝、精确隔离模块查询、来宾服务打开、进程／模块枚举，以及 Basic、Process、Module、Firmware、KernelDebugger、Hypervisor、CodeIntegrity、HypervisorDetail、IsolatedUserMode 等指定系统信息类查询；所有环境规则只称探测线索。启动配置包括 Run／RunOnce、Winlogon、AppInit；服务与任务包括服务 ImagePath、TaskCache 分支写入、服务创建／启动请求／配置修改／标记删除，以及应用参数名为 schtasks.exe 的进程创建。后者不证明任务注册；文件规则不把打开句柄称为载荷落地，网络规则不把会话句柄称为 TCP 已连接，也不作数据外传归因。`network.domainLower` 只接受 ASCII DNS 标签并移除一个尾点，不从 IP、URL 或未知 IDN 猜域名。

没有采集任务 COM 方法、全局 HKEY／文件句柄历史、进程枚举末尾名称、网络响应正文或跨事件链。它们没有伪字段或默认不可触发模板。规则按文件顺序首条命中，特定语义放在同类一般返回之前；缺字段比较保持 Unknown，失败不能被解释为痕迹不存在。

KswordSandbox 的产品导入入口为 [import_sandbox_rules.py](../../../tools/behavior_analysis_rules/import_sandbox_rules.py)。正式profile的 `sandboxRules` 保留六条兼容转换分支，`sandboxOriginalRules.document` 保存完整601条原声明和原数值token，装载时共享准备结果，不逐条翻译条件。旧转换支持目录仅描述兼容转换。`AnalyzeSandboxOriginalEvent()` 是API、ETW、网络同源出口：原Data字段优先，其次data别名及真实顶部字段；只有True发布行为，Unknown、不支持语法和预算耗尽保留计数与有限诊断。原条件、名称、来源、准备诊断由三端规则目录显示，能装载不等于真实输入齐全。源规则ID与六条转换重复时原文引擎优先，False/Unknown不回退转换分支。ETW只用同次TDH标量，网络只用真实流元字段，自有Agent生命周期不冒充外部etwLive来源。

`ReadSandboxApiObservation()` 只投影同包 Strong 业务返回，并保留会话和 TID；`sandbox.api/operation/operationName` 为同一次精确导出名的 ASCII 小写，`sandbox.details` 为原摘要的 Truncated 前缀，不补造完整性、外部样本归属或进程名称。字段条件沿既有三值解释器求值，未知不会命中。`ApiPresetMatch::behaviors` 保留自有和沙箱规则的全部确定真命中；原 `behavior` 继续保存首条兼容摘要。共享 `ApiPresetBehaviorsDocument()` 为 CLI 采集进度、终态、项目回放与原包详情提供每条来源及同一原始坐标下的 `behaviors` 数组，32行窗口内部不删后续命中。Qt／Light沿现有事件、行为树及详情消费该数组，非API命中绑定原lane/segment/sequence，不跨通道按相同序号合并。
