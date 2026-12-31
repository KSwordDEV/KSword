# API调用点候选 AACS1 / api-caller-anomaly-v1

本批为CLI生产源码闭包，尚未构建或运行。仅覆盖已有x64 Agent的
`KernelBase/kernel32!IsDebuggerPresent`和`CheckRemoteDebuggerPresent`强类型Hook，
且沿用`capture_call_stack`开关。不是全部API入口覆盖，也不新增采集器、事件、命令或控制入口。

CLI沿已有`analyze api-evidence capture|attach|launch --options-file PATH`读取`[monitor] capture_call_stack`：
仅`0`为false、`1`为true，缺键/未提供options文件保持原缺省false；空值、文字true/false及其它值明确拒绝。
复用同次原INI读取，保持首monitor分组、大小写无关键名、同名首键、外部空白/成对引号、UTF16LE BOM/系统ANSI语义。
缺文件/解码/读取/资源失败不回退为成功或true。不新增CLI开关，不自动开启调用栈，不改变四Raw选项和智能筛选默认。
该值在真实目标绑定前冻结进入原`CaptureRequest.options`，根与递归Agent复用完整副本，原发布器写入真实Agent会话INI。
原Plan的`rawCapture.requestedIniOptions.capture_call_stack`保存实际发布的字符串`0`/`1`；历史容器名保留，
`filterScope=raw-fallback-only`仍仅说明Raw筛选范围，调用栈键作用于既有强类型Hook。配置声明不证明AACS1实际可得。

## 原始来源

原Hook持既有重入guard，在调用原API之前，用编译器`_AddressOfReturnAddress()`取得该包装入口的
原返回槽地址，安全读取一个64位返回续接地址。它不是回溯首帧、原CALL指令地址或已观测branch。
同一入口记录当前进程/线程创建时间、原入口SP、当前TIB声明的StackLimit/StackBase、
对**该返回续接地址本身**的VirtualQuery结果，以及可得的GetModuleInformation模块base/size。
模块名称/签名和运行时栈登记不在此来源内。返回地址恰在映射边界时，所描述的也是续接地址所属区域，
不能倒推出前一条指令所属映射。

`ApiCallerSnapshotV1`的固定布局只定义在`shared/evidence/ApiCallerSnapshot.h`。
大小160B，占原1000B事件包`detailText`的字节`[136,296)`；KST2仍从296B开始，KST1仍从568B开始。
只有摘要在第68个UTF-16字符之前已有NUL，且这160B原来全部为零，才保存新尾记。
不截短原文本、不覆盖既有尾记、不扩大协议包；空间不足时原包照常归档，本来源缺失。
WOW64/32位、未开启采栈、其它API、缺少原返回包或无足够空间均不提供本修订。

字段保持原值，独立有效位决定可解释性：

| 字段 | 含义 |
| --- | --- |
| magic/version/pointerBits/phase | AACS1/1/64/1；phase 1固定为原API调用前 |
| pid/tid/processCreation/threadCreation | 同入口强实例；创建时间为FILETIME，失败保持原错误及关闭的有效位 |
| captureStart/captureEnd | 顺序采集窗，FILETIME；包头timestamp100ns属于稍后的原返回包 |
| entrySp/returnAddress | 包装入口原RSP及原槽值；零槽值和读取异常分别保留 |
| stackLimit/stackBase | 当前TIB声明半开范围；不是合法栈全集或完整上下文 |
| regionBase/regionBytes/allocationBase | VirtualQuery当次返回的区域/分配base，不是映射代次 |
| memoryState/memoryType/protection | 原VirtualQuery字段；不证明CPU执行过该区域 |
| moduleBase/moduleBytes | 当次可得模块范围，不沿用初始化目录或接收侧符号缓存 |
| slotReadException/boundsReadException | SEH状态域；0表示该读取未报异常 |
| regionQueryError/moduleQueryError | Win32错误；未能进入查询的无来源条件用ERROR_NOT_FOUND表达 |
| processIdentityError/threadIdentityError | 原Get*Times失败的Win32错误 |

所有查询在原既有入口内有固定次数，不展开栈、不扫描或读取调用点指令字节；退出原guard即清除TLS快照。
原API返回、LastError、原包阶段及其它行为结果不由候选改变。

## 严格回读和兼容

原包经原raw/checkpoint保存。AACS1缺失继续旧解释；出现完整标记但版本、位宽、阶段、
有效位/错误组合、范围算术、包pid/tid、原返回阶段或时间顺序非法则拒绝。
在正式checkpoint和旧导入读侧，已采的processCreation还必须匹配同记录readerCreation100ns。
身份读取失败本身允许归档，禁止凭该包授予候选。回放不打开当前进程或查询宿主模块。

KST1/KST2原字段及旧规则语义保持不变；原栈首帧和接收后`stackNames.resolvedTime`不参与caller判断。
固定2097来源库及其许可不变。自有候选的分析版本独立标为`ksword-api-caller-1`，
不冒充外置API profile文件新增内容或该文件SHA的变化。

## 条件、阶段和分层

强进程/线程身份完整，且至少一项条件可知才生成分析：

1. `committedNonImageContinuation`：VirtualQuery成功且State=MEM_COMMIT时，Type不是MEM_IMAGE为true，
   是MEM_IMAGE为false；查询失败、MEM_FREE/RESERVE或无可读槽值保持null。
2. `spOutsideDeclaredTibRange`：当次TIB范围读取成功且声明范围非空有效时，原入口SP位于该范围外为true，范围内为false；
   缺范围或原范围无效保持null，无效原值仍保留。合法纤程/协程/自定义栈可能触发此条件，不确认为攻击。
3. `nonCallPredecessor`：本批无独立x64指令边界来源，固定null；不猜测返回地址前若干字节，
   不从“未解出CALL”发布条件。

任一true发布`single-condition-candidate`，两项true发布`multiple-condition-candidate`。
两项都false才有`candidate=false`和`no-candidate-from-collected-conditions`；一项false另一项缺失时为Unknown。
两项均缺失或强身份缺失不产生全Unknown重复投影，原失败读取仍保存在原始包。

这些条件不要求API调用成功。优化尾调/thunk、正常Hook/系统回调、JIT/private code、晚加载/卸载模块、
合法切栈、不可读及缺上下文逐项列入`legitimateAlternatives`或`missingEvidence`。
没有allowlist；候选也不替代或屏蔽已有槽写、异常/保护失败等独立行为。
模块查询与VirtualQuery并非原子；成功返回但base/范围不一致时保两次原值，
`moduleRangeConsistentWithRegion=false`并列为缺证，不把原成功篡改成查询失败，不凭此新增异常条件。
本来源不授予早先越界写、完整ROP、映射/内容版本连续性、来源认证、攻击确认或控制权。

## 正式消费者及机器字段

`ReadApiPresetEvidence`只从同包AACS1生成拥有型分析，`ProjectApiPresetFields`发布12项可用条件字段：

| 字段 | 类型 |
| --- | --- |
| caller.analysisVersion / caller.phase | text |
| caller.threadCreation / caller.captureStart / caller.captureEnd | u64 |
| caller.returnAddress / caller.entrySp | u64 |
| caller.nonImageContinuation / caller.spOutsideDeclared / caller.candidate | bool |
| caller.tier / caller.instructionBoundary | text |

缺失条件不补false；instructionBoundary为`unknown-no-unique-predecessor-evidence`，不是已知指令边界。
数值沿原无损u64字符串输出。原完整范围、读取错误及有效位保存在原包，候选`basis.original`也保留这些原值。

`AnalyzeVerifiedApiPresetPage`和活采已提交批分析都在原全命中数组末尾追加自有
`ksword.api-caller-anomaly.v1`，evidence为`api-caller-anomaly`；旧首条行为摘要及全部独立命中保留。
已有`api-evidence replay`的`rule.observedFields`和`rule.behaviors[].basis`自然消费该接线，
无需改受保护CLI文件。已有API规则回放另外在有实际分析时返回`matches[].callerAnalysis`，
包括false/部分Unknown及其缺证；旧档无此字段。归档本身继续保存原包，不信任缓存的候选结论。

本项不代表堆栈溢出、跨进程迁移、映像踩踏三项CLI整体验收达标。
