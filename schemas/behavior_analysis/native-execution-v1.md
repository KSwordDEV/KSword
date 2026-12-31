# 原生执行观测 v1／v2／v3／v4

## 映像写入扩展的64位编码

`native-image-write-v1` 内 `protection`、`layout`、`storeAnalysis` 的地址、分配基址、线程创建FILETIME、事件序号及本地映射代次统一输出规范十进制字符串，以符合A0归档整数范围。PID/TID、保护标志、PE RVA/节尺寸、字节数组及节索引保持32位JSON整数。旧档的同字段整数仍可读取，字符串必须规范且无损；拒绝十六进制、前导零、负值和溢出值。恢复回执中的页地址/基址/代次使用相同编码，精确恢复判据不变。

这仅修正文档传输编码，不补造缺失来源或改写旧档；首条Append被拒绝时，返回其原status/issue/inputIssue/rejectedInput，后续Finish成功不能覆盖拒绝原因。

## 完成写的内容变化：storeAnalysis revision 2

新生产的 `native-image-write-v1.imageWrite.storeAnalysis` 使用 revision 2，在原完整 before／after、变化字节和布局交集之外增加 `contentChange`。`status` 为 `unavailable`／`unchanged`／`changed`；未完成写或缺少完整字节时保持 unavailable，同值完成写为 unchanged。`ranges` 只保存实际不同字节的连续区间，并在原 PE 节及保护页边界切分；地址和长度仍为规范十进制字符串，每段保留 `area`、可空 `sectionIndex` 和 `sectionExecutable`。

`changedExecutableSectionBytes`、`changedNonExecutableSectionBytes`、`changedHeaderBytes`、`changedUnclassifiedBytes` 分别统计实际变化。`executableSectionContentChanged` 在观察到可执行节变化时为 true；没有该变化且全部变化可归属时为 false；尚有无法归属的变化且没有正向证据时为 null。`sectionClassificationComplete` 只说明这些变化的节归属是否完整。跨越可执行节但只改到数据节的写入不产生代码内容告警；头部和重叠节不冒充可执行节。

该判定从原 owner 已完成的写和写前实际映像布局产生，不等待后续执行，不证明指令执行、恶意性或恢复到历史基线。`imageInstanceId`、`contentVersion` 仍为 null，`destinationExecution` 为 unknown。严格 reader 重算全部内容判定、区间和计数；revision 1 原档按原形严格核验，不补填新字段，未知 revision 拒绝。33批CLI及消费者构建、102项针对性检查和原revision 1兼容读取通过。

## 精确写范围基线：可选 rangeContent revision 1

`native-image-write-v1.imageWrite.rangeContent` 已在34批完成构建、局部版本及原保护循环的有限验收。它与原写前／完成记录一同冻结，缺字段的旧档保持缺失。严格字段为 `revision/scope/address/bytes/allocationBase/ownerLocalMappingGeneration/baselineSequence/previousSequence/previousVersion/baseline/previousAfter/beforeMatchesPrevious/beforeVersion/afterVersion/afterMatchesBaseline/restoredBaseline`。`revision=1`，`scope=owner-exact-range-observations`；地址、长度、代次和序号／版本使用规范十进制字符串，字节为UInt数组，判断为bool或null。

`address/bytes` 恰好等于本次完整实际operand，逐页绑定原写保护账的分配基址、MEM_IMAGE和同一本地映射代次。基线是该范围本段历史首个写前实读值，不代表磁盘原文件或整个映像。没有前值时，`baselineSequence` 等于当前写序号，`previousSequence/previousVersion/previousAfter/beforeMatchesPrevious` 为null，before版本从1开始；前次完成值与当前before相同时延续原基线及版本。值不符时保留前次序号／版本／实际after和false判定，同时以当前before重建基线。不同大小重叠operand、保护转换、映射撤销、写中断结束旧历史。正常TF完成后的保护及step债务归还不重置已读回历史。

完成写的after与before不同时局部版本加一，同值写不加一；`afterMatchesBaseline` 比较实际after和保留基线，`restoredBaseline` 仅在before已离开基线且after等于基线时为true。未完成写的三个after派生值均为null。严格读取核对全部字节、范围、原页账及序号关系，并重算派生值；不能从旧档或当前内存补基线。这是同owner精确范围的观察版本，不授OS映像实例、连续无遗漏覆盖或同版本执行结论；外部写及短暂改回仍可能不可见。

## 修改内容完成执行：可选 imageContentExecution revision 1

内部 `native-execution-v5.imageContentExecution` 已完成有限执行夹具构建／实测；正式进程级CLI仍不提供执行启用入口，54批默认代码场执行为UNPROVED，不能由本格式存在推定产品执行覆盖。只允许 `instruction-completed`、`binding=null`，不改变旧档或单站点follow语义。字段严格为 `revision/scope/sourceWrite/writeCompletedEventSerial/faultEventSerial/completedEventSerial/instructionAddress/nextInstructionAddress/tid/threadCreationFileTime/instructionBytes/operandReadback/changedIntersections`。revision为1，scope为 `owner-exact-range-observations`；u64用规范十进制字符串，tid用UInt，字节用UInt数组，交集每项只有address／bytes。

`sourceWrite` 是原已完成写的完整冻结观察，含强writer身份、实际before／after、写保护打开及回关回执、写前PE节快照和rangeContent。源写前、源写完成、执行故障、执行完成事件严格递增；同一backend、强进程、分配及owner本地映射代次核验后，原owner用实际解码指令与保留的可执行节变化字节求交。实际指令字节和完整operand均需读回相符，原单指令TF确认同一强线程完成、所有临时页重新设防并归还TF／同伴责任后才发布。`completedEventSerial`、实际执行线程与前后IP必须等于外层原停止事实。

执行AV只证明尝试。执行中触发写AV时先关闭执行窗口和归还原step资源，再记录真实写前；不能将该故障当作指令完成。执行窗口保持撤写保护，因此此交接不清除未被写入重叠的原内容资格。其它中断、保护转换、映射撤销及不兼容重叠写仍结束对应历史。每个源写内容版本首次合格执行后撤去该源的NX需求；同页其它未执行源继续设防，无关指令仅内部推进。严格reader重算原写、版本和全部实际变化交集并核验外层身份及位置；不能靠页面归属、样本返回值或现时内存补造执行。

该证据只证明记录的精确内容在原owner观察范围内完成一条指令，不证明全映像版本、OS实例连续性或逐次零遗漏。多线程写窗口、外部／内核写入、保护转换和不支持指令仍按原边界处理。

## 显式选定栈地址有限租约：native-selected-stack-watch-v1

本类型与 `native-execution-v1..v5`、映像页写、异常、逐指令栈事实分别分型，复用原 `raw-native` 段、共享 ordinal、原 writer 和 strict 读回。源码状态为 SOURCE_ONLY，未构建或运行；不能以本节存在推定真实检测链通过。CLI 参数及源码交接见 [独立 UTF-8 说明](../../docs/CLI-selected-stack-watch-append.md)。

顶层严格字段为 `kind/projectId/sampleId/sessionId/epoch/backendInstanceId/source/historical/observation/sequence/target/thread/binding/declaration/lease/stack/contextRead/registers/bytes/event/timing/qualified/reason/error/recoveryPending/streamLoss/analysis`，以及经原入口核验的可选 `samplingScope`。`kind=native-selected-stack-watch-v1`，`source=native-debug-owner-selected-stack`，`historical=true`；`observation` 仅允许 `register/observed-write/retire`。64 位地址、创建时间、期限和序号均为规范十进制字符串；PID/TID、宽度、错误及事件码是 JSON UInt。字节为 UInt 数组，每项 0..255，不补齐失败尾部。

| 对象 | 字段及含义 |
| --- | --- |
| `target` | `pid/creationFileTime/processInstanceId`，原强进程身份。 |
| `thread` | `tid/creationFileTime/processInstanceId/threadId`，声明线程的原强身份；失败登记后的首条退役允许尚未取得 threadId。 |
| `binding` | `requestId/address/width/mappingGeneration/enrolledAfterStop`；地址非零且按 width 对齐，width 仅 1/2/4/8。代次为原 owner 本地准入，不是系统 allocation 连续性证明。 |
| `declaration` | `id/expected/rspMinimum/rspMaximum/objectBase/objectBytes/boundarySource`；ID 为 1..128 个 0x21..0x7e 字符；expected 恰好 width 字节。RSP 窗口两端包含且 maximum 不大于被关注地址；可选业务范围用 base/bytes 同时为零表示未声明，非零时必须包含完整关注宽度。`boundarySource` 固定为 `caller-declaration; not compiler-inferred`。 |
| `lease` | `id/registeredTick/deadlineTick/durationMs`，新 UUID，duration 为 1..60000ms；登记后 deadline-registered 必须精确等于 duration。租约不可延长、复用或自动重绑。分配 UUID 前已失败的首条退役允许空 ID。 |
| `stack` | `source/base/limit/allocationBase/readAttempted/readSucceeded/readError/teb/observedBase/observedLimit/observedAllocationBase`。source 固定 `strong-thread-nt-tib-and-virtual-query`。前一组是登记时冻结物理栈界，后一组是本事件强线程实际读取结果；失败保留已得值和错误，未读不得借登记值冒本事件读取成功。 |
| `contextRead` | `attempted/error`。`registers` 为实际 `rip/rsp/dr0/dr6/dr7`，未取得时为 null。 |
| `bytes` | `baseline/before/after/readAttempted/readSucceeded/readError`；baseline 是 DR0 安装前的完整实际初值，须与事前 expected 一致。before 是最近一次成功读满的实际值；after 只保留本次返回的真实前缀。只有完整读取成功才允许更新下一次 before。失败登记的退役保留实际 baseline 前缀。 |
| `event` | 原事件 `backendInstanceId/serial/pid/tid/code/exceptionCode`；计时器或显式关闭且当时无事件可为 null。写观察必须为声明强线程的 EXCEPTION_DEBUG_EVENT / EXCEPTION_SINGLE_STEP，并核 DR0 地址、DR7 的本地写类型/宽度及唯一 B0 原因。 |
| `timing` | `tick/qpc/frequency`，tick 使用 owner 时钟；qpc 不可用为零，不借其它事件时间回填。已到 deadline 的事实不再 qualified。 |
| `qualified/reason/error` | 本次资格和冻结原因；退役始终 false。qualified=false 不放宽原登记身份、声明、baseline 或期限的不变量。 |
| `recoveryPending/streamLoss` | 冻结事实时真实恢复债的存在性，与资格撤销分别保存。streamLoss 只允许资源失败退役；无分配应急槽保留 `selected-stack-stream-resource-failure/ERROR_NOT_ENOUGH_MEMORY`，不以“已退役”冒已恢复。 |

`analysis` 严格为 `profile/constraintViolated/changedByteMask/actualWriteRange/semanticObjectAlive/otherThreadsCovered/actualOverflow`。profile 固定 `selected-stack-immutable-bytes-v1`。strict 从原 typed 值重新计算以下结果，并拒绝缺键、额外键、伪造肯定值或矛盾字段：

- 只有有效租约内、原强线程唯一 DR0 写后通知、物理栈/RSP/映射/调试资格仍成立、after 完整成功时，`constraintViolated = (after != expected)`；其余为 null。
- 初始 expected 与 baseline 相同，写回该相同值仍是 observed-write，`constraintViolated=false`，不是“没有写事件”。`changedByteMask` 仅比较本次 before/after；它与固定 expected 的比较是两个独立事实。
- `actualWriteRange/semanticObjectAlive/otherThreadsCovered/actualOverflow` 始终 null。未采指令不能从硬件关注宽度推成指令真实写范围；caller 业务范围不代表编译器对象边界，同 RSP 不代表 C++ 对象仍活。

每个 owner 只登记一次。register 从 sequence=1 开始；后续记录连续递增，只有首条失败退役可在未成功登记时 sequence=1。有序历史核对同 owner、目标/线程、binding、enrollment、lease、declaration、expected/baseline、物理冻结栈界及期限；写事件序号严格推进，before 必须接前次成功 after。retire 后任何追加 selected 事实均拒绝。资源缺口和未完成登记显示 Unknown；无完整前缀的单段包装不发布可用约束分析。

生产 owner 在原 register、实际写后通知和 retire 处发布不可变待 ACK 队列；普通 Continue 前排除待 ACK 队首。CLI 同原 writer 自动排空并完整刷盘、strict 回读、核对 SHA/段尾后，只 ACK 精确 owner/lease/sequence。ACK 失败保留同段回执，下次只补 ACK；写/刷盘/读回失败锁住原 lane，不跳号覆盖。有限期限由 owner 自唤醒，Held 时也执行退役和原恢复；不依赖客户端 Query。

共享 `NativeStackHistoricalProjection` / `NativeExecutionHistorySource` 给 CLI、Qt、Light 提供 `historyType=native-selected-stack-watch-history`、`stackReplay`、`selectedStackConstraint` 和 `selectedStackBehavior`。只有完整有序读回才发布可用分析；旧档没有新声明时不新增 selected 字段或回填 expected，既有 CALL 认证不会因物理 watch 复活。读取的新历史 typed record 不含任何可授控制的 stop token。

正式规则 `ks.stack.selected-immutable-bytes.v1` 消费 `stack.selected.constraintViolated`，事件为 `stack.selected-address-write-observed`，finding 为 `selected-stack-declaration-violated`；`stack.selected.semanticObjectAlive` 保持 Unknown。CLI 活会话在准入前冻结一次规则包，历史 `--current-stack-rules` 在同次有序读取中使用本次冻结库；规则加载/求值失败独立显示，不能生成命中。

## 原恢复与精确 ACK：native-selected-stack-evidence-v1

本次源码增量尚未构建或运行。沿原 `raw-native`、同一 writer/ordinal/strict，不新增控制协议或采集来源。原 register／observed-write／retire 序号不改义；新证据 `sequence` 从 1 连续递增，`operationId` 固定为 `BACKEND_UUID/selected-evidence/N`，不含活控制令牌。

严格顶层字段为 `kind/projectId/sampleId/sessionId/epoch/backendInstanceId/source/historical/target/sequence/operationId/observation/timing/anchor/recovery/ack/cleanupComplete` 和原入口核验的可选 `samplingScope`。`kind=native-selected-stack-evidence-v1`，`source=original-selected-stack-responsibility`，`historical=true`。`target` 取原强进程 `pid/creationFileTime/processInstanceId`；`anchor` 是原完整 `native-selected-stack-watch-v1`，project/sample/session/epoch/backend 与强目标必须一致，不借当前租约回填。`timing` 为该证据原事务开始的 `tick/qpc/frequency`，tick 不早于 anchor，缺 QPC 时 qpc/frequency 同为零。

| observation | 唯一非空载荷及严格关系 |
| --- | --- |
| `recovery` | `recovery` 非空，`ack/cleanupComplete` 为 null。保存原恢复器实际操作值，不另采。 |
| `ack` | `ack` 非空，`recovery/cleanupComplete` 为 null。正式 write/strict 后才调用原 ACK，冻结其真实返回。 |
| `complete` | `cleanupComplete=true`，其余两项 null，anchor 必须是原 retire；在原 owner 实际 clean 后独立记录，不回写 anchor。 |

`recovery` 完整字段为 `thread/backup/before/submitted/readback/dr7Mask/setSucceeded/readbackMatched/scopeOnly/threadExited/exitSource/lifetimeWait/suspendOwnedBefore/suspendOwnedAfter/suspendIncrements/suspendReleases/suspendReturn/resumeReturn/slotRemaining/stage/error/outcome`。thread 为 `tid/creationFileTime/processInstanceId/threadId` 强身份，process 必须匹配 anchor；选定同 TID 时还必须匹配原强线程。寄存器对象为 `address`（DR0..3 四项）、`dr6/dr7`，缺实际资料为 null；所有寄存器、时钟及 64 位计数使用规范十进制字符串，TID/error 使用 UInt，布尔及 null 保持各自类型。

`backup` 是原布防时 Get 的冻结值；`before` 是原撤防前 Get；`submitted` 必须是原 before 仅将 DR0、`dr7Mask=983043` 内位恢复 backup 并清 DR6.B0 后实际提交的值。`setSucceeded` 与 submitted 同时存在。`readback` 只来自原 Set 后已有 Get；`readbackMatched` 仅在该实际回读与 backup 都存在时，核 DR0 与掩码内 DR7。没有 Get 返回值时不能由 Set 成功补匹配；撤防前已是原值时只存 before，readback/match 为 null。scope-only 不安装 DR，before/submitted/readback 均 null。

暂停计数只计本 owner 成功取得/实际释放的增量，不能推断第三方挂起或全系统 SuspendCount。两个 Return 为原 API 已调用的实际返回，否则 null；Resume 失败或零返回保留原 stage/error/责任状态。`lifetimeWait` 取原恢复器的强句柄零等待；`threadExited=true` 可由原 wait 的 `WAIT_OBJECT_0` 或明确 `debug-exit-thread-event/debug-exit-process-event` 冻结。退出不调用恢复，也不增加 releases。`slotRemaining` 与 `suspendOwnedAfter` 保留原失败/重试债；`outcome` 从本 typed 值重算为 `unknown/recovered/not-needed/not-needed-already-original/not-needed-exited`，伪造结论拒绝。

`ack` 严格为 `accepted/ordinal/sha256/byteOffset/blockOrdinal/lastSequence`，与原 anchor 一起构成完整键。原 caller 只在正式 write/strict 成功后传原段坐标；所需内存先于原 ACK 分配，返回后才发布 accepted。成功同键重试复用原结果且不重复追加，失败重试保原段；变 owner/lease/原事实/坐标不能借旧成功。证据流自己的交付确认不递归生成 echo。

有序历史先核完整原前缀、anchor 对应原段、独立证据序号和单调 tick；ACK 必须与该原段 ordinal/SHA/完整末边界逐项一致，同一原序号/结果不得重复追加。恢复重试保同强线程、backup 和暂停责任接续；complete 必须在 retire 后、各已记录责任结清后，只出现一次。新记录不绕过原事实抢先写档，原 writer 等待 anchor 正式保存后再追加。`retire.recoveryPending` 始终是冻结历史事实；终态前由原 writer 排空完成及 ACK，缺证/失败继续保原归档和清退责任。

公开 CLI query/shutdown 返回同份 `selectedStackEvidence` 与缺证/待交付水位；原 `selectedStackArchive.selectedStackEvidenceArchive.records` 保留每份严格落盘回执。共享历史 `historyType=native-selected-stack-evidence-history`，原 `native` 完整保留。单段无前缀 Unknown；旧档没有新字段保持缺失，不生成 live 权限。公开方法、固定差额入口和 SOURCE_RELEASE 边界见 [UTF-8 追加正文](../../docs/CLI-selected-stack-recovery-append.md)。

## v5 可选原执行命中映射代次

`native-execution-v5` 的 `execution-enter-attempt` 可追加顶层 `executionMapping`，完整字段严格为 `{"scope":"owner-local","generation":"正非零u64十进制字符串"}`。值直接复制本事件 `NativeBreakpointHit.mappingGeneration`；外层同份执行正文保存 project/sample/session/epoch/backend、强进线程、event、group/stop/stateRevision、原绑定和 IP，代次随该正文一起写入并 strict 回读。不得从当前 binding、当前映射查询、内存提取结果或另一次事件补值。缺失保持未知；显式 null、零代次、额外/缺少键、其它 scope、旧版本、页写和 instruction-completed 携带本字段均拒绝，原其它 strict 约束保持。

生产 `debugThreadEntries[].entryEvidence` 仅在原 CREATE 已保存且真实 ACK、同完整 owner/强线程、后续独立精确入口及原命中代次一致时固定首次执行段/SHA/sequence 与相同 `executionMapping`。当前映射资格检查仍是继续控制的额外门槛，不能生成或替代原命中代次。此 owner-local 准入代不声称系统 allocation 连续性；旧档不回填。本次仅源码修复，未构建或运行。

## v5 可选原映像写后 follow 来源（源码增量）

`native-execution-v5` 可选顶层 `imageWriteFollow`，旧档缺字段不补来源；非v5、null、缺键、额外键、未知修订或来源不自洽均拒绝。revision=1完整字段：`stop`（owner四键、event两键、groupId/stopId/requestId/expectedStateRevision）、`requestAddress`、`entryAddress`、`bindingRequestId`、`bindingRevision`、`pid`、`processCreationFileTime`、`processInstanceId`、`converted`、`rollbackComplete`、`sourceWriteSequence`、`sourceWriteEvent`、`sourceWriteTid`、`sourceWriteThreadCreationFileTime`。u64无损十进制字符串，pid/tid为UInt；成功和回滚完整须true，原请求与解析入口相等，源写事件等于原Held事件。来源须与当前文档完整owner/强进程/绑定request/精确地址一致，绑定修订等于原转换修订，事件严格晚于原Held。仅原owner写后转换所有安装及准入成功后发布，不从全局回执或loader补造。后续重绑不得携带前次follow；旧档缺follow的语义不变。

原strict前缀消费者在sourceDocument独立添加`imageWriteExecutionAssociation`，不改native。正向只表述已保存原写完成→明确follow成功→真实后续精确enter的控制来源链，保留两端SHA/坐标、写sequence/event、Held票据/修订及实际线程/IP。原写未保存、转换缺失或身份不符具体Unknown，不按时间邻近补因果。写范围/变化字节命中只按原operand与IP求交，分别可false。关联不授当前映射连续性、同一写入版本执行或恶意判断，这些字段保持unknown/null。接口和新限定纯值入口见`tools/behavior_analysis_validation/native_image_write_execution_association/README.md`；本增量尚未Build/Run。

2026-12-05源码闭合：关联投影与纯终档来源一样，要求canonical原段号、sequence、recordOffset、blockOrdinal、endOffset、SHA及project／完整owner／强进线程／event匹配，不能凭裸ordinal借另一档的结果。同原write键晚到重复时，新快照撤去已派生的`associated/controlSourceLinked`，保`conflicting-write`和原来源事实；已发布快照保持不可变。`Consume`抛错永久使本builder失败，即使调用方随后把旧watermark标为complete也不发布；取消、失败和零新增语义保持。

`imageEntryRead`实际请求仅1..16字节，字节数组仅保存实际返回前缀。无follow、无有效写后关联及来源失效时，`entryByteComparison.readState`仍分别呈现missing／not-attempted／failed／partial／complete；没有有效关联不进行写字节比较，也不以读取成功补造关联。读取schema见`native-image-entry-read-v1.schema.json`。本批为SOURCE_FREEZE／NOT_RUN，共享owner失败事件保存接点尚待整合，详见`native-image-association-closure.md`。

`native-execution-v1`／`native-execution-v2`／`native-execution-v3`／`native-execution-v4` 保存 KSword 活原生调试所有者已经接纳的执行观察。新写入采用 v4，保留 v2 的完整冻结寄存器与 v3 的事件绑定，并增加同次事件线程的可空登记来源；读侧继续接受字段严格匹配的旧 v1/v2/v3。它不把远程写入、线程创建、APC 入队或 API 调用成功转换成执行事实。

## 实际事件与保存时机

`NativeExecutionFromOwnedStop` 只处理当前仍持有、账本已接纳、未进入继续未决状态的第一机会 `EXCEPTION_SINGLE_STEP`，以及原 owner 核验的登记 NX 页执行访问异常。事件 PID、实际线程身份、创建 FILETIME 和原生事件键来自同一份 `NativeDebugOwner` 快照。历史组、已释放组或另一个事件的步进回执不会生成本格式。

- `execution-enter-attempt`：DR0 执行断点命中精确绑定地址，表示尝试在该地址执行。它不证明该指令完成。
- `instruction-completed`：Into 或非 CALL 的 OverCall 使用一次真实 TF 步进并完成；回执不带 DR1 目的地，临时步进资源已恢复，回执的新事件、停止组和实际线程与当前停点一致。`instructionAddress` 为此次步进的起始 RIP，`nextInstructionAddress` 为事件时回读的下一 RIP。请求模式保持原值，内部 NX 推进不生成此观察。

CALL 的 DR1 返回边界、跳出完成与数据写入停点不按上述单条 TF 规则生成单指令完成。指令完成不说明该线程之后继续执行，也不反推整条跨进程注入链的因果归属。执行位置与内存的区域分配代次、内容版本仍是不同证据。新增非 CALL 步过为源码接入，未构建或运行。

## 项目归档

每次显式保存写入 `samples/<sample UUID>/raw-native/` 下一个新 Stored v1 Raw 段。文件名、段头、项目和采样校验沿用 `ProjectRawEvidence`；独立前序不占用 API `raw`、ETW `raw-etw` 或内存 `raw-memory` 的序号。

每段恰好一条 RawRecord v1，内联原字节为空，元数据包含：

| 字段 | 语义 |
| --- | --- |
| `kind` | 新档为 `native-execution-v4`，兼容旧 `native-execution-v1`／`native-execution-v2`／`native-execution-v3` |
| `projectId`、`sampleId` | 已登记项目与本轮采样 |
| `sessionId`、`epoch` | 保存时仍持有事件的会话与控制代次 |
| `source` | `native-debug-owner` |
| `historical` | 归档后固定为 `true` |
| `observation` | 上述两种执行观察之一 |
| `target` | `processInstanceId`、PID、创建 FILETIME |
| `thread` | 稳定线程 ID、TID、创建 FILETIME |
| `event` | `backendInstanceId`、严格正值原生事件序号 |
| `groupId`、`stopId`、`stateRevision` | 保存时的精确停止组与修订 |
| `instructionAddress` | 尝试进入或完成的指令起始地址 |
| `nextInstructionAddress` | Into 完成后的实际 RIP；进入尝试时为 `null` |
| `observedQpc`、`qpcFrequency` | 外部所有者观察事件的本机时钟；未采到观察时刻时为 `null` |
| `registers` | v2/v3/v4：未采到为 `null`；成功为同一实际 `threadId` 及 `values` 固定字段对象 |
| `binding` | v3/v4：保存该事件时原 owner 的绑定值副本；未知时为 `null`，执行进入尝试必须具有原绑定 |
| `threadEnrollment` | 仅 v4：同次事件实际线程的原 owner 登记来源；缺失为 `null`，旧版本不补该字段 |

地址、FILETIME、QPC、序号和修订为无损十进制字符串。PID／TID 为 JSON 无符号整数。线程创建时间不能早于所属进程创建时间。元数据字段严格匹配版本，不忽略未知字段或根据文字摘要补值。

v2 的 `registers.values` 恰好包含 `eflags`、`r10` 至 `r15`、`r8`、`r9`、`rax`、`rbp`、`rbx`、`rcx`、`rdi`、`rdx`、`rip`、`rsi`、`rsp` 这18项，均为无损无符号十进制字符串。`eflags` 是原32位值的零扩展。`rip` 必须等于进入尝试的 `instructionAddress`，或 Into 完成的 `nextInstructionAddress`。这是事件停止时快照，不能把完成后的寄存器解释为指令执行前值。旧 v1 不含该字段，读侧不填零也不从历史地址重建寄存器。三端继续使用既有规范文档和JSON详情展示，历史值不提供活控制资格。新增v2读写及关联接线尚未构建或运行验收。

调用方持项目写租约并在原生会话的串行控制线程保存。写入器核对活所有者的采样、会话、代次及后端事件，写入新段后刷盘，再通过固定项目目录中的只读句柄核对封装、元数据、端点和完整段 SHA-256。写入、刷盘及核验分别保留回执。

v3 的 `binding` 固定包含 `requestId`、`address`、`rangeBytes`、`moduleBase`、`rva`、`writeWatchBytes`、`imageSha256` 和 `executionRanges`。地址、范围字节数、模块基址与 RVA 使用无损十进制字符串，关注宽度为 JSON 无符号整数。`imageSha256` 只保存原 owner 对调试装载事件文件核验成功的64位小写散列，无实测值为 `null`；它不证明运行时执行页内容或私有区来自该文件。

`executionRanges` 按实际接纳顺序保存 `{base,bytes,allocationBase}`，最多合计64个4KiB页，首项保持初始 `address/rangeBytes`。新增范围只在成功纳入后进入此历史列表；后续扩展范围不能反向改写旧事件。单地址绑定的范围列表为空。`execution-enter-attempt` 的指令地址必须落在当时绑定的实际范围或精确DR0地址；Into完成允许已经离开初始站点，仍保留原绑定作来源。旧v1/v2不填充当前范围或当前文件散列。三端原有历史文档与关联入口读取同一v3，新增源码尚未构建或实测。

v4 的 `threadEnrollment` 为 `null`，或固定包含 `processInstanceId`、`threadId`、`tid`、`creationFileTime`、`enrolledAfterStop` 和 `enrolledThreads`。线程实例必须与文档 `target/thread` 完全相符，且原 `binding` 存在。来源在同次事件中用已有强对象核对冻结：`enrolledAfterStop` 直接取原owner槽账，表示登记时已经形成的停点数，`"0"` 为合法已知值；`enrolledThreads` 是该事件建组时绑定已登记的线程数，至少包含本线程。两种计数均为无损十进制字符串，不表示时间戳。来源缺失不能解释为未登记或计数0；后续Query、线程登记或TID复用不得改写原事件来源，也不从API线程创建或旧档修订推算。新增v4仅源码接入，尚未构建或实测。

## 历史回查边界

### 可选捕获环境与owner范围

所有原 `raw-native` 顶层类型可选增加 `samplingScope`，结构见
[`native-sampling-scope-v1.schema.json`](native-sampling-scope-v1.schema.json)。该字段不进入
stack facts/effects，不改变decoder revision 1..7或旧Unsupported的解释。没有该字段的旧档继续按原格式严格读取并保持Unknown。

原CLI journal、Qt/Light native archive、集合归档及协作API的writer会话入口显式冻结一次
Windows安装MachineGuid和系统BootIdentifier，分别读取失败时分别为null，不随机回退，也不逐记录重读。
`CreateSample`只有显式传入该环境才在原 `sample.json` 保存可选 `samplingEnvironment`，散列覆盖该字段；
普通离线默认创建仍无环境。采样描述的环境只表示创建来源，不能覆盖后续追加owner的来源。

每条native文档另以 `samplingScope.environment` 保存本writer冻结环境，以 `owner` 保存原project/sample/session/epoch/backend，
以 `process` 保存同条原文的UInt PID、正创建FILETIME及可空processInstanceId。缺强进程的异常不补scope。
strict原读侧核对完整字段集合和同条owner/强进程一致性，不把自身JSON中的认证声明当证书；
环境 `producerAuthenticated` 固定为null。离线读侧从不查询当前MachineGuid/boot来补旧文档。

P07从同次strict文档恢复每行scope。仅全部已核验记录都具有同一完整捕获环境时，单scope batch才保留该共同范围；
混合owner/boot或任一缺值时batch范围保持Unknown，`analysisScopeBasis`明确为
`unknown-missing-or-mixed-record-environments`，原ordinal、一对一输入/边界及各行原环境完整保留。
新追加段不会把前缀或其它owner归属改成首条/创建环境。环境观察不授外部producer认证、remote目标资格、
控制权、映射代次或内容版本；scope完备不能证明内容传播。

### 装载来源独立终态记录

`native-image-load-journal-v1`沿原`raw-native`的同一writer、前序和段号保存已关闭的loader观察日志。它不属于`IsNativeExecutionDocument`，不要求或生成线程、寄存器、指令地址、停止组及执行完成证书。用于保留没有后续执行／映像写记录时的UNLOAD、EXIT或观察关闭，不从后来查询补造原事件。

固定顶层字段为`kind/projectId/sampleId/sessionId/epoch/source/historical/observation/target/backendInstanceId/event/observerClosed/journalComplete/imageLoads`。`source`为`native-debug-owner`，`historical`及`observerClosed`为true，`observation`为`image-load-observer-retired`。`target`只保存原强进程的UInt PID及十进制字符串`creationFileTime`；没有来源提供的逻辑进程标签时不按PID补造。`event`是原日志的`observedThrough`或null，代表最后已观察事件，不伪造新的停止事件。

`journalComplete=true`时，`imageLoads`必须存在完整来源日志，严格读侧从原journal重放、逐字段核对状态，并核Closed及最后事件；日志完整不代表已覆盖调试附加前、未通知unmap／替换或当前映射生命周期。`journalComplete=false`时该正文必须为null，不允许保留无法重放的positive。映像实例、内容版本及执行关联的Unknown边界不变。

只有调用方确认原owner已经clean且未附加时才冻结终态，整个会话最多成功保存一次。刷盘与正式单段严格读回后共享游标才推进一次；失败保留同一来源及原坐标。显式重试仅可凭本事务已刷盘回执回读原段；缺该证明时保持恢复待办，不覆盖未知尾段或跳号。当前为源码接线，未构建或运行，三端调用方及新增限定验证仍需完成。

读取器只有在完整段、严格元数据、身份和散列通过后才发布历史文档，失败时不交付部分执行文档。读取器不把文档解码成活 `ReleaseRequest` 或可以继续目标的控制对象。

#### 同档映射失效来源（可选扩展）

`imageLoads.mappingInvalidations`非空时保存同一已核owner／强进程的原控制失效事实；旧档缺字段保持原格式，不增加raw lane或采集协议。数组元素固定字段为`sequence/source/anchor/queriedRegion/registeredRange/querySequence/queryReturnedBytes/memoryState/beginQpc/endQpc/actorPid/actorCreation/actorSession/packet/qualificationRevoked/conflict`。`sequence`为owner内留档观察流水，须从1连续；它不是API operationId、debug event或释放发生时间。`source`的UInt 0／1／2分别为原API Free、原API Unmap、原held事件内MEM_FREE查询。所有64位数沿用十进制字符串；source、memoryState、actorPid及packet字节沿用UInt。

API来源保留原1000字节AAIM1包的全部字节（`packet`为1000个UInt byte），并以原解析器核actor创建时间／源session、目标PID／创建FILETIME、operation、有效位及返回状态。`anchor`只表示收包时本owner最后已见debug event；API自身enterQpc／returnQpc和operationId完整保在原包，不能与native时钟或serial拼接。`queriedRegion/registeredRange/beginQpc/endQpc`为null，querySequence／queryReturnedBytes／memoryState为0；返回成功只表示原调用报告成功，不补实际效果范围或发生顺序，`qualificationRevoked`也不是映射已撤销证明。

查询来源只来自原`ObserveReleasedMappings`已有VirtualQueryEx，不新增查询。保存实际返回长度和MEM_FREE状态、实际查询region以及原控制只撤销的登记页、原querySequence和实测QPC（不可用为null）；登记页必须完全包含在查询region内。actor字段为0、packet为null。anchor是本次实际持有event，严格重放核原journal存在该event、同backend且不越过observedThrough、查询流水递增；查询region不扩大成原allocation／整个映像范围。时钟缺失或逆序仍保原值，不替换为归档时间。

association沿原strict单循环保`mappingInvalidationEvidence`及承载档坐标。只有原查询实际撤资格、范围命中原write／entry且anchor无冲突／乱序，才进入`sourceInvalidations`；严格晚于查询anchor的enter失去旧来源资格，严格早于者保历史关联，同event标`same-event-order-unknown`并保原历史关系。查询前或同event的新write没有可靠子事件顺序，不被该查询判为旧来源。API缺范围／可靠顺序、失败返回、未撤资格或不相关范围仅保对应事实和Unknown，不制造明确失效。后到journal若明确出现anchor冲突，仅撤该不可靠边界，不修改旧成功快照或其它有效失效。mappingContinuity、contentVersion及恶意性不由这些负事实变成肯定值。

扩展仍随原execution／image正文或原退休终档保存。完整typed校验、原序列化规范比较、正式strict及SHA全部成功才发布；留档资源失败标原journal不完整，原控制撤资格／恢复债／清退不回滚。原终档事务保持冻结来源、失败游标不推进、显式续写及一次成功落档语义；association取消／失败不发布草稿。

纯终档即使没有write／entry，原成功历史快照也保同次strict借出的typed loader及本终档真实承载ref。原With helper按canonical的nativeSegmentOrdinal／nativeRecordSequence／nativeRecordOffset／nativeBlockOrdinal／nativeEndOffset／nativeSha256及原project、完整owner、PID＋创建时间、原event精确匹配，另附`sourceDocument.nativeMappingInvalidationSources`，不生成关联行。该字段为派生观察来源，不写回raw-native或替换原native正文。包含revision=1、kind=`native-mapping-invalidation-sources`、projectId、stream=`raw-native`、archive（ordinal/sequence/recordOffset/blockOrdinal/endByteOffset/endBlockOrdinal/sha256）、owner、pid、processCreationFileTime和mappingInvalidationEvidence数组；每项沿既有规范保archive、完整typed observation、sourceType、scope、ordering、operationOutcome和mappingEffectTime。相同fact曾在前段出现不改变本终档的实际承载ref。

该来源文档的association／sourceUsability／mappingContinuity固定unknown，controlSourceLinked／contentVersion为null，entryBoundary为unknown-no-write-or-entry；实际qualificationRevoked仍仅属于原控制查询结果，不授write／entry关联或映像失效资格。同event先后、API实际效果范围和发生顺序没有证据时仍Unknown。原Begin／Finalize事务同时覆盖终档来源索引，取消／失败不发布、无新增复用成功快照，不另扫归档或生成消费者JSON副本。

CRC32C 和 SHA-256 用于核对存储内容与读取一致性，不认证导入文件的历史生产者。跨来源关联必须保留每份证据的来源、时钟与区域版本；只有地址相同、时间接近或具有同一文件散列，不足以确认写入导致了执行。

## 同一停点的内存字节回查

`Detection/NativeExecutionMemory` 将已核验的本格式与 `selected-memory-plan-v1` 关联。调用方先各自验证 `raw-native` 和 `raw-memory` 的独立前序链，再核对项目、采样、进程实例标签、PID 和创建 FILETIME。内存必须带 `readContext.source=held-event` 且 `heldAtBothChecks=true`，读前与读后令牌的目标、groupId、stopId、后端实例、事件序号及修订必须分别等于执行观察的同一停点。旧 live 格式、变化后的停点和仅地址相同的记录不形成此关联。

调用方显式选择 `instructionAddress` 起的 1..15 字节。取值复用 `SelectMemorySnapshotBytes`，所选范围内缺页、读取失败或缺口时整次查询失败，不填零；全快照存在其它缺口不妨碍已完整核验的子范围。成功结果保留执行段、内存段和实际覆盖页的原始序号及两段 SHA-256，执行阶段保持原值，不使用 `nextInstructionAddress` 替换原指令起点。

这份结果表示同一停止事件持有期间读取到的字节。Into 完成后的读取发生在指令执行之后；进入尝试停点的读取也不能排除其它进程写入。因此 `bytesAtExecutionVerified`、`allocationGenerationVerified` 和 `sourceAuthenticated` 始终为 false。不比较两份时钟，不由 1..15 字节选择推断完整指令解码，也不授予历史停点活控制权。正式 CLI 源码入口为 `analyze execution memory`；本轮实现尚未构建或运行验收。
