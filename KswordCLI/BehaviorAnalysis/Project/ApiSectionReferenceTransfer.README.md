# P08 Section引用转交接线契约

本批11个新增文件已完成静态读回并 **Freeze**。本地真实对象登记 **1402/0** 与提交 `41a75763e` 的结论直接采纳，不重读复验。本文记录接口与集成边界；构建及实际执行状态由原唯一执行者的相应回执给出，不以本文源码状态代替。

## 2026-12-04 首次真实partial与ACK交付修订

首次独立双进程 data-only 现场直接采用：project=`9061a7bc-df32-4321-93e9-dbe6b70ae7b8`，sample=`79d35f92-58f1-4046-aecc-795848207126`；两真实 map 的终段 canonical 来源／强身份／session／operation／原 EvidenceRef／实际 Compare／产品区间均匹配，双方携带同一个候选，`REAL_SOURCE_CONSUMER_MATCH`。原结果始终为 **PASS_WITH_PARTIAL_CAPTURE／exit6**，`partialHooks=true`、`automatic transfer handoff incomplete`、原档及旧 FAIL 保留，消费者已闭合不再复验。

本次只取上述 first 的 `final-result.json`、`final-handoff.md`、`capture.stdout.json` 及必要 `capture.stderr.jsonl` 字段定位 partial。原 Handoff `requests=0/armed=0/rejected=0`，setup、archive、section setup/source、callback、memory、exception 等错误为0或未发生，来源 Ready、清退与终态归档成功；实际触发 `Incomplete()` 的是 **pipeFailures=95、firstPipeError=232、lastError=232（ERROR_NO_DATA）**。operation 1／2 的 Offer 已反复得到 receiver 的 Held／Associated（scopeError=0），终期才转退休／Cancel；末次 Cancel 的 scopeError=50、association error=995 属停止后的资格关闭，不是本次首个管道错误或源权限不足。原日志没有失败阶段／客户端ACK读取时刻，不能倒推95次都发生于同阶段，亦不能给首错强填operation1或2。

已修两个直接相关的生产接点，当前 **SOURCE_FREEZE／NOT_BUILT／NOT_RUN**：

- `APIMonitor_x64/core/MonitorPipe.cpp` 原sender调用 `ApiSectionReferencePin::Exchange` 不再给读写总计100ms；使用源端头中声明的默认15000ms，沿既有 Handoff 的有界交付预算。业务wrapper仍只排队，不等待Exchange；原sender同ticket只有一个在途，ACK错误／超时仍保pin和取消债，不重新Capture。本次不新增线程、collector、lane或认证。
- `ApiTransferHandoff.cpp::PollPipe` 在原worker完成本轮控制／范围／来源回读后，最多连续推进同一连接的 Connect／Read／Reply／Release 四个已就绪阶段；遇到未完成I/O立即回原采集循环，不等待新请求，不在每个已完成阶段之间再插入owner查询与归档。此前的单阶段轮询加100ms源预算构成可发生“receiver已接纳、sender超时未消费ACK”的真实窗口；新默认预算和连续推进一起修正该窗口，实际效果须新差额回件。

没有忽略232或清零历史pipeFailures，`Incomplete()`及Cooperative原exit6／error／partial终段路径不变。下一次真实首个IO失败新增 `firstPipeFailurePhase=connect|read|reply|release`，未失败为null；该诊断不能反向补旧档。仅完整Reply后对端正常断开可归还连接；Read／Reply中的232、短包、超时仍记失败。Release时客户端长期不归还或其它Peek错误也记真实失败，不静默按完整连接处理。

来源准入仍沿同一Ready／strong对象／实际会话／历史线程scope／ASR认证及ledger清退，未改请求ABI或shared协议。没有把Held ACK当目标Held／执行或自动授child采集；首次现场的 `partialHooks=true` 独立保留，即使交付缺陷消除也不能预告采集exit0。真实未支持的Hook／权限边界仍按原capture报告，不换账户或绕1312。接收退休、Cancel重试、原pin持有和原writer封终段顺序不变；本次不需新管理会话、工程登记或映像owner接口。

最小新失败路径源码见 `tools/behavior_analysis_validation/handoff_ack_delivery/README.md`：错误ACK保源责任、同ticket迟到250ms的真实Held消费、原Cancel结清接收端pin；仅同进程局部pipe和匿名RW Section，不Map／读写内容或执行。独立工程不加入共同main。后续只由原owner另获GO做该新差额及必要Agent／CLI增量，再安排一次新attempt的交付现场（不能覆盖／重判first，也不复验原候选模块）；新现场只核ACK交付、失败诊断、原partial与清退，不以消费者再次匹配冒新覆盖。

## 2026-12-04 共享节历史迁移候选消费

本轮复用既有 ASR1 真实独立引用比较及 AASM2 返回范围、实际 section offset，不新增 Hook、协议、collector 或 writer。`SectionViewContinuityReplay` 在同次连续检查点核验完成后，严格绑定原终段 history、scope、原 source 文档、两个 Associated 端点及完整 EvidenceRef。退休 Cancel 关闭当前引用资格，但不撤销已经发生的 Compare 历史；恢复历史 same-object 后调用 `ProjectSectionViewPairIntersections` 重算原节内与两个虚拟交集，不恢复当前引用或 view 资格。

`WithSectionViewMigrationCandidates(const JsonValue&, const SectionViewReplayResult&, const EvidenceRef&)` 只在原来源对象追加/替换 `sectionViewMigration`。肯定候选要求完整历史、实际 Compare 同对象、强目标进程不同且实际 offset 区间相交；正文保留两 map 的强来源键、完整原坐标、强目标和实际比较诊断。它是无方向的历史返回范围对应，不宣称某一端传播到另一端。当前 view binding、连续性、共享/COW、内容版本、传播与目的执行独立保持 Unknown/null；不由相同句柄、opaque object ID、PID、地址或原 worker 调用顺序补证。

Qt/Light 原连续归档回调内由 `ApiTransferCandidateWindow` 保存 map 原包，包括未分类坏 AASM2；只有段成功核验后 `CommitSectionViews(checkpoint, terminal)` 才发布不可变成功前缀，`Requests()` 给 map 行旁挂同次 `sectionViews`。原筛选、行偏移、EvidenceRef、摘要、候选数及失败/取消草稿事务保留，不另扫归档。主协调在原 CLI graph 来源 helper 及 shared native source 文档接入同一公开投影；迟到节历史按完整 map EvidenceRef 刷新正文，独立于 native 输入 ref/SHA 及原已核验前缀，不让 native 旧缓存吞掉新关系。

正式终段 `SectionViewReplayDocument` 新增 `sources` 数组，元素为 `{map, sourceDocument}`。`map` 使用原强来源键及完整 EvidenceRef；`sourceDocument` 从同次 `Observe` 已保留的原 AASM2 整包，经唯一 `ApiSectionMapSourceDocument` 生成，再调用同一个 `WithSectionViewMigrationCandidates` 附候选。typed sources 仅在完整严格 `Finish` 成功后发布；未终档、旧档、损坏或不完整历史输出空数组，坏 AASM2 不被补成有效 source。数组不复制整份 history；失败与冲突原材料仍在顶层 history 保留。已有 CLI 终段 graph 的 `sectionViewContinuity.sources[].sourceDocument.sectionViewMigration` 因而能消费早先 map 的最终历史，不改旧 map 所在 ordinal 的 AwaitingFinal、api.detail 或 selected ordinal/rows/分页语义，不另扫前缀，也不由 adapter 拼接。

本轮新增最少差额见 `tools/behavior_analysis_validation/section_view_migration/README.md`：首批实际消费者在 checks32 失败，原因是合成 enter 的 binding 为 null，被原 strict 拒绝；原失败档保留。本次只补 fixture typed 非映像精确绑定，并提供 consumer-only 分流及终段 canonical 来源断言，不修改 strict/强身份/映射关联或 native cursor。修订当前仅源码准备，未构建、未运行；只定位本次首错材料，无目标或新采样。已过纯值和入口17不复验，共同工程与 filters/main 统一由映像作者登记；最终双 Freeze 后由原唯一 owner 只续未过差额及一次必要 CLI。

## 2026-12-02 生产接线

各作者交付与主协调接线现已冻结，进入首次必要构建/执行队列；下文“交主协调”保留模块分工含义，不再表示所有生产接点仍缺失。

- 普通/Ex map wrapper 在原 trampoline 前捕获同 operation 的 ticket；原队列接受最终 AASM2/KST1 包后完成 ticket，失败和未完成离开走原取消责任。长寿命 pin 账本归原 Agent 会话，传输继续使用原 sender。
- Handoff 沿原消息管道按本次实际字节数/tag 分发 ASR1，以独立回复缓冲保持 72 字节回包直至 overlapped I/O 完成。实际来源会话、原准入进程对象和原线程历史范围分别核对；引用接收不新增业务范围或执行资格。
- 初始化的 project/sample 来自原项目与采样；机器标识实读 Windows 安装的 MachineGuid，启动期复用 `ReadNetworkTrafficBootId()`。MachineGuid 表示本机安装标识，不承诺跨克隆机器唯一；读取失败或格式不可用时明确关闭本轮引用接收并报告 Unknown，不生成替代身份。registry domain 仍为本轮独立随机域，不能替代机器或启动身份。
- 原 writer 在原 checkpoint 刷盘、逐字节严格读回与发布成功之后，通知同一最终包和实际拥有型 EvidenceRef；归档先到时保留原包/ref，来源真实就绪后再交 receiver。退休后的原终批只保留历史坐标，不重开引用接收或旧 positive。
- 停止追踪/来源终止先退休相应 receiver 来源；capture 清退先 `RetireAll`，原 progress/Close 链继续处理已认证引用清退回包，sender 责任结束后才关闭原管道。此为源码接线顺序，实际卸载/清退结论仍待产品差额。
- receiver/对象登记已登记 CLI、Qt、Light 工程及 filters；pin/共享实现已登记两种 Agent 工程及 filters。没有引入新监听、采集旁路或第三方依赖。

Handoff 实时进度仍只查询最后一键；receiver 退休且原管道停止接收后，`sectionReferenceHistory` 输出本轮全部已观察键及尚未绑定的实际归档坐标。无变化时复用不可变投影，正常采集轮次不扫描全量历史；原终批到达会使缓存失效。原普通 API 尾批先单独刷盘/严格回读、通知实际 map 坐标，然后冻结终态回执和空包终段，避免最后一批关联被旧终态快照遗漏。声明 AASM2 的坏正文也沿原通知路径交 receiver 撤同键旧资格，AASM1 保留旧解释。

`ApiSectionReferencePresentation.h` 为实时详情和最终历史共用投影；未调用的查询/比较/复制结果为 null。退休或冲突后顶层 `value` 关闭，原登记诊断只保存在 `registration.recordedValue`，不能用它绕过当前 state 授权。全量历史是本轮已观察引用回执的历史，不是所有系统映射的覆盖证明。真实 view 绑定、连续性、内容传播及执行仍须各自独立证据；ASR1 引用关联不能代替这些结论。上述新接线尚待本批产品构建和运行差额。

## 文件归属与工程清单

本批新增且仅拥有以下生产文件：

- `shared/ApiSectionReferenceProtocol.h`：ASR1固定消息，复用原Handoff管道和token。
- `shared/ApiSectionReferenceNative.h`：真实Section类型查询、原生诊断与LastError保护。
- `APIMonitor_x64/hook/ApiSectionReferencePin.cpp/.h`：一个真实Agent会话的源端pin/ticket账本。
- `KswordCLI/BehaviorAnalysis/Project/ApiSectionReferenceReceiver.cpp/.h`：原串行worker的认证接收、待归档引用及真实registry关联。
- 本文与 `tools/behavior_analysis_validation/section_reference_transfer/` 四个独立fixture文件。

交主协调登记，本文不直接写共享工程：

| 工程 | 新增ClCompile | 新增ClInclude |
| --- | --- | --- |
| `APIMonitor_x64/APIMonitor_x64.vcxproj`及filters | `hook/ApiSectionReferencePin.cpp`；若未登记，还需既有 `../shared/usermode/backend/Common.cpp` | `hook/ApiSectionReferencePin.h`、两份新共享头 |
| `KswordCLI/KswordCLI.vcxproj`及filters | `BehaviorAnalysis/Project/ApiSectionReferenceReceiver.cpp` | 对应receiver头、两份新共享头 |

Qt/Light如果实际拥有Handoff编译单元，同样只登记receiver及对应头，不编译Agent源端。`ApiSectionAliasObjects.cpp`及Common/InjectionDiscovery/ObjectIdentity/LosslessValue沿用现有真实依赖，不能增加同一工程的重复编译项。无新库、第三方、驱动、采集旁路或导入库。

## map wrapper / section sender接口

`apimon::ApiSectionReferencePin`在真实Agent session建立后创建一次，传入既有 `sessionIdentity(config.sessionId)`；不以PID、默认1或随机字符串替代生产会话。不在Hook调用栈临时构建/销毁账本。账本内部短锁保护多个wrapper与原sender，平台发送期间不持账本锁。

1. wrapper保持原ABI和错误快照，进入原Hook重入抑制后，在原NtMap trampoline前调用 `Capture(originalSection, originalOperationId)`。它只本进程DuplicateHandle、查真实Section类型，原句柄仍属程序。失败只产生观察缺口，**仍照常调用原API**；不改输入、不执行、不远程操作。
2. 原AASM2包与KST1最终冻结后，同一wrapper线程调用 `Complete(ticket, finalReturnPacket)`。它严格解析现有AASM2，核实际source PID/creation、TID、session、operation、源位宽及原section数值来源。成功只排队真实引用；原调用失败、包不匹配或重复正文矛盾按已有发送状态取消，不造成功映射事实。
3. 原sender只接收ticket并根据每次结果的 **`needsDelivery`** 排队。该位也可能来自失败的Complete、操作号冲突或Cancel；不能只在status为Ready时调度。wrapper不等待网络或ACK，队列拒绝/原包归档责任失败应调用 `Cancel(ticket)` 并继续交付其取消责任。
4. sender沿原Handoff端点建立原连接，传已核验并保持的宿主进程对象、连接管道、原 `InjectionEndpoint` 给 `Exchange(ticket, pipe, hostProcess, endpoint, timeoutMs, stop)`。本模块不创建管道/线程，也不OpenProcess。宿主对象缺权限、已退出、实例不符时不换PID重绑，保留待交责任。
5. Exchange使用既有 `injectionPipeTransfer`，一次预算包含读写，未完成的I/O取消并排空后返回；每ticket只有一个在途，不自行轮询重连。sender决定沿既有事件/重试链何时再投；超时/断连/认证失败/错误ACK保持pin与原ticket，禁止重新Capture替代。

`OfferReference(ticket)`是显式的**只交引用**入口：允许在没有map返回事实时把已捕获pin交给原sender，始终不生成成功AASM2。独立fixture使用它来保持不Map；生产wrapper优先走Complete。若生产提前交引用，失败返回必须通过Complete/Cancel撤销控制端候选。

ASR1只保存真实source PID/creation、TID/线程creation、pin捕获UTC、Agent session、原operation及pin ticket，捕获UTC只供原scope历史判定，不当作原API或执行时刻。`sourcePin`仅是原账本仍持有引用在已认证进程中的**复制定位符**。`originalSectionValue`只用于核对原参数来源。两者均非对象ID；名称、路径、hash、地址也不参与对象身份。

## Handoff最小共享修改边界（交主协调）

既有 `ApiTransferHandoff.cpp/.h` 不由本作者改。原worker需接以下接口，不能另建监听或新认证：

- 用实际project/sample/machine/boot初始化 `receiver.Initialize(actualScope, referenceDomain, originalEndpoint)`，domain与既有本地registry域契约一致，不复用跨capture数字ID。
- 现有 `SourceAuthenticated/SourceReady`、真实Agent session与原scope检查通过后，调用 `AdmitSource(originalAdmittedProcessHandle, actualSession)`。传原准入持有对象；本模块实际读取PID/creation并本地复制该对象。需要query、synchronize以及后续来源复制所需的 `PROCESS_DUP_HANDLE`；权限缺失如实Unknown，不另按PID寻找对象。
- ASR1请求固定 **352字节**，`size/tag`在前8字节，tag=`0x31525341`；响应72字节。旧Handoff请求缓冲当前352字节足以接收，但必须在旧结构解析前按**本次实际字节数与tag**分发，并用memcpy转成独立类型。ASR1不能落入旧kind/目标地址/版本校验，也不能用旧32字节response截断回包。原overlapped缓冲及Reply寿命由原worker保持。
- 调 `receiver.Receive(connectedOriginalPipe, request, actualBytes, originalScopeError)` 时必须显式传原来源scope/线程资格检查结果，使用ASR1冻结的source TID/线程creation/pinCapturedUtc查询原历史，并沿原规则核UTC不晚于当前worker时刻，不默认授全进程范围。Receive内部仍核原token、实际管道客户端PID、已持有的来源进程对象、creation、session、存活状态。认证失败不能制造合法map的墓碑或撤其它来源资格；认证成功但scope拒绝落终态Unknown。已认证Cancel不因范围撤销被拒，避免无法清退旧引用。
- 返回的response交回原Reply链，保持缓冲至I/O完成。`Held`只确认本端已复制并动态验证Section的独立pin；原写回复失败不丢候选、不重新复制源数字句柄。源重试相同ticket时沿已持有候选/终态回包。
- 原writer成功归档实际AASM2后，将原writer路由已持有的来源PID/creation、原包session/operation组成的mapKey、**同一个最终包**和writer返回的拥有型EvidenceRef传 `BindArchived(mapKey, packet, evidence)`。独立传入真实路由键是为了在同键坏正文/解码失败时撤旧资格，不能从坏正文补猜creation。支持归档先到与引用先到；只有严格AASM2成功返回、实际scope/来源坐标和已认证pin共同到齐才调用真实 `ApiSectionAliasObjects::RegisterBorrowed`。不临时制造raw序号、scope或默认成功状态。
- 本模块按source PID/creation/session/operation及原TID/位宽/参数来源关联；归档重复必须逐字保持完整包，实际坐标正文重复必须一致。候选原参数是采样时pin的引用；这**不能证明**内核最终映射原子消费了同一引用，跨线程close/reuse或direct syscall仍须原map/Owner证据处理。

## 资格与失败清退

`Lookup`只有Associated才给顶层`value`；其含义是**真实引用登记已与原观察及归档坐标关联**，不是已经证明视图绑定。`Compare`只对两条仍Associated的记录调用原registry真实双pin比较；Unknown/实际BOOL/LastError保留在原返回中。`registration`、firstMap/conflictingMap及冲突包均为诊断，不能绕过顶层state取旧value授资格。`viewBindingQuality/viewContinuityQuality`保持既有Unknown。

| 情况 | 源端责任 | 控制端责任 |
| --- | --- | --- |
| Capture失败或未发送即取消 | 关闭本次复制pin；原程序句柄不消费 | 无候选 |
| ACK Held | 本端pin关闭，保留ticket历史供后续Cancel | 保持独立候选；等原writer证据，或已登记 |
| ACK丢失/超时/断连 | 保留原pin及原ticket，不重新分配，不按裸数值补取 | 已接管则保持候选，重复Offer不再DuplicateHandle |
| Offer在途时Cancel | pin不能在首Write前竞态被关；收到Held后仍保留needsDelivery | 后续Cancel关闭候选并留下墓碑，不再取源数字句柄 |
| 类型不明/不是Section、复制失败、registry Unknown | 只有认证的终态Unknown/Conflict后才清本端pin | 持久终态撤资格，保存原状态/NTSTATUS/错误；不能稍后重发复活 |
| 资源不足连墓碑也无法创建 | 源继续保留pin并报告Pending | Retry而不是虚假的终态ACK |
| 同键不同ticket/元数据、不同归档包或坐标 | 原ticket的Cancel仍需原sender处理 | 永久Conflict；保存原文与矛盾，不把票据矛盾说成对象已证No |
| StopTracking/源退出/session撤销 | 先停止新Capture/发送；等待原清退责任 | 原串行worker先RetireSource或RetireAll，封接收并关闭候选 |

**正常销毁顺序必须接入原owner：**停止新wrapper/sender请求 → 原worker `RetireSource(pid, creation, session)`（全capture则RetireAll）→ 原管道收发取消/排空，原sender所有Exchange返回 → 源 `ReleaseAfterReceiverRetired()` → 销毁源账本。最后接口有在途时返回false；调用者须保留原责任，不阻断程序原API，也不通过卸载丢责任。`Outstanding()==0`表示本端pin/取消债均清；仅pinRetained=false不能代替它。不可在接收器仍可能拉取源句柄时因超时直接销毁账本，否则会重新打开ABA窗口。

控制端已登记的canonical/pin历史继续按既有registry活到其析构；撤来源后所有外部Lookup/Compare资格关闭，候选与来源进程副本立即清退。它不是仍在追踪，不需要修改原程序句柄。退休会话不能重新Admit，后来的原包或Offer不能复活；新真实会话是另一个键。

## 独立fixture与执行差额

见 `tools/behavior_analysis_validation/section_reference_transfer/README.md`。fixture只创建自有匿名PAGE_READWRITE Section、普通event和同进程局部消息管道，使用真实生产源/接收实现及原I/O helper；不Map、不执行、不远程、不注入平台API、不造成功AASM2。

最小必要执行：原唯一owner只增量构建该独立工程并首次执行八个新场景；旧本地对象1402/0不重放。共享接线完成并由原owner放行后，另做一次原map wrapper→原sender→原Handoff→实际raw writer→本接收器登记的首次必要差额，检查真实同/异对象事实、来源清退和Unknown。严格包正向关联、生产线程scope准入、源sender卸载时序、跨进程实际转交及整个P08均尚无本批运行结论。不得以本fixture的Held或本地pipe结果补成生产通过。
