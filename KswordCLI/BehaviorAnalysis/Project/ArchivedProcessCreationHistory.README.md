# 普通进程创建归档历史

第二遍读取只在本页合格创建行中按目标 PID 选取候选。重复目标保留全部报告，同 PID 不同代次仍计入复用诊断。两遍原始校验和前缀读回保持不变。[离线核对](../../../docs/CLI-stack-descent.md)

## 跨页核对创建关系

```powershell
KswordCLI.exe analyze api-evidence process-history --project PATH --sample UUID --lineage --limit 1 --json
```

用上一页的 `nextAfter` 作为下一页的 `--after`。分页只选择显示的创建行。加上 `--lineage` 后，读侧会在同一项目、同一样本内核对全部已封段的普通创建报告，包括本页之前的前序和之后可能重复的报告。每一段的 raw SHA 都要在两遍中一致。省略开关时保留原输出。

例如，A 创建 B、B 创建 C，查到第二行时，`lineage.observedCreationCount` 为十进制字符串 `"2"`。`edges` 从最早观察到的创建排到本行，每项有 API 名、创建方 source、目标 target 和原记录 evidence。可按段号、raw 和源序号、偏移、会话及段摘要复核。

前一条的目标 PID 和创建时间须同时等于后一条实际创建方的 PID 和创建时间。创建方时间还要与该包的读侧身份一致。创建必须成功，创建方、目标对象、该包报告三个时间非零且依次不减。相邻两条的 raw 和源序号均须递增，报告时间允许相等。仅 PID 相同但创建时间不同的进程不能关联。请求的父进程、继承的父进程和控制器回执都不能代替创建报告。

| lineage.status | 含义 |
| --- | --- |
| creator-not-observed | 只有本行一条可核创建，未找到创建该创建方的同代报告。 |
| linked | 至少两条唯一创建可依次核对。计数包含本行。 |
| incomplete-archive | 缺终段。原有已核前缀仍可读，CLI 返回 6。 |
| ineligible / ineligible-predecessor | 本行或前序缺少有效返回、强身份或可核时间，或同一 PID 声称创建自身。 |
| ambiguous-target | 链中任一目标实例有多份报告，即使来自同一创建方也不选择。 |
| order-unverifiable | 前序与后续的原始序号或报告时间顺序冲突。 |
| depth-limit / index-limit | 单链超过 128 条，或该样本目标实例数或段数超过 65536。 |

除前两种状态外，创建计数为 null，edges 为空，不给出截断的链。坏档或两遍核验冲突按原错误路径返回。唯一性只针对能解码并给出目标强身份的归档记录。未解析包数及采集质量仍看顶层字段。计数描述这份档内可核的创建次数，不表示从用户选择的根开始的实际深度。`lineage.userSelectedRoot` 和 `lineage.automaticContinuation` 均为 null。后续 API 和控制器接续回执各自保留在 `followup` 和 `followup.admissionReceipt` 中，创建关系不能证明接续成功、线程执行或覆盖完整。

## 接续回执和时间

`followup.admissionReceipt` 单列终段控制器的原始陈述。只对身份和时序可核的 ANPC1 普通进程及初始线程创建记录进行关联。先按创建段号、原记录序号定位唯一候选，再核对项目、样本、代次、会话、源序号、操作号、请求时间、双端 PID 和 TID 及各自的创建时间。原始创建投影必须与回执内原件一致，授权和冲突标志也必须相符。保留终段号、原段摘要和从零开始的回执下标，便于在 `captureIntegrity.transferHandoff.admissions` 中核对。

| status | 含义 |
| --- | --- |
| no-terminal | 归档只有已核前缀，尚无终段 |
| not-applicable | 创建类型、强身份或时序不足以关联 |
| not-recorded | 未记录接续回执或明确未启用 |
| not-found | 回执数组中没有对应的原包坐标 |
| ambiguous | 多条记录指向相同坐标，无法唯一选择 |
| inconsistent | 原件、身份、状态或退出证据不一致 |
| matched | 证据已与本行唯一对应，接续结果另看 processFollowState |

只有 matched 才显示原始状态、错误码和阶段。queued 仅表示请求还在队列中，failed 为失败，agent-ready 是控制器的就绪回执。只有原失败明确记载目标已在准入前退出，且同代目标的等待、退出查询、错误和 Ready 状态相符时，才给出 `targetExitedBeforeAdmission=true`。缺少退出码时保留 null。关联成功并不证明接续成功，控制器的 Ready 也不能代替目标端的独立行为。原 `followup.ready`、`automaticContinuation`、`threadExecution`、`completeCoverage` 不变。

目标退出检查可能发生于 `initial`，也可能发生于原 owner 准入流程已推进到的 `owner-armed` 阶段。这两种原始失败阶段均可关联；阶段名称本身不证明 owner 或 Agent 已设防，`targetExitedBeforeAdmission` 只表示完成接续之前已退出。其它阶段、Ready 冲突、等待或退出证据不一致仍拒绝关联。

`creationToReport100ns` 取父进程创建报告包的 FILETIME 减子进程对象创建时间。`reportToFirstObservedApi100ns` 取归档顺序上第一条合格子进程 API 包的 FILETIME 减父报告包时间。单位均为 100 纳秒，缺端点为 null。两者均不能衡量控制器延迟、进程寿命或真实首条指令时间。

## 控制器观察时间

```powershell
KswordCLI.exe analyze api-evidence process-history --project PATH --sample UUID --controller-timing --limit 1 --json
```

`--controller-timing` 可与 `--lineage` 同用。它只在 `followup.admissionReceipt` 增加 `controllerTiming`，不改变匹配状态、分页及退出码。只有原有强身份、原始创建包、段与记录坐标及终段回执都核对成功的 `matched` 行才读取对应的时间对象。旧档、无终段、冲突、歧义、缺对象或格式不符时该值为 `null`。省略开关保留原输出。

有效对象保留原始 `clock=qpc`、`frequency`、`observerEnteredQpc`、`observerEnteredUtc100ns`、`observationProcessingQpc`、`receiptDeterminedQpc`。观测值为正十进制字符串或 `null`。以下间隔以 100 纳秒为单位，等时为 `"0"`。

| 字段 | 起点和终点 |
| --- | --- |
| `reportToObserver100ns` | 原包 `source.timestamp100ns` 至观察器入口 `observerEnteredUtc100ns`，均为 FILETIME |
| `returnToObserver100ns` | 同次采集的原创建调用 `creation.returnQpc` 至 `observerEnteredQpc` |
| `observerToProcessing100ns` | 观察器入口至开始缓存原始观察 `observationProcessingQpc` |
| `processingToReceipt100ns` | 开始缓存原始观察至独立记录的回执确定时点 `receiptDeterminedQpc`。当前生产记录缺该终点，间隔为空 |

每个间隔独立核对。QPC 先求计数差，再按归档频率向下取整换算，和 FILETIME 分开。缺端点、倒序、缺 QPC 频率或换算溢出的相应间隔为 `null`。不读取查询机器的时钟。观察器入口不能确定传输到达时刻，缓存原始观察也不能确定接续的起止时刻。以上间隔均不能直接解释为传输延迟、接续耗时或子进程寿命。

## 历史读取边界

`ReadArchivedProcessCreationHistory` 只读同项目、同样本的 Primary cooperative API 封段，逐段调用现有 `ReadApiCheckpoint` 并逐条调用 `ReadCommittedApiPacket`，包含没有行为分类的普通调用。创建行只来自同包严格读取成功的 ANPC1 或 Win32 APC1，不以摘要文字补身份。ANPC1 的真实 creator、requested parent 与 inherited parent 分别保留；APC1 未采的 parent 保持 null。

`after` 是排他的原 raw `recordSequence`，`limit` 为 1..128。首遍核连续前缀并只保留当前页创建行；第二遍对每条当页创建行所属段逐段比较其首遍 SHA，同时核对同一末段 SHA 与水位，再聚合该页目标的实际后续 API。末段 raw SHA 不覆盖其它段字节，不能代替创建行所属段的比对；本函数保留的是当页创建原文及本次逐段核验得到的后续观察，不提供整个项目文件的原子快照。每行保留段号、原记录序号及偏移、源序号、会话、SHA、原标志、进程及初始线程创建时间。实际下级创建位置最多保留 128 项，同时给出总数和截断标记；调用者可按该位置的 raw 序号查下一页。嵌套包装器对同一目标的创建不会成为一个下级跳点。

后续观察 `followup.count` 要求目标强 PID+创建时间一致、子 API 包的原 FILETIME 数值不早于目标对象创建及父创建报告包、raw/源序号均严格在父报告记录之后。此严格条件保持原行为。`creation.target.creationFileTime` 是原进程对象创建时间；创建行 `source.timestamp100ns` 和子 API 包 `timestamp100ns` 来自生产侧构包时的 FILETIME，不能当成精确的系统创建/退出时刻或归档收到时刻。`first/last` 是符合严格条件的归档顺序首末，不是时间最小/最大值。顶层 `timeAndOrderSemantics` 明确这些来源。

三个新增诊断各自比较原值：

| 字段 | 条件 |
| --- | --- |
| `beforeObjectCreationCount` | 子 API 包时间非零，且小于目标对象创建时间。 |
| `afterObjectCreationBeforeReportCount` | 子 API 包时间非零，且大于等于目标对象创建时间、小于父创建报告包时间。子进程可能在父报告形成前已经存在。 |
| `recordOrderNotAfterReportCount` | 子 API 的 raw 序号或源序号不严格大于父报告记录；即使子 API 包时间缺失，这个已知序列比较仍可计数。 |

诊断只处理与本行强目标一致的包。`orderingDiagnosticsAvailable=false` 表示本行缺身份、创建失败或原创建时序不可核，三个新计数保持 null。子 API 包缺时间时不计入两个时间计数，仍保留 `timeUnverifiableCount`。等于对象创建时间不属于“早于对象”；等于父报告包时间且两个序号严格在后时，仍可进入 `followup.count`。时间诊断与序列诊断可能重叠，不得相加当作独立事件总量。FILETIME 数值顺序也不证明因果或排除系统时钟校准。

旧 `beforeCreationCount` 与 `before-creation-observed` 状态保留兼容：它们表示在子 API 时间非零时，原“序列不在父报告之后、时间早于父报告、时间早于对象创建”条件之一成立的合并拒绝，不能一律解读为“目标对象尚未创建”。复用 PID、缺时间、缺创建方或目标身份、创建失败、创建时序不可核以及档内未见仍按原字段分别显示。初始线程只有同一线程创建时间的严格来源才计入 `sameInitialThreadIdentityApiCount`，仅 TID 相同记为 `initialTidWithoutCreationCount`。这些是归档观察，不推断 Ready、自动接续、线程执行、完整覆盖或因果；本查询也未采到退出时间。

首段缺失返回 NotFound；中途遇缺下一检查点时停止且返回 `archiveState=verified-prefix`、`archiveComplete=false`、`nextCheckpointMissing=true`，不跳号，也不声称后面没有其它段。`archiveComplete=true` 仅表示原终段检查点已核验，采集质量仍保留在原 `captureIntegrity`。任何已有段损坏、前缀改变、取消或资源失败均不替换输出。该实现不读取现场，不改采集或控制；构建及离线验证由本批整合与测试作者统一执行。
