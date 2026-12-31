# 共享节旧返回范围明确失效消费

**SOURCE_FREEZE / NOT_BUILT / NOT_RUN**。原独立四文件准备已由协调采用，本批沿原 `SectionViewContinuityReplay` 唯一Observe／成功Finish完整接线，并登记CLI／Qt／Light及四个直接编译Replay的既有验证工程与filters。未改已过Handoff／Agent、shared native projection、ProjectCommands或映像来源桥。未构建、运行工具、采样、真实Unmap／Free或提交；原ACK／双Agent／映射桥／CLI／唯一Handoff现场结论直接采用，不复验、不覆盖原first partial。

## 已有能力与新增实际缺口

原 `SectionViewContinuity.cpp::AnalyzeLifecycle` 最高只给 `PotentialInvalidation`；本批保留该接口，Replay改为成功Finish沿已有map历史调用 `ProjectSectionViewInvalidation`，补齐明确Unmap的之后资格消费。既有 `NativeSectionAliasAssociations::EndView` 需要已知原view实例／代次的可信EndFact，不能从AAIM1地址替它发明实例。原native ledger的本地撤资格也不等于跨来源归档view证明。

新函数 `ProjectSectionViewInvalidation(scope,key,mappings,lifecycle,exits)` 复用 `ProjectSectionView` 的唯一map解码、强目标、原ASR map key／EvidenceRef、完整map冲突判断。输入是原唯一reader已认证的拥有型原包和精确writer坐标，不解析JSON、查询目标、补序号、生成新视图代次或扫描档案。结果保留原map投影和每条生命周期ref／API operation及明确reason；不接收或修改原pair，因此既有真实Compare及节内／双虚拟历史区间不被删除。

## 现有正式原包可正向消费的能力

同一已认证来源的AASM2成功返回与AAIM1成功 `NtUnmapViewOfSection`，均有完整raw定位，且以下条件齐全时，输出 `UnmapReturned`、原返回范围及 `laterUseDisqualified=true`：

- map有实际成功输出base／bytes，强目标PID＋创建时间；生命周期原句柄查询目标强身份一致且TargetStable，不能用报头PID回填目标。
- 两端actor PID＋创建代次、sourceSession、sourceId／epoch／group一致；两个真实非零operation不同。operation大小、raw序号大小、包到达先后都不充当事实时间。
- AASM2原enter／return QPC有效位和数值完整，AAIM1原enter／return QPC非零有效，且严格 `map.returnQpc < unmap.enterQpc`。只比较同强actor／同Agent会话内原QueryPerformanceCounter；不拿另一来源的数值或宿主收包QPC建立共同钟。
- Unmap原RequestedBase有效且落在旧实际返回半开区间内。Windows普通NtUnmap允许view内地址；成功解除的是包含该地址的alias。不要求原地址恰等于base，也不构造释放输出长度。

输出的范围名称是 `withdrawnReturnedRange`：它是禁止后续凭旧map复用的历史返回范围，**不是实际已释放字节数或当前绑定证明**。中间即使已发生未观察的替换，旧map也不能越过这条明确有序的成功解除继续沿用；此判断没有认领当前系统view或恢复任何旧pin。另一进程的同节alias不被撤销，原节对象和以前真实pair关系仍保留。

负向只在该结束事实之后使用：API输出原 `effectiveAfterReturnQpc`，只能与原actor/session内后续事实严格比较；native输出原有证 `effectiveAfter`，后续事实须严格晚于其latest。结束前／重叠／缺有证顺序的历史查询不能按本结果倒扣资格。所有原map历史保留；同operation异正文即使换raw位置也不能用来贡献失效。

失败返回、缺输出／目标Stable、裸PID／PID复用、跨项目／采样／来源会话、缺序／重叠时窗、地址在外、同raw槽异文均不能贡献失效正向。原坐标冲突同时保留各版本；不能挑成功版本盖失败。独立无冲突结束事实仍可否定同旧返回范围后续复用。

## Free与进程退出的准确边界

`shared/evidence/ApiMemoryLifecycleFields.h` AAIM1明文契约：Free保存原请求base／bytes／freeType，成功也没有OutputBase／OutputBytes，decoder禁止这些输出位；`ApiMemoryLifecycleObservation.cpp::Complete` 只给Allocate／Protect取输出。故即使Free成功／MEM_RELEASE或DECOMMIT，也只输出 `FreeActualRangeUnavailable`，不按size或0补整view释放。未来最少缺口是原Free调用安全保留成功后的实际输出base／bytes及有效位、同步归档与严格解码；或由已有原native桥给出真实查询实际范围、完整强目标和独立顺序依据。当前不改Hook／格式，也不借image登记页撤资格的local范围冒整个mapped view释放。

进程退出复用既有 `NativeImageLoadObservation` 公共类型，`SectionViewInvalidationExit` 须来自原来源桥严格回读，绑定本sample的完整native owner／backend event、Verified强目标、真实 `ProcessExit`＋`EXIT_PROCESS_DEBUG_EVENT`＋实际exitCode（0合法），还须独立Validated归档身份。owner.Close、observer ended、采集EOF、Cancel均不能当退出；来源桥的owner-local Verified不能单独升级归档认证。

退出只影响同强目标的全部旧返回范围，且map `returnedAt` 与退出 `at` 必须各有原时钟证明ref、同一可信归一域并严格map完成早于退出。现有Replay没有生成map `returnedAt`，native桥也不能用event serial／anchor或接收顺序补共同时间；缺这些时输出 `OrderUnknown`。此接口可消费已有真实退出与独立时序，但当前产品caller尚不能提供整套归档时序，不冒已接通。不同创建代次的同PID退出不撤旧map。

`laterUseDisqualified=false` 仅表示本次没有可用的明确负向材料；所有结果的currentBinding、continuity、sharedBacking、contentVersion、execution都保持Unknown，true也不证明内容传播、COW或执行。它不把原map发生历史改No，也不向原owner免除保护／恢复债。

## 实际生产接点与机器schema

原唯一 `SectionViewContinuityReplay::Observe` 保存同次strict callback的AAIM1整包、完整EvidenceRef和原元数据readerCreation。坏AAIM1声明也保留，以便同raw／operation异文不能挑成功版本；Observe阶段始终RawOnly。原检查点整段成功、完整终段history及scope校验后，Finish才核对AAIM1 actor有效位与原readerCreation一致，交typed函数继续核同map强actor／session／来源／目标和原QPC。未借history里的名字或根PID补目标。

`SectionViewReplayResult.invalidations` 与原views／pairs／sources同笔成功快照发布。`SectionViewReplayDocument.views[].invalidation`、原 `sources[].sourceDocument.sectionViewMigration.invalidation` 及候选的 `firstViewInvalidation`／`secondViewInvalidation` 共用同一个schema投影；没有第二来源文档。schema为 `section-view-invalidation-v1`：`mapKey`／`mapping` 保原强键和完整坐标，`laterUseDisqualified` 及 `impacts[].evidence/operationId/effectiveAfterReturnQpc/withdrawnReturnedRange/reason` 保每条原结束事实和生效边界。当前native退出没有共同clock，`processExitOrder=null`；Free没有实际范围，`freeActualRange=null`。所有binding／continuity／COW／content／execution字段仍null。

`ApiTransferCandidateWindow` 复用原copy/stage/commit事务；Qt／Light现有已分类Accept与未分类回调均自然进入Observe，未加读循环或UI。shared projection和ProjectCommands现有 `WithSectionViewMigrationCandidates` 已自动携字段，无须修改协调独占两文件。后到成功history指针仍沿原cursor刷新来源，ref／SHA／native前缀不变；无新快照复用，取消或失败不提交任何新资格。当前native退出不接无证肯定，仍保上述精确缺口。

## 最小新差额入口（未执行）

同目录 `SectionViewInvalidationTests.cpp` 改为无main的新纯值函数，只由OfflineFull唯一新flag调用：成功Unmap及原历史保留、失败／跨scope-session／RawOnly／PID复用／缺序／范围外／raw或operation矛盾、Free无实际范围、退出缺序／有证／PID复用、无结束不授连续性。这些新断言此前未运行，不调用旧迁移纯值、ASR8、consumer17或映像19／21。

`tools/behavior_analysis_validation/section_view_migration/SectionViewMigrationTests.cpp::InvalidationCase` 新建一个明确synthetic项目，经正式CommitApiCheckpoint／ReadApiCheckpoint／ReadCommittedApiPacket连续读三个API检查点：两map→失败Unmap及无输出范围Free→成功Unmap及终段history；history来源和Compare用原serializer。另写一条原NativeExecutionObservationDocument并走实际strict shared consumer。只核新失效差额：一个alias之后资格撤销、另一alias失败负控／Free缺口、历史pair仍在、canonical原raw/op/return边界、原native前缀迟到刷新／无新增快照复用，以及取消／坏后缀失败保成功结果。没有假活owner、测试专用认证旁路、真实共享内容访问或Unmap动作。

```text
Ksword5.1/x64/Release/BehaviorAnalysisOfflineDeltaFull.exe --section-view-invalidation-only <仓库绝对路径>/Ksword5.1/x64/Release/BehaviorAnalysisSectionViewInvalidationValidation/first
```

目录必须绝对且不存在，拒绝覆盖。复用固定 `tools/behavior_analysis_validation/native_delta/OfflineDeltaFull.vcxproj`，IntDir为该工程 `x64/Release/OfflineFull/`，EXE仍统一Release；不新建运行副本或测试工程。原owner后续另获运行GO后只需适用一次增量／本新flag，之后必要产品整合；本次仅源码和静态，无预填PASS／检查计数，无新增运行配置或产物需清理。

本轮实际静态：限定25路径 `git diff --check` 通过（只有现有CRLF转换提示）；25路径UTF-8／尾空白／本地include检查通过，七工程及对应filters共14份XML解析、每工程唯一新生产cpp／header登记与filters一致、文件路径存在、纯值只进OfflineFull及唯一flag分流检查通过。未编译或运行C++，静态结果不代生产消费运行结论。本批共七工程：CLI、Qt、Light、OfflineFull、ApiTransferCandidateWindowValidation、BehaviorAnalysisCrossProcessEvidenceGraphValidation、NativeEtwControllerTests；没有扩编其它工程。
