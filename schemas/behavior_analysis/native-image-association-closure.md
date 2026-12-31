# 映像关联源码闭合与共享接点

2026-12-05，SOURCE_FREEZE／NOT_BUILT／NOT_RUN。生产改动仅在`Detection/NativeImageWriteExecutionAssociation.{h,cpp}`和`NativeImageEntryByteComparison.cpp`；既有源文件已在CLI及共用工程登记，本批未新增生产编译单元、命令或参数。

## 已实现

- `FindSource`绑定canonical原段的ordinal、sequence、offset、block、end和SHA，以及原project、完整owner、强进线程和event。`WithNativeImageWriteExecutionAssociation`通过该入口取结果，不再凭ordinal投影。
- 同一原write键后到重复时，当前工作快照的既有派生关系也标`conflicting-write`并撤去关联资格；后到记录即使未完成也不能绕过冲突核对。原已发布快照不变，后到mapping证据不能借`controlSourceLinked`复活这个关系。
- 任一次`Consume`异常使builder永久不可发布；不能用旧watermark或complete标志提交部分journal／索引。正常追加、取消和零新增复用原语义。
- follow的bindingRevision必须精确等于原转换修订；后续重绑不能继续消费前次follow。
- 普通image或关系缺失时仍输出本事件读取状态。实际请求1..16字节；旧缺字段不补读取，不从follow基线借字节。只有有效原关联才比较本次实际返回前缀与原after的交集。

## 共享owner准确整合要求（本模块未修改）

`NativeDebugOwner::Impl::VerifyBoundSite(NativeImageEntryRead*)`已经在转换后的真实入口执行同次`ReadImageEntry`，但字节不相等／RPM失败时返回`image-execution-entry-bytes-changed`；`AdoptBreakpointHit`在随后退休并返回的分支未发布这份本事件观察。该问题属于共享owner错误收尾，不能在历史读侧用旧基线补救。

主协调须在原持有事件内、退休销毁binding前冻结已有RPM观察和验证错误，沿原停止／错误回执保存。须保原owner四键、强进线程、event、精确地址、实际requested／transferred／bytes、BOOL／即时Win32错误和原QPC状态。不得重复RPM、补零、把基线当本次读取，或把失败观察包装成有效执行关联。

只有原DR命中及停止组实际被接纳，才能沿原`execution-enter-attempt`归档；若原接纳失败，应沿原错误停止证据保留观察并扩展相应strict格式，不能仅为保存字节伪造enter。验证失败仍撤旧资格；原事件Held、退休、DR／TF／页保护恢复债和首错误保持，由同owner继续清退。2026-12-05源码接点已完成：原Adopt在已RPM的校验拒绝、成员核对或建组失败时，将同一次读取沿原异常ACK队列交独立`native-image-entry-verification-failure-v1`保存，strict与历史摘要分流，不发布enter；尚未构建／运行，实际失败事件保存及控制恢复未验。

普通映像页COW恢复继续遵守现有`NativeImageWriteProtection`请求／回读及原页恢复账，不更改原页保护请求，不取消COW核验，原首失败样本与暂停项不恢复。当前方案不授映射／内容连续性、CPU取指字节或恶意性。

## 合批差额接点（未运行）

`tools/behavior_analysis_validation/native_image_write_execution_association/NativeImageWriteArchiveTests.{h,cpp}`新增`RunNativeImageAssociationClosureTests(output)`，复用现有OfflineFull已经编入的生产依赖和该源文件，无新增工程登记。函数使用新固定项目，写入6份合成记录，独立重开strict／共享历史，覆盖新行为；不执行目标或字节，不调用旧26／archive9／entry17／initial12等组。

共享`native_delta/OfflineDeltaFullMain.cpp`已由主协调在旧组之前接入`--image-association-closure-only OUTPUT`与`--image-entry-failure-only OUTPUT`两条独立分流。固定输出分别为统一Release下`BehaviorAnalysisImageAssociationClosureValidation/first`与`BehaviorAnalysisImageEntryFailureValidation/first`，必须为不存在的新目录。所有模块最终Freeze后由原唯一owner合批执行；本说明不构成新运行GO。

未来owner失败接点的差额由共享owner整合者一并补齐，不用本合成文件差额冒充实际控制／恢复通过。用户原话继续保留：「接下来这句指令在上下文压缩中不可丢失：先完成堆栈溢出检测、跨进程迁移检测、映像踩踏的cli部分，当且仅当cli能达到验收目标后才开始迁移到图形界面。」三项CLI整体验收仍未闭合。
