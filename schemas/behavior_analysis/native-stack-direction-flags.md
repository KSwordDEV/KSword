# 栈效果修订11：方向标志

2026-12-05：SOURCE_ONLY／NOT_AST／NOT_BUILT／NOT_RUN。代码批次全部完成后才集中验证。

修订11在原v2效果正文追加操作42（CLD，精确字节FC）和43（STD，精确字节FD）。真实pre flags和post flags均完整时，DF（0x400）进入defined掩码，其它原架构比较位保持；全GPR、下一RIP仍核对。两条指令没有内存访问、返回槽写、RSP中间变化或CALL/RET转移，不授执行或攻击资格。

新采集显式选择decoderRevision=11，原效果serializer、strict decoder、向量正文外层修订范围及schema同步。修订1..10对CLD/STD仍Unsupported；旧档不重解释。未实施前缀形式、额外尾字节仍拒绝。TF/RF保持原调试交付语义，不作为方向指令修改位。

该补全使字符串写前设置DF可保留原确定性链路；MOVS/STOS由独立字符串模块提供实际写窗口和完成证据，REP继续遵守运行时当前拒绝，不能由本模块推断批量完成。

必要新差额源码复用原NativeStackMixedPrefixValues工程中的NativeStackExtendedLoads.cpp，独立参数`--direction-flags-only`提前返回，不进入旧组。仅合成CPU输入、strict往返、旧修订和缺失/篡改字段拒绝；没有目标、采集或指令执行。当前未运行，无PASS或检测率结论。

同入口还使用现有Facts夹具建立一次合成CALL前置，再经STD/CLD保存原帧并逐条ordered strict replay；确认方向标志变化不伪造写槽或转移，也不意外退休帧。它属于本批DF链路差额，不复跑旧混合前缀矩阵。

原`Invoke-VectorStage.ps1`的`MixedPrefix`阶段现允许显式`-RunFlags @('--extended-loads-only','--direction-flags-only')`数组，合批时同一次必要构建后分别执行两个新入口，不默认重跑旧混合前缀。这里只准备入口，不构成当前执行指令。
