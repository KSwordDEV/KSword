# 映像入口校验错误证据接线

2026-12-05，SOURCE_FREEZE／NOT_BUILT／NOT_RUN。复用原raw-native和原异常单调队列，不新增采集、coverage字段或回调。用户要求全部代码完成后再合批验证，本批未运行AST、XML、编译、测试、现场或GUI。

## 稳定接口

`NativeExceptionQueue::ObserveImageEntryFailure(const OwnerIdentity&, std::string_view processInstanceId, std::uint64_t processCreationTime, const NativePendingEvent&, NativeImageEntryRead read, std::string_view bindingRequestId, std::uint64_t bindingRevision, std::string_view validationStage, std::uint32_t validationError) noexcept`。

调用方传入已经发生的同次RPM及原事件。队列核owner／event／强进线程／binding／实际字节前缀和时钟；缺线程或原字节未存全时仅原`Missing(event.serial,false,ERROR_INVALID_DATA)`，分配失败为ERROR_NOT_ENOUGH_MEMORY，字段／序号耗尽为ERROR_ARITHMETIC_OVERFLOW。没有可保存的完整身份时不生成记录，不修改active_或observedEvents。成功使用`AssignSequence`及原链表节点splice，kind=`ImageEntryVerificationFailure`，snapshot保原事件／owner／强进程，read move进独立failure；不写异常或Continue事实。

`Project/NativeImageEntryFailureDocument.h`公开：

```cpp
Evidence::JsonValue NativeImageEntryFailureDocument(std::string_view projectId,
    const control::NativeExceptionRecord& record,
    const std::optional<Evidence::CapturedProcessImage>& image = std::nullopt);
bool ValidateNativeImageEntryFailureDocument(const Evidence::JsonValue& document,
    std::string_view projectId, std::string_view sampleId);
```

上例`control`表示`ks::cli::behavior_analysis::control`。序列化缺身份或来源不自洽返回null；验证不查询当前进程、映像、栈、环境或基线。

## Summary稳定字段

顶层固定字段：`kind/projectId/sampleId/sessionId/epoch/source/historical/observation/recordSequence/event/target/thread/exception/imageEntryRead/validation`，可选`samplingScope`沿原writer的WithNativeSamplingScope追加，不取得scope时不补造。

- kind：`native-image-entry-verification-failure-v1`；observation：`image-entry-verification-failed`。
- event：`backendInstanceId/serial`；与read内owner.backendInstanceId及event完全一致。
- target：`pid/creationFileTime/processInstanceId/processImage`；processImage无采集资料为null，存在则核同强进程。
- thread：`tid/creationFileTime/threadId/processInstanceId`；与read的强线程逐值相同。
- imageEntryRead：原`NativeImageEntryReadDocument`输出，strict复用原`ReadNativeImageEntryReadDocument`，保BOOL／即时原nativeError／实际返回前缀／QPC，不要求RPM失败：成功RPM因基线不符而被验证拒绝也可保存。
- validation：`bindingRequestId/bindingRevision/stage/error`；bindingRevision保原已知值，允许0表示普通初始image尚未显式follow转换，不补成1或授版本资格。bindingRequestId和原owner／event／强身份要求保持；error仍须为非零原值，stage保原错误阶段。
- exception：原事件`eventCode/code/flags/firstChance/address/parameterCount/parameters/threadCreationFileTime/instructionPointer/stackPointer/contextError/stackBase/stackLimit/stackAllocationBase/stackBoundsError/stackBoundsAttempted/ledgerOwned/continuationIndeterminate/capture`。参数只保前min(count,15)有效项，原可空值不补零；capture存在时保原NativeExceptionCapture全部原值，不运行异常规则或把它当有效执行上下文证明。

除了PID／TID／eventCode／validation.error／read内原UInt外，64位值与原异常数值按现有Number十进制字符串；bool/null保原类型。无instructionAddress、停止组、completion、association或continuation，附加这些字段strict拒绝。

## 登记与差额

新生产.cpp/.h已登记CLI、Qt、Light和所有直接编入ProjectNativeException.cpp的10个验证工程及对应filters（共13套），只登记，不构建Qt。原OfflineFull新增既有NativeExceptionQueue.cpp/h依赖，以调用纯值队列差额。

`NativeImageWriteArchiveTests.h/.cpp`新增`RunNativeImageEntryFailureTests(const std::filesystem::path& output)`。新固定项目三份合成档，涵盖单调队列／不改active和observedEvents／原Continuation引用／缺身份与前缀Missing／FIFO ACK／稳定字段strict／可选scope／同档字节和错误／shared历史不造association；第三份包括普通initialImageWindow、成功RPM与bindingRevision已知0，缺修订仍拒绝。无目标、RPM或机器码执行。函数已编入原OfflineFull，无新测试源。main独立`--image-entry-failure-only OUTPUT`分流已由主协调接入，全部模块Freeze再合批；本说明不授新运行GO。

共享接点已由主协调告知完成：owner多错误路径冻结与转交、ProjectNativeException格式／strict早分流及Is识别、MakeContext排除、ExecutionGroupArchive准确kind、Summary和main分流。直接采用、不复读或重复修改。ControlReport没有原失败read字段，原queue coverage和archive错误回执已足够，不另加重复投影。本模块没有写这些共享文件。
