# Section本地引用登记（独立源码模块）

本版仅新增 `ApiSectionAliasObjects.cpp/.h` 及本文。供原capture worker串行持有已经从认证强来源可靠复制到本进程的Section引用；没有修改现有产品、工程、协议、map trampoline或runner。源码交接不表示构建/运行通过，不声称完整P08。

## 前置依赖与所有权

- 原owner先完成端点认证、来源PID/creation及sourceSession核验、project/sample/machine/boot绑定和原EvidenceRef核验。接口不接受 `authenticated=true` 或外部请求；结构检查不是认证。禁止把远端句柄数字包装成本地HANDLE，禁止依据裸PID开进程。本模块不执行网络传输、源端pin生成、ACK或源端清退。
- 原capture为本registry分配唯一非空 `referenceDomain`，调用一次 `Initialize(scope, domain)`。域必须区分同采样内不同捕获registry；采样/域之外数字ID无身份意义。没有Reset/清空/淘汰接口。
- `RegisterOwned(map, std::move(localPin))` 消费项目既有 `ks::r3::common::UniqueHandle`。成功登记或保存矛盾时保留该pin；其它失败/Unknown自动关闭本次输入，调用方不得把借用引用重新包装成拥有者。
- `RegisterBorrowed(map, localPin)` 仅在当前进程内部 `DuplicateHandle(..., DUPLICATE_SAME_ACCESS)`，不关闭原借用柄、不继承。调用期间原引用必须保持；源端原pin/ACK责任仍归原owner。失败或Unknown不能当作已收到可靠登记ACK。
- 每个map各自持有独立pin；首次对象的canonical pin及矛盾引用均保持到registry析构。调用方先完成原capture所有比较/归档，再结束registry；不得让句柄数值逃逸给其它线程或纯值模块。

## 精确接口与事实边界

`ApiSectionAliasMapReference` 包含强来源 `sourcePid/sourceCreationFileTime/sourceSession/mapOperationId` 和拥有型原 `EvidenceRef`；project/sample在EvidenceRef与初始化scope中严格对应。map键包含来源会话，操作号不跨会话合并。同键完全相同原文且实际引用比较为同对象才是Duplicate；原文或真实对象矛盾永久Conflict，首次原文与全部能保存的矛盾原文/引用保留。已知原文矛盾在查询前锁存；后续查询或真实资源失败仍保留冲突并标 `conflictDetailsIncomplete`，返回具体失败状态及 `conflictLatched`，重发不能清除。

只对已持有的本地引用动态解析并调用已加载 `ntdll!NtQueryObject(ObjectTypeInformation)`，复用项目签名/信息类与SDK `PUBLIC_OBJECT_TYPE_INFORMATION`。严格检查原返回长度及TypeName边界，只验证类型恰为Section，不查询对象名。NT失败、API不可用或畸形返回保持TypeUnknown，原NTSTATUS/ReturnLength/容量及解析错误独立返回；明确其它类型为NotSection。缓冲按实际需求增长，只有真实ULONG/容器容量或分配失败才返回对应状态。`GetHandleInformation`不参与类型验证。

只从已加载Kernelbase动态解析 `CompareObjectHandles`，不增加Kernelbase导入库，不猜Kernel32导出。TRUE为Yes；FALSE且实际 `GetLastError()==ERROR_NOT_SAME_OBJECT` 才为No；其它FALSE（含错误0）和API缺失均Unknown，保留实际错误。比较本身不要求对象特定访问权限；本模块不会为比较增加权限。官方语义依据Microsoft Learn的 `CompareObjectHandles (handleapi.h)` 与 `NtQueryObject (winternl.h)` 文档。

登记为新对象时，必须与每个既有canonical明确不同；任一关系Unknown且未找到已证相同canonical，就返回CompareUnknown，不分配猜测ID。首个canonical尚未进行双引用比较时，comparison保持Unknown，但本地类型已验证。相同对象复用本registry的opaque `sectionObjectId`；每个map另有独立opaque `referenceId`。ID均由计数分配，与句柄值、名称、路径、内容hash和内核地址无关；计数耗尽显式CounterOverflow。

`Compare(firstMap, secondMap)` 要求两个不同的已登记map，总是对两项各自仍持有的真实pin执行系统比较，不从objectId相同/不同推导结果。输出两项完整拥有型值及本次comparison；冲突项仍可比较真实对象，但status保持Conflict。`Snapshot(map)` 按值返回首次值与所有已保存矛盾。输出不含HANDLE或外借指针。

`comparison.sameObjectVerified`、`value.viewBindingQuality`、`value.viewContinuityQuality`独立。本版后两者始终Unknown：同对象比较只证明两份所持引用指向同一对象，不证明这份源pin与原map调用绑定，也不证明映射到整个写/执行窗口无ABA。源端在原调用时pin、绑定证明、映射代次/解除/重映射连续性及原map参数保持均待主协调另行整合。

## 纯值交接与未整合范围

纯值消费者可复制 `ApiSectionAliasObjectValue` 的scope内对象ID、域、引用ID及原EvidenceRef，并使用 `ApiSectionAliasObjectPair` 的实际比较结果。本模块不依赖或修改 `Detection/NativeSectionAliasAssociation.*`。适配其ObjectFact时，原owner须先把本次真实比较归档，使用比较自己的EvidenceRef；原map EvidenceRef不能冒充比较已归档坐标。来源Validated、view实例键、时间/offset、绑定和连续性证明均由各自真实生产者提供，不能从本模块返回成功补造。

无固定容量/自动淘汰；真实容器、内存或计数失败分别返回CapacityExceeded/ResourceFailure/CounterOverflow。ReferenceCount只统计已登记map；ObjectCount只统计canonical，不包含失败输入和矛盾附加pin。原owner负责处理这些返回并决定原事务是否仍未完成。本模块没有进程枚举、OpenProcess、对象全局枚举、新线程、外部请求解析、控制/恢复目标、磁盘写入或生产接线。

本批未build/test/run、未生成验收记录、未commit/spawn。工程登记及适用构建/验证由主协调和原唯一执行owner在后续整合承担。
