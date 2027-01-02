# KswordSandbox 原文规则产品接入

`import_sandbox_rules.py` 将完整来源文档保存在正式profile的 `sandboxOriginalRules.document`。C++ 原文引擎直接准备声明条件，API、ETW和网络的同记录字段共用求值出口；不执行来源C#。Python仅用于开发期生成产品数据，不进入采样或运行时，也不执行安装脚本。下文六条 `api.call` 转换作为旧profile兼容分支保留，同源原ID存在时由原文引擎优先。

正式规则文件为 `Ksword5.1/Ksword5.1/profiles/behavior_analysis_api_rules.json`，当前版本 `ksword.api.behavior-presets.v4`。原自有规则保留，新增独立 `sandboxRules` 表，由 `LoadApiPresetDatabase()` 一并准备和冻结摘要。六条已接入的 API 分支为：

| 源 ID | 当前 API 分支 |
| --- | --- |
| `process-injection-memory-primitive` | 内存写入／映射 API 引用线索 |
| `process-injection-thread-or-apc-primitive` | 线程创建／APC API 引用线索 |
| `process-hollowing-signal` | 解映射／上下文／恢复 API 引用线索 |
| `anti-analysis-window-or-tool-check-api` | 进程／模块／调试查询 API 引用线索 |
| `thread-context-hijack-injection` | 上下文 API 引用线索 |
| `anti-analysis-parent-process-check-api` | 进程信息／进程枚举 API 引用线索 |

这些是单次 API 引用条件，不能据源规则标题推断跨进程注入、完整空洞化链、退出门控或真实执行。原中英文摘要保留在 profile 的 `source` 对象中，产品显示释义明确限定为规则线索，不把原摘要里的 R0 声明移植成 API 来源事实。

## 来源与支持目录

明确来源目录为仓库同级 `../KswordSandbox`，通过 `--source-directory` 显式指定。工具只读以下三个文件：

- `rules/behavior-rules.json`
- `src/KSword.Sandbox.Core/Rules/RuleEngine.cs`
- `src/KSword.Sandbox.Core/Rules/BehaviorRule.cs`

已审阅解释器与模型原字节 SHA 固定在工具中；改变解释器必须重新审阅。当前来源基线提交 `79525023f5c0373a6d31bbca896db2db9b7be5f4`，内嵌版本 `2026-07-12-v31-noise-sampling-boundary`，文件 SHA `65134e89e199340e342c8e241a229eb4063653ec57bd48d69f9a597f3ba61337`。基线提交标识不认证任意后续工作树；每次生成另记实际原字节 SHA。

sandbox-rule-support.json 记录旧转换器的范围：601条原ID中6条有兼容 `api.call` 分支，595条未转换。该目录不代表新原文引擎的支持状态。新入口直接保留601条原声明，包括JSON小数边界的原数字token；三端目录逐条显示原条件和准备诊断，运行时另外报告Unknown、不支持声明和预算耗尽。ETW复用原TDH已采标量，网络复用原归档流元字段；不采集的Security日志、外部相关性或预聚合字段不补值，Agent生命周期不替代样本业务。来源目录找不到许可文件时如实记录 `not-found-in-local-source`，不虚构许可文本。

## 同源规范化和噪声前提

`ReadSandboxApiObservation(packet, verifiedReturn)` 只接受现有分类器识别、独立协议确认有返回的 Strong 业务包，并要求同包非零 PID、TID 和来源会话。控制、覆盖、就绪、健康、Raw、Fake、入口及无来源身份包不能进入该分支。`sandbox.eligible` 仅表示这个业务来源准入，不表示恶意、样本归属或操作成功。

`ksword-api-call-v1` 规范化对应一条同源 `SandboxEvent`：`eventType=api.call`，`source=ksword-api-call-v1`，`data.api/operation/operationName` 为本次精确导出名，`data.details` 为同包归档摘要。该规范化不接收或转发外部 `behaviorCounted`、样本归属、collector状态或序列摘要，也不从后续进程快照补齐它们。没有这些元字段不表示已验证调用方绝非采集器或已验证外部样本关联。旧转换器拒绝缺少契约的条件；原文引擎按缺字段Unknown及原AND/OR/exclude关系处理，不删除条件。API顶层Path只来自同包已采文件／注册表路径，导出模块名不作为被操作路径。

API 三个字段是同一次导出的不同源字段别名，不是把多条事件合并为一条 operation；`sessionIdentity` 与 `tid` 同包发布，规则不跨事件读条件。源字段和 ASCII 模式均按明确 ASCII 小写匹配，不引入不同 Unicode／正则语义。

旧摘要没有独立完整长度位，因此 `sandbox.details` 有前缀时为 `Quality::Truncated`，没有可用值时为 NotCollected。正向、否定及排除比较都保留 Unknown；不能用字符串 NUL 结束假装完整。父进程查询规则仍保留 details 分支，与 API/operation 之间按原 OR 求值：已知 API 为真时能确定命中，不能满足它的调用不会因未知 details 被误判为真。

## 语义事件

原规则大多按 `process.start`、`registry.set`、`file.created`、`http.request`、`dns.query`、`process.remote_thread` 等类型声明。`KswordCLI/BehaviorAnalysis/Rules/SandboxSemanticEvents` 把一条成功的 API 调用或内核 ETW 事件换算成对应类型（`source=ksword-semantic-v1`），在原事件求值之后用同一套原文规则再求值一次；同一规则只保留一次命中，诊断里的 `semanticEvents` 列出换算出的类型与命中数。换算只用同一条记录的字段，缺少的保持未采集；外部采集器专用的噪声标记写成明确不存在。

ATT&CK 技术名称与战术归属在 `shared/evidence/AttackCatalogData.cpp`，由 `import_attack_catalog.py` 从 attack.mitre.org 生成。

## 全命中与兼容接口

`ApiPresetMatch::behaviors` 是同一原包的全部确定真命中，包含自有规则和独立沙箱规则。`ApiPresetMatch::behavior` 继续保存原顺序首条摘要，`ruleId/rawSequence/sourceSequence/api` 不变。没有扩大或重复原包行数。

`ApiPresetBehaviorDocument()` / `ApiPresetBehaviorsDocument()` 提供共享 JSON 纯值投影。每条命中的 `source` 包含 `id/version/ruleId/fileSha256/scope` 并保留原 `source` 全对象。CLI 项目规则回放的 `matches[].behaviors`、原包详情的 `rows[].rule.behaviors`、活采和终态的 `rules.latest.behaviors` 及 `rules.recentBehaviors[].behaviors` 均消费这个完整数组，不在终段退回只剩一条摘要。原有 `behaviorMatches` 仍按带行为的原包行计数，32 行窗口的截断语义不变；每行内部全命中不裁掉后续规则。

Qt／Light的现有规则目录和详情已消费完整原文声明及全命中数组；ETW／网络命中绑定独立lane/segment/sequence，保留原事件。源码接线不构成GUI或真实输入覆盖的验收结论。

## 再生成

从仓库根目录调用，输出必须是尚不存在的显式新文件：

```powershell
python -B tools/behavior_analysis_rules/import_sandbox_rules.py `
  --source-directory ../KswordSandbox `
  --output-catalog tools/behavior_analysis_rules/generated/sandbox-rule-support.json `
  --output-profile tools/behavior_analysis_rules/generated/sandbox-api-profile.json
```

输出profile保留当前正式自有规则、六条兼容 `sandboxRules` 及完整 `sandboxOriginalRules`，不会向运行中采样热更新。转换器对不能完整转换的旧分支保留原因；原文组不按转换结果裁剪，C++按原any/all/exclude及字段质量独立准备和求值。退出码0表示成功生成，2表示输入或版本错误。已有profile必须显式传 `--replace-profile` 才能覆盖；语言包不经过本工具。

构建、必要规则验证及完整流程由Sol执行；声明数量、实际输入覆盖和真实流程通过分别报告，不用目录装载成功替代运行结论。
