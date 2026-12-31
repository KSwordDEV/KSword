# 来源规则正式发布契约

当前四Sigma增量已整合、统一构建并完成唯一新增差额，结果为 **SOURCE_RELEASE / PASS_SIGMA_SOURCE_RELEASE_DELTA**。正式包已为 **Sigma4＋YARA2、默认6、转换许可隔离2091**，manifest `79865b02f345a02f7cfcd76542ccaaf805a993f3feca4c390ef97673e515744a`。完整作者交付、实际结果与原证据见 [SIGMA_SOURCE_FREEZE.md](SIGMA_SOURCE_FREEZE.md)。本次文档同步直接采用已回件结果，不二验、不重新核hash或运行产品。

既有YARA两规则的正式加载、引擎、发布冲突及内存/ETW读回直接沿用。BlueLight/Snake两例必需全文缺失的长路径恢复也已通过：材料路径各330个UTF-16字符，各预期exit4且准确指出省略文件，空规则、不复用、不执行引擎；45份夹具已清理、54项依赖稳定。原首FAIL和 [LONG_PATH_SOURCE_FREEZE.md](LONG_PATH_SOURCE_FREEZE.md) 保留为历史记录，本批不重复验收或重开运行时NO_PATCH。

## 归属审核与可用集合

冻结研究输入仍为 `Ksword5.1/Ksword5.1/profiles/behavior_analysis_source_rules.json`（2097条，SHA `b73df28bd3440fe2d3ca6c4d70518619566c230eb37e12fde01d48a30c3eee60`），旁包仍为 `license_review/sidecar_delta_20261204/manifest.json`（SHA `e4b95c258a08a29c02c4e0e866ca2fc74df365854243cf62676cd844abd0cd49`）。不重新转换、不改原profile/inventory/source-lock或旁包。

原旁包所有 `permissionStatus=not-determined` 是初始化占位，不能替代归属审核。唯一维护的判断源是 `license_review/reviewed-bindings.json`，由原归属层 `source_notices.reviewed_permissions()` 读取核验。发布器只消费有效判定，不写来源允许名单，不解释MIT/BSD标签自动授权。最小新增明确状态为 `redistributable-with-notice`，同时要求现有IR支持、精确输入/规则/IR/来源/材料哈希、固定原规则范围和保留义务；未审与未决仍隔离。

| 默认规则（YARA完整ID加前缀 `yara-forge.`） | 适用依据和条件 |
| --- | --- |
| `SIGNATURE_BASE_APT_MAL_Win_Bluelight` | Signature Base固定fffcaa4d的原 `yara/apt_apt37_bluelight.yar` 有Volexity 2021版权及完整BSD 2-Clause。原114–144行与冻结Forge规则的字符串/修饰符/条件一致，文件内许可直接适用，不依赖根DRL覆盖Volexity。保留版权、条件、免责、原作者及固定来源。 |
| `SIGNATURE_BASE_APT_MAL_RU_Snake_Indicators_May23_1` | 同一固定提交的 `yara/apt_mal_ru_snake_may23.yar` 45–80行由Florian Roth署名，无单条例外；同commit根LICENSE包含完整DRL 1.1。MIT声明及CSA插件前注释属于前一条Matt Suiche规则，不移用。保留作者、固定URI、DRL全文，命中消息保留作者。 |
| `sigma.f0b70adb-0075-43b0-9745-e82a1c608fcc`（ZxShell） | 固定Sigma `635f1c3a` 的原整文件，无文件内许可覆盖；根声明DRL 1.1及留存历史全文支持本条精确受审决定。保原作者、固定URI、根声明、DRL全文和命中署名。 |
| `sigma.73d70463-75c9-4258-92c6-17500fe972f2`（Winnti Pipemon） | 同一固定Sigma提交，独立绑定本条原文件、原IR、作者及三份必需材料；义务同上。 |
| `sigma.7b30e0a7-c675-4b24-8a46-82fa67e2433d`（Conti Volume Shadow Listing） | 同一固定Sigma提交，独立绑定本条原文件、原IR、作者及三份必需材料；义务同上。 |
| `sigma.21117127-21c8-437a-ae03-4b51e5a8a088`（Small Sieve） | 同一固定Sigma提交，独立绑定本条原文件、原IR、作者及三份必需材料；义务同上。 |

六条均已存在于2097条冻结IR中，四条Sigma和两条 `yara-bytes`；不增加引擎、不改AST，正式加载继续走原引擎严格准备。受审清单v2将精确来源放在每项决定及未决组中；生产读侧兼容已有v1包，不维护第二份allowlist。运行时标题和摘要追加原作者，包内IR及source保持原对象。

Sigma根声明明确DRL 1.1，四份原文件无局部覆盖；留存全文具有已建立的历史blob身份。本次只批准四条精确规则。[历史补证](../license_review/sigma-historical-binding.md)中“目标根未选定外仓commit/tag/校验值”事实保持，不将其描述成Sigma显式选择外仓 `9900a...`。原YAML中的status继续保留：ZxShell、Conti、Small Sieve为test，Winnti为stable；许可批准不改变规则成熟度。

| 数量类别 | 冻结库存、材料判断与当前正式包 |
| --- | ---: |
| 原库存 | 15637 |
| 已转换研究IR | 2097（Sigma504、YARA1593） |
| 审核允许且已有IR，当前正式包默认启用 | 6（Sigma4＋YARA2） |
| 当前正式包已转换许可隔离 | 2091 |
| 语法／映射不支持库存 | 13540（Sigma3278、YARA10262） |
| 已转换且含无可靠来源字段 | 232（与许可和语法统计独立） |
| 累计明确审核允许 | 6 |
| 本次审核仍未定 | 73（下表Snake MIT 1＋Embee39＋Avast33，含50条unsupported） |
| 尚无逐条审核判定 | 15558（2068条converted＋13490条unsupported） |

未决项不是“没有许可”。本批具体判断如下：

| 材料范围 | 数量及未闭合原因 |
| --- | --- |
| Snake MIT | 1条已转换。原文件与Forge规则都标MIT；现存根全文为DRL，没有绑定到该条的完整MIT版权/授权，且原前注释明确引用CSA插件链。不能拿其它MIT全文代填，也不能套用兄弟规则DRL。 |
| Embee固定ac56d6f6 | 39条：17 converted、22 unsupported。README直接含完整DRL 1.1及署名条件；Forge source_url指同commit，但未留存该commit逐规则原文件，文件前版权/例外/雇主及第三方范围不能从聚合metadata确认，多条作者明确含Huntress。原规则到全文的适用范围仍缺，保隔离。 |
| Avast固定b57947ea | 33条：5 converted、28 unsupported。README直接声明DRL 1.1，但外链未固定历史版本，另存参考全文不能冒被选版本；亦无该commit逐规则原文件，不能核原文件例外及作者范围。保隔离。 |
| 其余 | 15558条尚无具体批准，不从根许可/作者名/Forge标签推断。其余Sigma单条例外及适用范围、CAPE GPL/MIT范围、craiu版本继承与Forge各上游关系继续未决。Sigma历史DRL全文/同blob及外仓未显式选定事实直接沿用。 |

Embee的22条unsupported具体为dotnet7、uint16 9、filesize2、hex jump/alternative2、pe2；Avast的28条为private/global依赖2、EXE_PRIVATE2、ELF_PRIVATE1、uint32 20、uint32be2、hex jump/alternative1。它们不能作为“无许可”数量，也不为凑启用数扩引擎。BlueLight原文件的另一条BSD规则未出现在当前Forge库存，不是本引擎拒绝，不新增转换条目。

四条Sigma仅读取Image/CommandLine。ZxShell要求Image以 `\rundll32.exe` 结束且命令行包含两项标记之一；Winnti保留原两selection的OR；Conti要求两个contains均满足；Small Sieve要求原命令行后缀。字段仅来自已准入的 `process.start / ksword-etw-v1` 或严格关联来源 `ksword-etw-process-create-correlated-v1`，关联原材料由归档读侧先核验。缺失/截断命令行保持Unknown；错误来源、不准入或缺关联证据为不适用；预算耗尽仍Unknown。API请求、进程名和当前宿主查询不能补事实。ParentImage等缺可靠来源的字段继续Unknown，局部内存False不等于进程或完整文件无害。

## 生成、完整资产及失败行为

本批已由统一CLI构建的已有target生成一次六条默认规则包，CLI自然exit0，未使用 `-PreserveSourceRuleRelease`。target内部调用 `release_sources.py --profiles <TargetDir>/profiles`；本作者没有额外执行发布器、`--check`、转换器或旁包生成器。本次测试和文档同步均未生成或修改正式包。Qt/Light已有target继续复用同一发布器，本批未为它们构建或启动GUI。

正式 `profiles/behavior_analysis_source_rules.json` 是描述符，指向 `behavior_analysis_source_release/<manifest-sha256>/manifest.json`。完整版本目录含：

- `default.json`：仅6条获准的原IR对象、原source锁及不支持计数。
- `permission-review.json`：唯一受审源清单的原字节发布副本，由manifest绑定，不是第二份维护配置。
- `manifest.json`：固定输入SHA、分离统计、全库存身份/原reason、有效permissionStatus及reviewId、逐规则notice、补充资料和根许可关系。
- `licenses/sha256/*.txt`：必需版权/全文/header/批准规则原文。四份Sigma原YAML、固定根LICENSE及DRL历史全文保原字节；六个物理文件供12项Sigma材料绑定共用。BlueLight完整固定文件含两条BSD规则，允许携带；Snake只携已批准Indicators片段，原含MIT兄弟的整文件只保身份。14份既有补充资料中10份非规则正文及BlueLight全文继续分发，其余3份规则文件仍隔离摘要。

原Forge聚合整正文不随批准项发布。发布保原rule/file/notice/IR hash和原来源URL/坐标；default IR未改原rule元数据。归属理由、适用范围和义务只在唯一受审清单维护。完整发行必须复制描述符及整个引用版本目录，不能再只复制同名JSON或整研究旁包。

核准所有输入/材料后才写资产，同内容寻址路径只允许同字节复用，pending完成后落位，最后原子切换描述符；失败保留上一成功包。旧正式 `behavior_analysis_source_notices/` 仅在精确关系和内容核验后移到开发 `retired_release_notices/<旧manifest-sha>/` 留存，不删除原文；发布失败恢复原位。未知旧内容不迁移，源树研究旁包不移动。

默认入口必须读发布描述符；显式开发入口仍可读研究IR。正式加载每轮核manifest、受审副本、原IR哈希、默认/批准集合、必需全文/片段/header及独立计数，不能借旧缓存隐藏坏材料。目录返回完整manifest；事件和内存仅返回紧凑release计数。DRL作者在命中标题/摘要保留，source同时保留原作者和固定URL。

## 本批实际构建与Sigma差额结果

统一builder原CLI构建exit0直接沿用；原 `baseline-rop-sigma-01` BOTH首FAIL完整保留。共享工程补入缺失实现后，仅 `baseline-rop-sigma-link-fix-01` 的Offline必要增量实际 **PASS_BUILD_ONLY / exit0**，未重CLI、规则target、样本或Agent。原进程自然退出、双流排空、4091项源码输入稳定、构建依赖和责任均已释放；原builder回件直接采用、不二验。正式输出为 `Ksword5.1/x64/Release/`，原四产物pins见 [combined-build-pins.json](../../../.codex-build-logs/behavior-analysis-image-admission-rules-monitor-batch/build-baseline-rop-sigma-link-fix-01/combined-build-pins.json)。

协调已合入 [SIGMA_INTEGRATION.patch](SIGMA_INTEGRATION.patch) 的头文件、独立分发及工程/filters登记，并处理CLI文档追加；本作者未直接修改这些共享文件。统一【3】GO后唯一运行的命令如下，仅记录已完成执行，不作为新的待办：

```powershell
python -B tools/behavior_analysis_rules/rule_sources/validate_release.py --sigma-only
```

实际 **PASS_SIGMA_SOURCE_RELEASE_DELTA**，脚本PID20380自然exit0、14.204秒、BelowNormal；stdout115B、stderr0B，双流排空且进程已结束。固定输出 `Ksword5.1/x64/Release/BehaviorAnalysisSourceReleaseValidation/sigma-reviewed-first/`，未重试或换attempt。实际检查如下：

- 成功加载exit0、ruleCount6、reused=true、reviewedEngineChecked=true；默认Sigma4＋YARA2、converted2097、许可隔离2091。
- 四Sigma生产求值52项通过：ZxShell14、Winnti15、Conti12、Small Sieve11，覆盖原条件分支、原source/AST/字段及署名、True/False/预算Unknown、缺失/截断字段、准入/来源拒绝和四个correlated-positive的原sourceEvidence保留。
- 六份物理材料缺失覆盖12项Sigma绑定，各实际exit4且准确指出唯一省略文件；来源变更以 `release-review-source-binding` 拒绝，AST变更以 `release-default-reviewed-ir-sha` 拒绝，二者实际exit4。全部8个坏包空规则、不复用、不执行引擎；各probe真实退出及双流已保存，本次没有新增首FAIL。
- 147份测试夹具已精确清理，顶层证据和旧输出保留；60项依赖前后稳定、changedDependencies=[]，62个资源句柄释放至0、resourcesReleased=true，无目标、采集、设备写入或恢复债。

原结果见 [result.json](../../../Ksword5.1/x64/Release/BehaviorAnalysisSourceReleaseValidation/sigma-reviewed-first/result.json)，执行与资源回执见 [execution.json](../../../.codex-build-logs/behavior-analysis-source-release/sigma-reviewed-first/execution.json)，同日志目录保留 `script.stdout.txt`、`script.stderr.txt`、`script.exit.json` 及原主协调/builder发送回执 `delivery.json`。此入口仅求值Sigma，YARA引擎未运行。

旧 `validate_release.py` 无参数契约、`validate_release_readback.py` 及长路径两例均不在本次续验中。通用工具源码预期已同步六默认和获准Sigma子集，其原目录及历史结果保留。关联正例只验证生产求值器接收已核投影和保留依据，不能替代原归档关联器或真实采集证据。

历史正式包在本次统一构建前为已验YARA2/Sigma0、隔离2095，manifest `054b3eb2817d78e0a2b828b4302eacd2210fe6af097f5dbaa27c60d55951fe7d`；保留该时点原始结果，不作为当前正式包状态。本次只新验四Sigma，YARA旧PASS沿用，correlated只验证投影而非真实采集或归档关联。全局已统一【4】，本项文档定点同步后Freeze，不产生新门禁、构建或测试；共享MEMORY、验收清单及CLI混合编码主文档由协调处理。三核心仍未整体通过，继续遵守：“先完成堆栈溢出检测、跨进程迁移检测、映像踩踏的cli部分，当且仅当cli能达到验收目标后才开始迁移到图形界面。”
