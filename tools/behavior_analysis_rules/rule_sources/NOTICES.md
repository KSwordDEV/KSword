# 来源许可资料旁包

本目录的两个根许可证文件不足以说明所有聚合规则的许可。`source_notices.py` 的历史旁包把所有规则的 `permissionStatus` 初始化为 `not-determined`，这不是逐条审核结论。正式生成现在通过该模块的 `reviewed_permissions()` 读取唯一受审绑定 `license_review/reviewed-bindings.json`：精确绑定规则/IR/固定来源/全文哈希后，明确批准项使用 `redistributable-with-notice`，未评估或未决项仍为 `not-determined`。本批2条批准项及具体义务见RELEASE.md，原旁包不覆写。`NO LICENSE SET` 或缺少许可声明时的原 `licenseReviewStatus=unknown`，其它声明的原 `not-reviewed`，均不单独表示可再分发。Forge 工具 GPL 文本仍单列为 `forge-tool-only`。

正式默认发行使用[RELEASE.md](RELEASE.md)中的 `release_sources.py`。本页命令生成的是含规则原文的研究旁包，不能把其完整目录直接复制进发行版；发布生成器只读取现有冻结旁包，并沿用归属层受审绑定的有效permissionStatus，分开保留可携带资料和隔离正文摘要，不重新转换2097条输入或覆写历史占位状态。

## 已冻结 profile 的旁包生成入口

以下命令由唯一执行 owner 最终运行，本源码批没有执行它：

```powershell
python -B tools/behavior_analysis_rules/rule_sources/source_notices.py `
  --profile Ksword5.1/Ksword5.1/profiles/behavior_analysis_source_rules.json `
  --inventory tools/behavior_analysis_rules/rule_sources/inventory.jsonl `
  --cache tools/behavior_analysis_rules/rule_sources/cache `
  --output-root Ksword5.1/Ksword5.1/profiles/behavior_analysis_source_notices
```

该命令只读取已缓存 ZIP、现有 inventory、profile、Forge 根许可及 `license_review/` 下已保存的固定上游补充原文。它以 profile 中的 ZIP/许可 SHA 核对输入，以区分大小写的 source 身份与 inventory 中完整 source 对照，按既有词法器找出原规则范围，核对规则 ID、文件 SHA、规则 SHA、旧 notice SHA。它不调用 Sigma/YARA 转换函数，不生成 IR，不修改原 profile、inventory、source-lock、研究原文或缓存。

输出为 `manifest.json` 和 `licenses/sha256/<SHA-256>.txt`。清单最后写出；生成失败不代表旁包完整，可能已留下部分按 SHA 寻址的原文，不能部署失败输出。既有同 SHA 文件内容不符时拒绝覆盖。再次生成使用同路径，不删原资料。

## 原文、坐标与归属

- `profile.sha256/ruleCount` 固定旁包对应的现有产品包。旧产品没有清单指针，由该 SHA 将其与外部清单绑定，不回写 7 MB profile。
- `rules[].source` 保存已有 source 元数据。Sigma 的 `originalSource` 保存该规则完整原文，`repositoryLicense` 保存根许可；原规则内的作者、链接及可能的逐规则声明仍须审核，不能只凭根许可替代。
- YARA `originalSource` 保存聚合成员完整原字节，去重后仅存一份；`originalRule` 精确指向其中该规则，保留所有 meta 归属及注释。
- `packages` 保存完整聚合 header 和全部仓库 header，包括嵌入的完整许可文字、仓库名、地址、commit、检索日期。字段是上游 header 声明，未访问原仓库确认；`repositoryNotice` 引用所属完整 header。
- `legacyPackageNotice` 通过同一 `originalSource` 的片段复现旧 `packageNoticeSha256`，不是许可文本的分类。坐标按原导入器 `utf-8-sig` 解码后的 Unicode code point 计数，切片再以 UTF-8 编码计算 SHA；不得当成字节偏移。保存聚合文件一次避免为每个旧切片重复复制大量前置规则。
- `licenseReviewStatus/permissionStatus` 表示资料审核边界，不自动推导 SPDX、不将 `NO LICENSE SET`、`N/A`、单个 URL 或“工具 GPL”推断为已获许可，也不删改现有规则。

## 固定补充原文随旁包提供

`supplemental_notices.py` 在上述两种生成入口共同使用的 `NoticeStore.finish` 中补充 `supplementalNotices`。这是 v1 清单的新增资料字段，既有 `packages/rules` 及其许可状态不变。它直接复用 `license_review/upstream_20261202/sources.json` 的12份本地完整原文，以及 `license_review/readme_texts_20261204/sources.json` 的两份固定 README，不访问网络。每份匹配资料按原 SHA-256、Git blob SHA-1和字节数核对后，经同一个 `licenses/sha256/` 内容寻址存储保存；已有同字节资料复用原文件。

Sigma 补充资料只关联固定 Sigma commit；Forge 资料只关联实际包中匹配的原 header SHA 与上游 commit。`binding.sourceFactId` 直接沿用原研究关联键，不修改原事实清单。`upstream` 保存原仓库、commit、原路径、固定 URL、Git blob、SHA-256和字节数；`notice` 指向接收者可以离线读取的完整原文。Embee README 内的规则范围说明与 DRL 1.1全文、Avast README 内的规则范围说明均作为完整文件保存。本固定双来源包中，已留存的 Sigma 官方 DRL 1.1全文一并提供；Avast 的 `referenceTextSha256` 关联这份全文。

CAPE 的根许可、打包元数据和文档声明，craiu 的根许可、README及代表规则，Signature Base 的根许可及两份代表规则也保持完整，以保留已确认的范围差异和规则内许可原文。聚合根声明与直接单规则声明并存，不用前者覆盖后者；该补充材料不选择冲突声明的优先级，不认证 README 对每条规则的权利链。CAPE/craiu 的规则适用范围、第三方权利链及 GPL `only/or-later` 仍未决，见[既有历史补证](../license_review/cape-craiu-license-binding.md)。Forge `NO LICENSE SET` 是固定构建器查找许可文件的默认哨兵；13个非零头关联77条，不等于77条无许可。新增资料均保留 `legalAssessment=not-performed`，不将2097条规则标为已许可。

Sigma 的 source-lock 与正式 manifest 已固定到 `635f1c3ae68b35600caa2868b03edf44345e2ffb`；[既有 Sigma 历史补证](../license_review/sigma-historical-binding.md)已证明官方 DRL 1.1全文与 Sigma 历史全文同为 blob `6475b1511fb96c2d3ac9fd9c1d8340032cc30488`、1896字节。仍未决的是目标 Sigma 提交未明确指定外仓 commit、tag 或校验值，不能再表述为没有全文或历史关系。Avast 自身 README 外链未锁定 DRL 历史 commit 的边界保持，不由 Sigma 的历史证据代为解决。

当前交付状态分列如下；已有研究差额与验收直接沿用，本轮不重新生成：

- 研究旁包：`license_review/sidecar_delta_20261204/manifest.json` 已有 `supplementalNotices` 和14份资料引用（原文件按 SHA 去重）。本次只修后续生成文案，不覆写该冻结输出，因而其中旧 `scope` 文字仍保留生成时语境。
- 正式旁包：`Ksword5.1/x64/Release/profiles/behavior_analysis_source_notices/manifest.json` 当前没有 `supplementalNotices` 字段；不能称新增资料已进入正式 Release 或已发行。本轮未替换正式旁包，未运行生成器或重复原验收。发行时须随对应 profile 放入完整、已验证的旁包，仅发布工具目录或外链不能补齐接收者资料。

## 未来离线导入

`import_sources.py --offline` 继续原转换逻辑，禁止网络回退，并在输出 JSON 同目录建立 `behavior_analysis_source_notices/`。source 的 `noticeEvidence` 指向该旁包内原文，顶层来源的 `noticeIndexFile/noticeIndexSha256` 指向清单；原许可字段保持其原始声明。清单内的原文路径均相对于旁包根目录，顶层来源的清单路径相对于 profile 目录。

这一未来导入会产生新元数据及新 profile SHA，不用于补写当前冻结产品。唯一 owner 需独立核验新工具输出、完整旁包引用和已冻结 profile SHA 保持，再将整个旁包随对应 profile 放入正式 Release/发行包；本批只交工具源码与说明，不生成、验证或复制这些产物。许可条件审核与是否允许发行另行根据真实来源声明决定。
