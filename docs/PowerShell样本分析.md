# PowerShell 样本静态分析

`shared/evidence/PowerShellScriptAnalysis.*` 是 Ksword 行为分析能力中的 PowerShell 样本判据层，对应 2026-11-24 更新计划中的“PowerShell 样本分析”。它只读取脚本文本，不启动 `powershell.exe`、不调用 PowerShell 宿主、不执行脚本、不联网；输入可以来自磁盘文件、日志字段、剪贴板或其它已经取得字节的采集端。

判据层不依赖 Qt 和 Win32，可在 Linux 上单独编译和单元测试，供 CLI、Qt 主程序和 Win32 主程序共用同一套规则与结论。规则集版本为 `1`，规则 ID 作为导出契约的一部分保持稳定。

## 能力范围

- 编码识别：UTF-8、UTF-8 BOM、UTF-16 LE/BE BOM、无 BOM UTF-16 启发式、ANSI 单字节回退；保留截断、替换字符、奇数尾字节等账目。
- 词法与结构：注释、单/双引号、反引号转义、here-string、变量、参数、管道、语句块、成员访问和调用运算符；建立命令调用、赋值和参数关系。
- 常量求值：字符串拼接、`-join`、`-f`、`[char]`/`[char[]]`/`[string]` 转换、`[Convert]::FromBase64String`、`[Text.Encoding]::*.GetString`、`[string]::Join/Concat`、`[Convert]::ToInt32`，并受深度、长度和 token 预算约束。
- 解码层：`-EncodedCommand`、Base64 字符串、字符码、字符串拼接、格式字符串、编码转换、变量替换；逐层递归并记录层来源、偏移和预览。
- 行为规则：29 条稳定规则，覆盖执行、下载、持久化、防御规避、凭据访问、横向移动、发现、载荷、外传和混淆。
- IOC：URL、IPv4、域名、注册表路径、文件路径、32/40/64 位十六进制哈希；按类型和规范化值去重。
- 结论：沿用 F-05 四态 `NoEvidence` / `NoDifferenceObserved` / `DifferenceObserved` / `Indeterminate`，不输出 score、权重、百分比或 `isMalicious`/`isClean`。

## 处理流程

1. `DecodePowerShellText` 把原始字节转换为 UTF-16 文本，并记录实际编码、BOM、截断和替换情况。
2. 词法器按 PowerShell 的注释、引号、here-string、变量和运算符规则切分 token。
3. 结构分析在括号深度 0 处按 `;`、换行、`|`、`{`、`}` 切分语句，识别命令位置、参数、参数值和赋值。
4. 常量求值器在预算内折叠字符串和编码表达式；可解析的动态命令会生成解码层，并在新层重新跑词法、规则和 IOC。
5. 规则匹配同时接受命令、参数、字面量和解码常量四种依据；每条发现带规则 ID、类别、分档、层号、UTF-16 偏移、长度和有界证据片段。
6. 汇总覆盖账目并给出四态结论；任何发现都表示观察到了差异，发现的分档只表达规则元数据，不构成评分。

## 编码处理

| 输入 | 处理 |
| --- | --- |
| UTF-8 BOM | 去除 BOM，按 UTF-8 解码 |
| UTF-8 无 BOM | 严格校验后按 UTF-8 解码 |
| UTF-16 LE/BE BOM | 按 BOM 解码，奇数尾字节单独记账 |
| UTF-16 无 BOM | 先于 UTF-8 判定，按 NUL 分布和奇偶位置启发式识别 |
| 非法 UTF-8 且不像 UTF-16 | 按单字节映射为 ANSI，只保证 ASCII 语义 |
| 调用方直接给 UTF-16 文本 | 标记为 `text-only`，`sizeBytes` 为 0，不伪造来源编码 |

无 BOM UTF-16 的判定必须先于 UTF-8，因为 UTF-16 文本中的 `0x00` 是合法 UTF-8 字节；先判 UTF-8 会把脚本截成大量单字符 token，导致规则全部漏报。

## 解码层

| 类型 | 典型形式 |
| --- | --- |
| `EncodedCommand` | `powershell.exe -EncodedCommand <base64>`，Base64 解出 UTF-16LE 脚本 |
| `Base64String` | `[Convert]::FromBase64String(...)` 配合 `Encoding.GetString` |
| `CharacterCode` | `[char]65`、`[char[]](...)`、`-join` |
| `StringConcatenation` | `'Inv'+'oke-Expression'` |
| `FormatString` | `'{0}{1}' -f 'Inv','oke'` |
| `EncodingCast` | `[Text.Encoding]::UTF8.GetString(...)` |
| `VariableSubstitution` | 单次常量赋值后作为命令名或参数使用 |

解码层默认最多 4 层、合计 2 MiB；每层记录父层偏移、父层长度、解码后长度和有界预览。命中预算时 `coverage.decodeLimited` 为真，结论不会被当作完整覆盖。层内文本同样执行规则和 IOC 提取，因此嵌套编码命令不会只停留在第一层。

## 规则目录

| 规则 ID | 类别 | 分档 | 说明 |
| --- | --- | --- | --- |
| `ps.exec.invoke-expression` | execution | suspicious | `Invoke-Expression` / `iex` 动态执行 |
| `ps.exec.encoded-command` | execution | suspicious | `-EncodedCommand` / `-enc` 命令行 |
| `ps.exec.execution-policy-bypass` | execution | suspicious | 执行策略绕过 |
| `ps.exec.hidden-window` | execution | suspicious | 隐藏窗口样式 |
| `ps.exec.dynamic-command` | execution | suspicious | 动态构造命令名 |
| `ps.exec.lolbin` | execution | suspicious | LOLBin 执行 |
| `ps.download.web-request` | download | suspicious | 远程内容获取 |
| `ps.download.cradle` | download | high-risk | 下载并执行 cradle |
| `ps.persistence.registry-run` | persistence | high-risk | Run 键持久化 |
| `ps.persistence.scheduled-task` | persistence | suspicious | 计划任务持久化 |
| `ps.persistence.service` | persistence | suspicious | 服务持久化 |
| `ps.persistence.wmi-subscription` | persistence | high-risk | WMI 事件订阅持久化 |
| `ps.defense.amsi-bypass` | defense-evasion | high-risk | AMSI 绕过指示 |
| `ps.defense.defender-tamper` | defense-evasion | high-risk | Defender 排除或关闭 |
| `ps.defense.log-clear` | defense-evasion | high-risk | 清除事件日志 |
| `ps.defense.shadow-copy-delete` | defense-evasion | high-risk | 删除卷影副本 |
| `ps.credential.lsass-access` | credential-access | high-risk | 访问 LSASS 内存 |
| `ps.credential.mimikatz` | credential-access | high-risk | Mimikatz / sekurlsa |
| `ps.lateral.remote-session` | lateral-movement | suspicious | 远程 PowerShell 会话 |
| `ps.discovery.host-recon` | discovery | informational | 主机侦察命令 |
| `ps.discovery.domain-recon` | discovery | suspicious | 域侦察 |
| `ps.payload.reflective-load` | payload | high-risk | 反射加载程序集 |
| `ps.payload.pinvoke-native` | payload | suspicious | 原生内存 API 声明 |
| `ps.payload.pinvoke-memory` | payload | high-risk | P/Invoke 内存执行 API |
| `ps.exfil.upload` | exfiltration | suspicious | HTTP 上传/外传原语 |
| `ps.obfuscation.backtick-command` | obfuscation | informational | 反引号混淆命令名 |
| `ps.obfuscation.character-code` | obfuscation | suspicious | 字符码构造字符串 |
| `ps.obfuscation.base64-literal` | obfuscation | informational | 长 Base64 字面量 |
| `ps.obfuscation.string-concatenation` | obfuscation | informational | 拼接命令名 |

规则匹配位置包括命令名、参数、字面量和解码常量。字符串、注释、here-string 中的普通文本不会仅因包含关键词就命中；别名会归一化（例如 `iex` → `invoke-expression`），路径按 basename 比较，`.exe`/`.cmd`/`.bat` 后缀会被剥离。

## IOC

| 类型 | 说明 |
| --- | --- |
| URL | `http`/`https`/`ftp`/`ftps`，保留原始大小写；主机含点号时另提域名 |
| IPv4 | 四段、每段 0–255、边界校验 |
| 域名 | 来自 URL 主机或独立域名文本 |
| 注册表路径 | `HKLM:`、`HKCU:`、`HKCR:`、`HKU:`、`HKEY_LOCAL_MACHINE\` 等 |
| 文件路径 | 盘符路径与 UNC 路径 |
| 哈希 | 32/40/64 位十六进制 |

IOC 按类型和统一小写的值去重，保留首次出现的形式；上限默认 512 条，命中上限时 `coverage.iocsLimited` 为真。

## 结论与覆盖

| 条件 | 结论 |
| --- | --- |
| 空输入，没有任何可分析文本 | `NoEvidence` |
| 有发现（任意规则命中） | `DifferenceObserved` |
| 无发现，且文本、词法、解码和结果列表均未触顶 | `NoDifferenceObserved` |
| 无发现，但存在截断、替换字符、奇数尾字节、未闭合结构、解码失败或预算不足 | `Indeterminate` |

`NoDifferenceObserved` 只表示“在本次覆盖范围内没有观察到差异”，不表示脚本安全。调用方必须同时读取 `coverage.complete`、`textComplete`、`tokenLimited`、`decodeLimited`、各列表的 `*Limited`、`unterminatedConstructs` 和 `decodeFailures`；空列表本身不构成安全证据。

## CLI

```powershell
KswordCLI.exe file powershell scan --path C:\samples\dropper.ps1 [--max-bytes N] [--backend r3] [--json]
KswordCLI.exe file powershell rules [--backend r3] [--json]
KswordCLI.exe file powershell scan --path C:\samples\dropper.ps1 --max-bytes 1048576 --json
```

`scan` 读取 `--path` 指向的文件（最多 64 MiB），按 `--max-bytes`（默认 4194304）截断后再分析；输出 `path`、`ruleSetVersion`、`conclusion`、`collection`、`source`、`coverage`、`layers`、`findings`、`indicators`、`iocs`。`--json` 输出单个 JSON 文档，字段口径与证据层一致；非 JSON 模式输出便于人工阅读的摘要。

`rules` 输出稳定规则目录，包含 `id`、`category`、`class`、`title`、`explanation`，供脚本或 UI 建立规则说明映射。

退出码：完整覆盖返回 `0`；读取失败返回 `3`；覆盖不完整但已产生结果返回 `6`；参数错误返回 `1`。发现本身不改变退出码，是否处置由调用方按 `conclusion` 和 `class` 决定。

## 测试

`KswordARKLightTests/PowerShellScriptAnalysisTests.cpp` 包含 14 组测试、163 个检查，覆盖编码、词法、误报防护、别名、常量求值、编码命令、单层/嵌套解码、持久化、防御规避、凭据访问、载荷、外传、IOC 去重、预算、结论和 JSON 导出。测试使用自造夹具和手算期望值，不调用被测代码生成期望。

Linux 本地复验：

```bash
g++ -std=c++20 -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion \
  -I shared/evidence -c shared/evidence/PowerShellScriptAnalysis.cpp -o /tmp/psa.o

g++ -std=c++20 -Wall -Wextra -I . -I KswordARKLightTests /tmp/ps_test_main.cpp \
  KswordARKLightTests/PowerShellScriptAnalysisTests.cpp \
  shared/evidence/PowerShellScriptAnalysis.cpp shared/evidence/EvidenceJson.cpp \
  shared/evidence/EvidenceEnvelope.cpp shared/evidence/LosslessValue.cpp -o /tmp/ps_tests
/tmp/ps_tests
```

测试工程以 `/W4 /WX` 构建，源码为 UTF-8 无 BOM，工程文件使用 CRLF；新增文件已同步 `KswordARKLightTests.vcxproj`、`.filters` 和 `KswordCLI.vcxproj`、`.filters`。

## 已知限制

- 只做静态分析，不执行脚本，不解析运行时变量、外部输入、环境变量实际值或远程内容；动态拼接出的命令只能按常量求值能力有限还原。
- 不是完整 PowerShell 语法实现：复杂表达式、类、模块、DSC 和部分高级参数绑定按词法/结构近似处理，可能漏报或产生需要人工复核的提示。
- 无 BOM UTF-16 依赖启发式；极端混排文本可能被判为 ANSI。此类输入会通过 `encoding` 和替换计数暴露，不应静默当作 UTF-8。
- `ps.download.web-request` 只保留方法级 `DownloadString/DownloadData/DownloadFile`，不对单独的 `New-Object Net.WebClient` 报发现，以避免常见管理脚本噪声。
- 哈希提取只校验左侧边界，长十六进制串中的子段可能被当作哈希；需要严格哈希时由调用方复核上下文。
- 不含真实样本语料回归；规则命中率和误报率仍需在授权样本集上评估。新增规则必须保持 ID 稳定并同步测试、文档与规则集版本。

## 二次开发

```cpp
#include "shared/evidence/PowerShellScriptAnalysis.h"

Ksword::Evidence::ScriptAnalysisOptions options;
options.maxInputBytes = 4U * 1024U * 1024U;

const auto result = Ksword::Evidence::AnalyzePowerShellScript(bytes, options);
if (result.conclusion == Ksword::Evidence::AnalysisConclusion::DifferenceObserved) {
    for (const auto& finding : result.findings) {
        // finding.ruleId / finding.classification / finding.layer / finding.offset / finding.evidence
    }
}
```

需要 JSON 时调用 `BuildPowerShellAnalysisJson(result)`；需要给 UI 建立规则说明时调用 `ScriptRuleCatalog()` 或 `FindScriptRule(id)`。所有公开类型和函数都在 `Ksword::Evidence` 命名空间内，头文件不引入 Qt、Win32 或 CLI 依赖。
