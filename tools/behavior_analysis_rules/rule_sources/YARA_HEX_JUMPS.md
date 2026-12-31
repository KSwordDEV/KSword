# YARA 十六进制模式中的有界跳距

基线为本地候选 `image-load-01`。按库存标注的原文坐标只读核对，1,714 条 `yara-sections` 均无字符串段。条件中 1,671 条涉及 PE 模块、24 条涉及哈希模块、2 条涉及 ELF 模块，其余 17 条含规则依赖或数值表达式。当前产品要求每条 YARA IR 有非空字符串表，以上规则不补虚构声明。

原有 1,056 条 `yara-hex-jump-alternative` 拒绝中，有 533 条的首个变长跳距为 `[1-8]`。本次支持完整字节之间的正定长和十进制闭区间跳距。定长用对应数量的双问号字节，变长按原序枚举全部长度组合。同一声明的各变体用一个 OR 条件，原条件的取反和量词始终针对原声明。首个变体保留原 ID，后续使用 `$__ksword_jump_<声明序号>_<变体序号>`，遇到重名追加下划线。生成的 ID 不参与源条件的通配符展开。

展开前按每条声明的最长模式字节数乘以变体数估算用量。单声明最多 256 个变体、64 KiB，单规则内所有含跳距声明合计最多 512 个变体、256 KiB，重复引用最多展开为 4,096 个字符串叶节点。超过任一上限，或包含无上界跳距、未支持的修饰符、分支、位置、次数或规则依赖时，整条拒绝。已有运行时预算仍生效。匹配依据保留实际命中的变体 ID 和偏移，不能据此推断原声明的首次匹配位置。

集中验证入口为 `python -B tools/behavior_analysis_rules/rule_sources/test_yara_hex_jumps.py` 和 `python -B tools/behavior_analysis_rules/rule_sources/test_yara_anonymous.py`。整库以 `python -B tools/behavior_analysis_rules/rule_sources/import_sources.py --candidate hex-gap-01` 离线生成，再与基线逐项比较。实际新增数量和产品求值结果待集中验收。

## 有限字节分支

以 `registry-fields-01` 为基线，导入器进一步支持十六进制模式内的括号选择和纯字面正则选择。例如 `{ 41 (42 | 43) 44 }` 与 `/A(B|C)D/` 都按声明展开为两种原始字节模式。可在十六进制选择组外组合已支持的闭区间跳距。组内跳距、空分支和超过 16 层的括号仍拒绝。

正则只解析可打印 ASCII、明确的字节和字面转义、括号与选择。保留 `ascii`、`wide`、`nocase` 和 `fullword`，其中 `/i` 对应忽略 ASCII 大小写。若 `fullword` 的一个分支是另一分支的真前缀，则拒绝整条，避免单词边界取决于选择顺序。字符类、非字面点号、锚点、重复及未知转义均不作近似。

所有分支和跳距共用上文单声明、整条规则和展开叶节点上限。先在原声明上解析量词、否定和通配引用，再以 OR 替换声明叶节点。同一声明匹配多项时只计一次。位置、次数、匹配长度和依赖规则的条件仍拒绝。结果中的偏移只对应具体展开项，不能推导原正则命中的先后顺序。未加入原生引擎或新增发布内容。

单测入口为 `python -B tools/behavior_analysis_rules/rule_sources/test_yara_byte_alternatives.py`。候选使用 `python -B tools/behavior_analysis_rules/rule_sources/import_sources.py --candidate byte-alternatives-01` 和相同命令的 `byte-alternatives-02`，只读取现有锁定的本地材料。
