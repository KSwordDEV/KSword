# 匿名 YARA 字符串转换

仅修改 `import_sources.py` 的 `yara_rule`，允许原已支持的字面字符串、十六进制模式及修饰符使用匿名声明 `$ = ...`。每条声明保持一项独立 IR 字符串和原声明顺序；相同内容不合并，`any/all/N/0 of them` 逐声明计数。布尔结构和 `originalCondition` 保持既有词元形式。

匿名项 ID 为 `$__ksword_anonymous_<声明序号>`，序号是本规则字符串列表中从 1 开始的位置；与任一原具名声明冲突时逐次追加 `_`。分配前保留全部原具名 ID，因此后置声明也不会碰撞。输出仍只有运行时已有字符串字段，ID 符合 `SourceRules.cpp` 的现有标识符要求。结合原 `source` 的文件/规则哈希、规则字符坐标、原规则正文和有序字符串列表，可定位每个匿名声明；没有新增或推断来源身份。

条件解析内部以 `$@anonymous:<声明序号>` 独立键引用匿名项，不能作为来源标识符直接引用。依据 [YARA 官方字符串集合说明（OfExample4）](https://yara.readthedocs.io/en/stable/writingrules.html#sets-of-strings)，`($*)` 与 `them` 等价，均包含全部匿名和具名声明；[匿名字符串说明](https://yara.readthedocs.io/en/stable/writingrules.html#using-anonymous-strings-with-of-and-for-of)允许多条独立 `$` 声明。因此 `$*` 匹配这些内部键，`$前缀*` 仍仅匹配原具名声明，不会因合成输出 ID 而扩集合。混合集合按声明顺序取并集，不重复计数；零量词仍表示该完整并集恰好零命中，全匿名集合也支持。

未声明的显式引用（即使恰好拼成生成 ID）、无原具名匹配的前缀 wildcard、裸 `$`、裸 glob、规则依赖、循环、位置/次数、文件大小、其它非字符串条件和其它未支持语法均拒绝。`them` 只允许紧接量词的 `of`，不扩展到显式集合或循环语法。匿名规则额外收紧这些输入；无匿名声明的既有转换路径和精确 IR 保留。

`test_yara_anonymous.py` 使用中性常量检查独立计数、声明顺序、零量词、布尔结构、后置命名碰撞、全匿名 `$*` / `them` 等价、混合集合并集、前缀 wildcard 隔离、未声明引用、修饰符、hex 掩码、依赖拒绝及具名规则输出。独立入口仅运行 unittest，不调用转换器 main、fetch、write_json 或上游引擎。

2026-12-11 集中验收通过。原 1593 条保留，新增 61 条。此前部分包含匿名声明的规则仍有其它未支持条件，不能按匿名声明数量计算新增规则。详见[整库记录](RESEARCH_CANDIDATE.md)。
