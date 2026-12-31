# Sigma YAML 映射序列增量

只修改 `import_sources.py` 的 YAML 子集和 Sigma selection/rule 入口。按真实缩进读取 `- key: value`、条目内后续字段、嵌套映射/序列、值子列表和 indentless 序列；保留键及条目顺序。一个映射内字段 AND，映射序列条目 OR。`related` 的 id/type 等元数据保持原结构，不并入检测条件。

冒号只在引号外且后有分隔空白/行尾时作为映射分隔；URL、盘符、引号内冒号及 hash 不被拆开。支持普通 plain 与单/双引号续行的空格折叠及空行换行；不猜测双引号转义续行或 plain 标量跨注释继续。块标量仍保留 `MetadataBlockScalar` 标记，仅供元数据显示；检测值及 condition 中的块标量拒绝。重复键（含引号等价键）、不明缩进、流集合、构造器、anchor/alias/tag/merge、多文档和未实现标量形式均给出明确原因。

生产 IR 的边界同时检查：字段非空、Null 仅 equals、整型处于 int64/uint64 范围、UTF-8 可编码且无孤立代理字符。未实现的隐式数值/非 canonical 关键字显式 unsupported，不当作字符串交给正式加载器。保留原 AND/OR、值列表 all/cased、canonical 布尔与 Null 的语义；未扩充关键词搜索、嵌套字段对象或 Unicode 折叠。

待原测试作者运行的唯一新增纯值入口：

```powershell
python -B tools/behavior_analysis_rules/rule_sources/test_sigma_mapping_sequences.py
```

测试调用真实 `yaml_subset`/`sigma_rule`/`sigma_selection`，核对预期 IR 和拒绝原因；覆盖多字段 AND、跨条目 OR、nested/compact/indentless 结构、related、冒号/引号/注释/续行、块标量隔离、重复键、类型/整数/Unicode 边界和旧单映射语义。另只读本地 pinned `sigma.zip` 两个原成员，不下载；缓存不存在时明确 skip，不静默联网。

2026-12-11 集中验收通过。候选库保留原 504 条 Sigma，列表映射新增 671 条，原未消费子节点新增 99 条，共 1274 条。仍有 2508 条不支持。生产引擎在普通字段上对新增规则返回 2 真、764 假、4 未知。详见[整库记录](RESEARCH_CANDIDATE.md)。
