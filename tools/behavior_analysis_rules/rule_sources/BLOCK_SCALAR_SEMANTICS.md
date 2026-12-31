# Sigma 多行检测值：转换语义修复

2026-12-11，全局【4】修复后进入【5】纯值验证。

`yaml_subset()` 原来把 `|` / `>` 及其 `+` / `-` 变体的内容逐行
`strip()` 后拼接，再作为普通字符串交给 `sigma_selection()`。这丢失了
YAML 检测值的缩进、折叠和尾部换行语义，与原代码“检测值不接受 block scalar”
的范围声明不一致。YAML 的对应语义见
[YAML 1.2.2 第 8 章](https://yaml.org/spec/1.2.2/#chapter-8-block-style-productions)。

现在解析器保留这类值的来源标记；检测字段遇到它时明确返回
`sigma-block-scalar-value:<field>`，进入原有 unsupported 清单，不生成可能
改变原义的可执行 IR。描述等元数据仍可使用原展示用文本；其展示值不作为精确
YAML 还原结果。普通引号字符串、转义换行和字面 `|-` / `>+` 不受影响。
这次没有实现完整 block scalar 检测匹配支持。

验证使用实际转换器，无外部引擎或新依赖：

- 修前：六种 block 标记 × 三种检测字段，共 18 个子例复现未拒绝的缺陷。
- 修后：`python -B tools/behavior_analysis_rules/rule_sources/test_import_semantics.py`
  共 12 项测试，0 失败、0 错误，包括原 YARA 零量词及 global gate 回归。
- 固定 Sigma 提交 `635f1c3ae68b35600caa2868b03edf44345e2ffb` 缓存中
  与原库存对应的 3,782 条规则，当前转换 504、不支持 3,278，支持状态变化 0。
  只在内存调用转换器，没有调用导入 main、下载、发布或覆写原库存。

收据：`.codex-build-logs/behavior-analysis-rule-block-scalar-20261211/result.json`，
同目录 `tests.log`。未构建产品、未运行目标、未创建测试配置或运行副本；
没有覆盖三核心 CLI 现场验收，也不改变既有正式规则包的运行结论。
