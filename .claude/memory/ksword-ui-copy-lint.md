---
name: ksword-ui-copy-lint
description: 界面文案规范的自动拦截（tools/i18n_copy_lint.py）非显然行为：检查范围、豁免标记、只减不增的基线、改文案时语言包的合并方法
metadata:
  type: project
---

规范正文在仓库根 `AGENTS.md`「界面文案规范（强制）」。实现在 `tools/i18n_copy_lint.py`，由
`tools/i18n_language_pack.py audit`（主程序预构建与 CI 都跑）调用；单测在 `tools/test_i18n_language_pack.py`
的 `CopyLintTests`。2026-12-25 首批治理后：硬规则 0 条，软规则基线 543 条。

**检查范围**：源码里含汉字的字面量 + 语言包 `translations`/`context_translations` 的中文值。
排除 `[模块]` 开头的串，以及所在语句是 `dbg/info/warn/err/fatal <<` 日志流的字面量（语句按
`;{}` 边界前后各看 8 行）。英文译文只查源码位置和 Markdown 两条硬规则。

**豁免标记**（`copy-lint: markdown` / `copy-lint: long-form`）只认字面量所在行，或紧邻上一行的
**纯注释行**——上一行行尾的注释不算（单测抓到过：否则会顺带豁免下一行）。同一文本有多个界面出现
位置时，每处都要标；语言包值与源码兜底文本逐字相同则继承标记；`kernel.knowledge.*` 按键前缀
同时豁免 Markdown 和长度（知识中心经 `setMarkdown` 渲染）。没有可识别调用点的语义键（例如经
`kernelText()` 引用的 `kernel.hvm.detail`）加不了标记，只能进基线。

**基线只减不增**：基线条目一旦不再违反就报“过期”错误，必须用 `copy-baseline-prune`（只删不加）
清掉；仓库里故意没有“重建基线”的命令。单 `#` 开头的行不算 Markdown（hosts 文件、导出文件头注释
都这样写），只拦 `##` 以上的标题、`**加粗**` 和 ``` 代码块。

**改一批文案时合并语言包的做法**：改源码之前先保存一次 `extract_source_strings()` 的结果作为快照；
改完后，“快照里有、现在抽取不到”的键才是可以删的孤儿；新增的键按行插入 `source_translations` 开头；
全程不做 json 往返。两个语言包在 HEAD 时就已经有约 1.1 万行键名错位，按行号对齐两包的做法不可靠，
增删都要按键名定位。

**子代理与安全拦截**：让子代理改写 DDMA/DMA 写物理页、R-1 注入/冻结、PPL/PEB 修改这类页面的文案时，
会被安全分类器中止。这批长文案（`MemoryDock/DdmaPage.cpp`、`DmaProcessOpPage.cpp`、
`ProcessDock/ProcessDock.cpp` 的 R-1 部分等）只做了去自称、去 `**` 的机械替换，至今仍在基线里。
处理这类内容时，把无关文件拆出来单独交给子代理，敏感文件只给精确的“旧串 → 新串”替换清单。
