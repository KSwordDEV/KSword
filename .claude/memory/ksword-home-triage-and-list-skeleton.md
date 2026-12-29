---
name: ksword-home-triage-and-list-skeleton
description: 首页体检、功能目录、术语表与统一列表骨架（判定筛选/下一步/摘要行）的组件位置、带筛选跳转协议和老用户约束
metadata:
  type: project
---

2026-12-25 分支 `claude/triage-home-nav-b3ada4`（设计见 `docs/首页排查与导航心智模型设计.md`）落地了“打开就知道哪里有问题”的主流程。

**组件位置（Ksword5.1/Ksword5.1/）**
- 判定等级：`UI/VerdictPresentation`。判定列只画**着色文字**（`VerdictTextColor`），高危/可疑行用 `VerdictRowTint` 整行淡底色；**不画胶囊/徽章**（用户明确否决）。
- 页内引导：`UI/DetailActionFooter::setGuidance(level, why, advice)`，表格下方“原因 / 建议”两行 + 动作按钮；“原因”必须引用后端已采集的证据（启动项 detailText/riskReasonText、驱动派遣函数/IAT/内联钩子摘要与签名结论、进程路径与视图来源）。启动项说明集中在 `StartupDock/StartupVerdict.cpp::BuildStartupVerdictGuidance`。
- 启动项判定：`StartupVerdict` 按后端 `sourceTypeText` 给“隐藏”分级（Masked*/删 SD 的计划任务=隐藏；Orphan TaskCache=残留/提示；Scanner*/AclBlocked=扫描状态）；签名读 `StartupEntry::signatureState`。首页启动项检查复用同一判定。
- 签名：`ks::process::IsFileSignedByTrustedCatalog` 补系统签名目录校验，进程与启动项都先查嵌入签名再查目录。
- 首页：`WelcomeDock/HomeHealthPanel` 是每类一行的精简列表（`HomeCheckRow`），点开即带筛选的列表页；无驱动时内核检查收成一行。只有可疑/高危计入“需关注”，提示单列。深度项复用 `MonitorDock::collectArkRiskEntries`，交叉视图经 `ComparableAnomalies`。
- 目录/搜索/术语：`UI/FeatureCatalog*`、`UI/TermGlossary`、`MainWindow.FeatureCatalog.cpp`；目录默认快捷键 Ctrl+K（窗口级）。

**带筛选跳转协议**：`MainWindow::navigateToPageTarget(dockKey,pageId,filterId)` → 目录跳转后调用 Dock 的 `bool applyNavigationFilter(pageId, filterId)`（`PageNavigationCatalog.h` 用 `requires` 自动检测，不实现就只跳转）。已接：process/list（all/attention/unsigned/hidden）、startup（all/attention/untrusted/hidden/image_hijack）、driver/kernel_modules（all/attention/invalid_signature/suspicious_evidence）。新列表页接骨架照这三个 `*.Verdict.cpp` 抄。

**约束（用户明确要求）**：导航改动只做叠加——不挪 Dock/页签、首页不拆内页签、目录只是标题栏弹层、“实验室”只在目录和搜索里成组；杂项只改了默认选中页（→扫描器）。见 [[ksword-ui-architecture]]。

**Why:** 老用户肌肉记忆优先；功能可发现性靠弹层和搜索补。
**How to apply:** 新增页要进目录就改 `UI/FeatureCatalog.cpp` 精选表（无效条目运行时会被已登记目录校验掉）；新列表页的判定筛选沿用上面的 id 命名并实现 `applyNavigationFilter`。

**未做（后续）**：页内详情面板与 DetailLayoutHost 四模式页脚、进程表判定列、首页网络类、阶段 4 演示快照。编译只靠 PR #248 的 CI 验证，GUI 未实机验收（用户自测）。
