---
name: ksword-home-triage-and-list-skeleton
description: 首页体检、功能目录、术语表与统一列表骨架（判定筛选/下一步/摘要行）的组件位置、带筛选跳转协议和老用户约束
metadata:
  type: project
---

2026-12-25 分支 `claude/triage-home-nav-b3ada4`（设计见 `docs/首页排查与导航心智模型设计.md`）落地了“打开就知道哪里有问题”的主流程。

**组件位置（Ksword5.1/Ksword5.1/）**
- 判定等级与徽章：`UI/VerdictPresentation`（`kVerdictLevelRole=Qt::UserRole+4090`、`VerdictBadgeDelegate` 复刻了全局选中描边）。
- 页底摘要：`UI/CollectionSummaryLine`；带计数筛选：`UI/ResultFilterBar`（计数写在按钮文字里，未画胶囊）；下一步栏：`UI/DetailActionFooter`（“更多…”打开原右键菜单）。
- 首页：`WelcomeDock/HomeHealth*`；深度项复用 `MonitorDock::collectArkRiskEntries`（风险中心与首页同一份采集，评分未改）。
- 目录/搜索/术语：`UI/FeatureCatalog*`、`UI/TermGlossary`、`MainWindow.FeatureCatalog.cpp`；全局搜索经 `setCommandProvider` 收录菜单项、状态按钮、术语。菜单命中只展开并高亮，不执行。

**带筛选跳转协议**：`MainWindow::navigateToPageTarget(dockKey,pageId,filterId)` → 目录跳转后调用 Dock 的 `bool applyNavigationFilter(pageId, filterId)`（`PageNavigationCatalog.h` 用 `requires` 自动检测，不实现就只跳转）。已接：process/list（all/attention/unsigned/hidden）、startup（all/attention/untrusted/hidden/image_hijack）、driver/kernel_modules（all/attention/invalid_signature/suspicious_evidence）。新列表页接骨架照这三个 `*.Verdict.cpp` 抄。

**约束（用户明确要求）**：导航改动只做叠加——不挪 Dock/页签、首页不拆内页签、目录只是标题栏弹层、“实验室”只在目录和搜索里成组；杂项只改了默认选中页（→扫描器）。见 [[ksword-ui-architecture]]。

**Why:** 老用户肌肉记忆优先；功能可发现性靠弹层和搜索补。
**How to apply:** 新增页要进目录就改 `UI/FeatureCatalog.cpp` 精选表（无效条目运行时会被已登记目录校验掉）；新列表页的判定筛选沿用上面的 id 命名并实现 `applyNavigationFilter`。

**未做（后续）**：页内详情面板与 DetailLayoutHost 四模式页脚、进程表判定列、计数胶囊绘制、风险中心评分缺口、首页网络类、HVM/DDMA 状态按钮释义、阶段 4 演示快照、目录快捷键默认键。编译只靠 PR #248 的 CI 验证，GUI 未实机验收（用户自测）。
