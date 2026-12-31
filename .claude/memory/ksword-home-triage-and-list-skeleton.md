---
name: ksword-home-triage-and-list-skeleton
description: 首页体检、常驻功能目录侧栏、首次聚光灯引导、判定筛选与原因/建议说明条的组件位置、带筛选跳转协议和老用户约束
metadata:
  type: project
---

2026-12-25 分支 `claude/triage-home-nav-b3ada4`（设计见 `docs/首页排查与导航心智模型设计.md`）落地了“打开就知道哪里有问题”的主流程；2026-12-29 第二轮按用户实测反馈改了引导、目录和进度。

**组件位置（Ksword5.1/Ksword5.1/）**
- 判定等级：`UI/VerdictPresentation`。判定列只画**着色文字**（`VerdictTextColor`），高危/可疑行用 `VerdictRowTint` 整行淡底色；**不画胶囊/徽章**（用户明确否决）。
- 页内说明：`UI/VerdictGuidanceStrip`（objectName `ksVerdictGuidanceStrip`），只在选中被标出的行时显示“原因 / 建议”两行，其余时间隐藏；**只有右上角一个关闭按钮，没有处置按钮**（2026-12-31 用户：老用户看了也烦）。关闭是全局偏好 `ks::ui::VerdictGuidancePreference`（QSettings `VerdictGuidance/stripHidden`，重新开启时删除该值，救援实例不写，清单 `qs_verdict_guidance`），在设置-外观-交互与滚动“在列表下方显示原因与建议”恢复（点“应用”才生效）；关闭期间 setGuidance 照存文字，重开立即显示当前行。引导指向说明条前先查 `isGuidanceVisible()`。“原因”必须引用后端已采集的证据。启动项说明集中在 `StartupDock/StartupVerdict.cpp::BuildStartupVerdictGuidance`。旧的 `UI/DetailActionFooter`（底部“下一步”动作栏）已删除：用户说“所有人都知道要右键”，底部栏没有实际作用。
- 怎么用：只做首次可跳过的聚光灯引导，`UI/SpotlightTour` + `UI/GuideProgress`（版本化，`shouldAutoStart` 判断是否自动开始）。主窗口接线在 `MainWindow.FirstRunTour.cpp`（tourId `firstRun`），“选项”菜单“新手引导”（`menu.feature_tour`）可重放。首次引导目标靠 objectName：`ksHomeHealthRerunButton`、`ksHomeHealthDeepButton`、`ksHomeCheckRowProcess`、`ksPrivilegeStatusRow`、`ksResultFilterBar`，改名要同步引导。
- 逐页首次引导（2026-12-31）：`UI/PageTour` + 静态步骤表 `UI/PageTours/PageTourTable.<分组>.cpp`（每行 宿主键/页 id/版本/目标名/标题/正文；宿主键=Dock 布局键或独立窗口键如 `process_detail`），主窗口接线 `MainWindow.PageTour.cpp`（当前页=Dock 目录里最深的 current 页，同层并列时取目标可见的那页）。**新增页面要在对应表里加行**，并给目标控件 `setProperty("ks_tour_target", "ks_...")`——**不要为引导新设 objectName**：普通按钮有 objectName 就不再共用主窗口按钮样式表（`FlatButtonTheme.cpp` `canShareMainButtonStyle`），F5 也会按 objectName 含 refresh 去找刷新键。独立窗口用 `InstallPageTourHost(window, 键, {tabs})`，标签页用 `ks_page_tour_id` 属性登记页 id。只对走完首次引导的用户自动弹出；“选项 › 本页引导”（Shift+F1，命令 `app.page_tour`）任何人可重看。页面带筛选标签时自动追加原列表页三步（原 `listPages` 小引导已并入，`MainWindow.ListPageTour.cpp` 已删）。实验页只给用途+风险两步（读其代码的代理会被安全审核拦下）。
- 启动项判定：`StartupVerdict` 按后端 `sourceTypeText` 分级。计划任务：只有“删了 SD 且 COM 枚举确认看不到”才是隐藏（Danger）；扫描令牌读不了的任务是 `StartupVerdictKind::Restricted`（无法检查，不计隐藏、不计需关注）；删 SD 但 API 仍列出是 `Anomaly`（提示）。COM 会按调用者 DACL 静默过滤任务，这是“隐藏 48”误报的来源，后端用 AccessCheck 区分（`ksword/startup/startup_hidden_task*.cpp`）。KswordARKLight/KswordCLI 的 `shared/usermode/backend/startup/StartupHidden.cpp` 仍是旧逻辑。
- 签名：`ks::process::IsFileSignedByTrustedCatalog` 补系统签名目录校验，进程与启动项都先查嵌入签名再查目录。每个线程/调用用独立 WINTRUST_DATA 与 HCATADMIN。
- 首页：`WelcomeDock/HomeHealthPanel` 每类一行（`HomeCheckRow`），检查中逐行显示进度、完成一类显示一类；轻量类别在四个低优先级线程并行，签名校验每类 2–4 线程。启动项行写“隐藏 X · 疑似隐藏 Y · 映像劫持 Z · 签名不可信 W”。“项目与社区”默认展开。深度项复用 `MonitorDock::collectArkRiskEntries`（带逐来源进度回调）。
- 功能目录：常驻左侧栏 `UI/FeatureNavigator*`，数据在 `UI/FeatureCatalog`（每条带 summary）。首次使用（没有 ADS 布局文件也没有 `Navigator/*` 设置）展开并固定；老用户默认窄图标栏，可从菜单完全隐藏。侧栏**不进 ADS 状态**，布局版本保持 7。标题栏入口在第一格，默认快捷键 Ctrl+K。旧 `FeatureCatalogPopup` 已删除。
- 参数页：`UI/ParameterForm`（分区 + 每个字段一行释义）、`FlagMaskEditor`、`EnumValueCombo`、`NumericValueEdit`（`0x` 前缀为十六进制，否则按字段默认进制；掩码默认十六进制）。
- 进度：`UI/InlineProgressStrip`（400 ms 后才出现，可带取消）、`AsyncOperationToken::reportProgress` + `AsyncOperation::setProgressCallback`（约 100 ms 合并一次）、`kProgress::kIndeterminateProgress`（不确定进度用滑块，别写假百分比）。

**带筛选跳转协议**：`MainWindow::navigateToPageTarget(dockKey,pageId,filterId)` → 目录跳转后调用 Dock 的 `bool applyNavigationFilter(pageId, filterId)`（`PageNavigationCatalog.h` 用 `requires` 自动检测，不实现就只跳转）；从首页跳转会清空目标页搜索词。已接：
- process/list：all/attention/unsigned/untrusted/hidden（需关注不含无签名）；process/deep_detection：attention（会跑一次快速视图比对）。
- startup：all/attention/untrusted/hidden/image_hijack。
- driver/kernel_modules：all/attention/invalid_signature/suspicious_evidence/unverifiable。
- monitor/ark-risk：all/attention/cross_view/hooks/callbacks/driver_integrity/memory（2026-12-30 第 2 轮）。默认“需关注”= 判定为可疑或高危（第 8 轮起驱动/CPU/回调行的判定来自共享判定表，可能低于 50 分）。
- 第 5 轮新接（每页都收 all/attention，多数收 unverifiable）：service/service.general：hidden/untrusted/unsigned；driver/integrity：flagged；driver/module_cross_view：mismatch；process/cross_view：anomaly（默认）；process/deep_detection：differences；kernel/audit.inline：unresolved/disk_diff；audit.iat：import_redirect/export_redirect；audit.callbacks：unresolved；object.procedures：hidden_hook；audit.unified：notice；memory 三页：risk_items（默认）及 writable_exec/code_page、rwx/nonmodule_exec、private_exec。目前只有首页传筛选 id，这些新 id 还没有调用方。
新列表页接骨架照这几个 `*.Verdict.cpp` 抄。“隐藏”作名词时用语境词条 `verdict.hidden`（源串“隐藏”英文是动词 Hide）。

**风险中心与首页共用一份快照**（第 2 轮）：评分/判定/分组/筛选/合并规则在 `shared/evidence/ArkRiskScore`（测试 `KswordARKLightTests/ArkRiskScoreTests.cpp`）；快照仓在 `MonitorDock/MonitorDock.ArkRiskSnapshot.cpp`（泄漏单例，按发布序号取最新，取消的一轮只覆盖采到的分组）；页面骨架在 `MonitorDock.ArkRiskVerdict.cpp`。首页无驱动时发布 `driverUnavailable` 空快照，不触发全局 R0 弹框。阈值只在 ArkRiskScore.h（高危 70、可疑 50），别在页面里再写 50/70。三个新补的风险位（类映像内存、私有可执行、PID 字段不一致）只给“提示”、0 分，等用户实测读数再决定是否计入需关注。
ASR 规则名统一用 `MiscDock/ApplicationControlAsrCatalog.h` 的微软官方名（19 个 GUID）。

**判定列与页内详情**（2026-12-30 第 3 轮）：
- 进程判定列：`TableColumn::Verdict`，逻辑索引追加在最后（66，Count=67），这样旧的列覆盖和自定义视图索引不变；显示位置靠 `createProcessTable` 里的 `moveSection` 紧跟进程名（列顺序不持久化）。只在监视/详细/安全三个预设默认显示。判定在 `rebuildTable` 里由 `stampProcessRowVerdicts` 写进行，规则与筛选计数、说明条同一份（`ProcessDock.Verdict.cpp`）；单元格在 `ProcessDock.VerdictColumn.cpp`；排序键 `processVerdictOrderKey`（严重度×16+种类），列表和友好视图共用。判定列可见时会触发后台签名校验（默认监视视图也会跑）。
- 页内详情：进程在 `ProcessDock.ListDetail.cpp`，启动项在 `StartupDock.DetailPane.cpp`，都用 `registerStructuredHost` 的 6 参数显式重载。启动项的字段构造在 `StartupEntryDetail.cpp`，右键弹窗和页内详情共用；切换分类时重新登记同一份详情。
- `DetailLayoutHost::setBottomExpandOnRowClick(false)`：下方折叠方案里单击行不自动展开，只能从箭头栏展开。进程页用了它，保持老用户的点击手感；启动项沿用全局行为（单击即展开）。这个宿主在下方折叠方案里每次单击都会把分隔比例重置成默认值，是已有行为。
- 改 `DetailLayoutHost` 私有签名前，先看 `tools/test_detail_layout_first_frame.py`：它给 `handleViewClicked` 等写了桩函数（本地夹具，CI 并不调用）。

**第 4 轮（2026-12-30，未编译）**：
- 侧栏重做：包角规则见 [[ksword-ui-architecture]]。层级是分组行（18px 图标 + DemiBold）→ 缩进条目（左侧引导线，当前页在引导线上标强调色）；说明只在悬停和筛选时出现；“全部页面”按 Dock 分层（`FeatureCatalogPageRecord` 加了 `parentId/depth/title`）。新 objectName `ksFeatureNavigatorMotionHost`。筛选文字在窄栏静止时不生效但保留，Ctrl+K 再开仍能全选上次关键词；展开/收起时没有命中的分组图标按 `filteredOut` 淡入淡出，不能突然消失（用户原话“图标点开就消失”）。去掉缝隙后拖拽条贴着浮动滚动条，滚动条右侧用 `SetFloatingScrollbarInsets` 让出 `kColumnGap`。收起动画期间点击窄栏图标靠 `FeatureNavigator::eventFilter` 转发（按下与双击都转发，只在图标列 x<39 内）。
- 首次启动链：tourId `mouseless`（v1，`Guides/mouseless`）。首次运行自动开无鼠标教程，走完或“稍后再学”都记为完成，约 0.8 秒后接 `firstRun` 整体引导；中止不记录。自动开的那次会临时打开无鼠标模式，关闭教程后恢复原状态（期间用户自己切换过就不恢复）。老用户与救援实例不自动开。教程代码拆到 `UI/MouselessNavigationTutorial.cpp`。
- 持久化内容管理器：工具菜单“后台任务”正下方（`ksMenuPersistenceManagerAction`），`UI/PersistenceManager*` + Qt-free 的 `ksword/persist/`（清单 → 定位 → 只读探测 → 扫描 → 删除/退出时删除）。**新增任何会在本机留下东西的写入点（QSettings、注册表、AppData/Temp/exe 目录文件、服务、证书、计划任务、ETW 会话、Run 键等），必须同步加进 `persist_catalog*.cpp`**，否则用户看不到。删除只认清单允许根下、重新扫描复核过的那一份；文件只进回收站，失败不降级为永久删除；退出队列只在内存里，由 `main.cpp` 的 `ExitDeletionGuard`（在 `KswordApplication` 之前构造）执行，救援实例跳过。清单套件 `PersistCatalogTests` 在 KswordARKLightTests；CI 的 arklight 路径过滤已含 `ksword/persist/`。
- 共享组件新增：`confirmDestructiveAction(QWidget*, const DestructiveConfirmRequest&)`（不记住选择的重载）；表格属性 `ksword_table_export_disabled` 让共享右键菜单不出现“导出”。

**第 5 轮：骨架第一批铺开 11 页（2026-12-30，未编译）**：
- 共享接口（新页照抄）：`UI/VerdictTableSupport`（`ApplyVerdictCell`、`ApplyVerdictRowTint`、`InstallVerdictRowTintRefresh`、`CountVerdictCellFilters`、`VerdictRowMatchesFilter`、给自定义模型用的 `VerdictRowRoleData`）；`VerdictPresentation` 的 `VerdictCellFilter` 谓词（`MakeAll/Attention/LevelVerdictCellFilter`）；`UI/VerdictAdapters`（ArkRiskVerdict→VerdictLevel，与风险中心同表）；`integrity::verdictLevelOf(flags[, confidence])`（Tier 高危位仍为高危，带置信度时与 ArkRiskScore 取更严重者）。
- `KernelResultTable`：`setVerdictColumn/setVerdictFilters/setCurrentVerdictFilter` + `projectionPublished` 回调；行在工作线程由工厂建，**底色只能在 `Model::data` 绘制时求值**，工作线程里不许碰主题函数。MemoryDock 的 `CoreReadOnlyModel` 同理（`extraCell` 在 GUI 线程、`extraMatches` 在工作线程）。
- 超过 1000 行的 Dock 头文件（DriverDock.h、ProcessDock.h、KernelDock.h、MemoryDock.h）都是靠“一个 friend/嵌套辅助类 + 一个 shared_ptr 状态成员”净零接入的：`DriverIntegrityVerdictPages`、`ProcessDock::VerdictPages`、`KernelDockVerdictAccess`、`ksword::memory_dock::EvidenceVerdictPanel`。再接新页沿用这些类，别往头文件里加成员。
- KernelDock 的 `applyNavigationFilter` 在 `KernelDock.NavigationFilter.cpp`，按 objectName `ksKernelObjectTypeProcedureTab`/`ksKernelPatchHookAuditTab` 转发到页签的 `applyVerdictFilter`；ObjectType 页在惰性页里，没建好时筛选会被丢掉（目前没有调用方传它）。
- 列表页引导按筛选标签控件地址登记（一个 Dock 里可有多条），从当前可见的那条开始。
- 口径差已在第 8 轮统一（见下）。
- 刻意不做：线程列表、Minifilter 树判定（树页签当前时隐藏筛选条）、驱动›驱动服务。FastIo 第 8 轮起按证据类走共享判定表。

**第 8 轮：判定口径统一（2026-12-31，未编译，用户逐项确认）**：共享判定表 `shared/evidence/ArkRiskVerdictRules.h/.cpp`（Qt/Win32-free，测试 `KswordARKLightTests/ArkRiskVerdictRulesTests.cpp` 并入“ARK risk score”套件，下限 550）。行判定 = 表下限与分数判定（≥50 可疑、≥70 高危）中更严重者；分数只用于排序。用户定的等级：OWNER_MISMATCH 在 MajorFunction/FastIo/StartIo/中断对象 = 提示、在 DriverObject/PsLoadedModules/DriverSection/设备栈根 = 可疑；两个环 = 提示；CROSS_DRIVER_ATTACH 只出文字不定级；DESCRIPTOR_INVALID 在 IDT（及未知类）= 可疑、GDT = 提示、同行有 QUERY_FAILED = 无法检查；TARGET_NON_EXEC 与 IDT 三个基线位 = 可疑；HIDDEN_HOOK/PROC_DETOUR/OUTSIDE_DRIVER_IMAGE = 高危；其余沿用页面原等级。**这些等级来自读代码，没有实机读数**（尤其 IDT DESCRIPTOR_INVALID 在干净机器上出现多少）。回调行 `ClassifyArkCallbackRow`（`ArkCallbackRowKind` 的整数值存进回调列表单元格，别重排），`listInRiskCenter` = 判定达到提示或分数 ≥20、未注册行从不入列，风险中心直接用它。主程序显示的驱动侧 `row.riskScore` 已换成共享分数（Light 的 DriverEnumerator/KernelFacade 仍显示驱动侧分数）。风险中心“驱动完整性”来源原先用空驱动名查询、R0 什么都没查（死来源）：现在 `MonitorDock/ArkRiskDriverSweep` 用 EnumDeviceDrivers 列模块、逐个 `queryDriverIntegrity(名, 0, DRIVER_OBJECT)`，只记录可疑及以上（提示行太多只计数）；CPU/IDT 只由“CPU 完整性”来源采（去掉了重复计数）。服务名与文件名不同的驱动查不到驱动对象，计为 no_driver_object（驱动页同样）。排序 `ArkRiskRowRanksBefore`（先判定后分数）。同类空驱动名 bug 仍在 `KernelPatchHookAuditScan.cpp`、`ProcessDetectionExtra.cpp`。客户端 `queryDriverIntegrity` 的响应缓冲改为按 maxRows 分配（上限仍 4 MiB，默认 4096 行时不变）；逐驱动首轮只给 512 行，被截断再按默认预算重查。R0 对同一 KLDR 条目写 PS_LOADED_MODULES 与 DRIVER_SECTION 两行同样的风险位，逐驱动采集只保留前者。驱动对象已引用、但行上带“没查成”位（不可用/查询失败/DynData 缺失/截断/布局未验证）时来源记为不完整（Codex P1：不能把没查成当成查过且干净）；本机 DynData 不全时驱动完整性类别会常显“检查不完整”，这是如实结果。CPU 来源只看 CPU/描述符表/MSR/IDT/GDT 类的行（同协议顺带的模块视图行目标为 0、与 CPU 无关）。约 200 个模块的耗时要看日志“驱动完整性逐个查询…耗时”。

**第 6 轮：详情与摘要排版（2026-12-31，进程列表页试点，未编译）**：用户要求“非全屏时详情从窗口右侧凸出来、全屏时保持置底，两种都加动画、可折叠可永久关闭”（理由：不全屏大概率有横向空间，全屏大概率不缺竖向空间）；详情改成属性页样式；采集摘要覆盖到表格上、鼠标碰到就隐藏，末尾统一 ⓘ。用户决定三项先只在进程页做，看过再推广到其他页。实现要点见 [[ksword-ui-architecture]] 2026-12-31 条。第 7/8 轮（用户看过后说“可以铺开到所有页”）：右侧面板铺到 30 处登记（单一所有者、全局收起/关闭状态、快捷键作用域改 list；深度隐藏进程检测因按结果页隐藏详情而排除），摘要覆盖层铺到另外 11 页；ⓘ 改成文字显示时隐藏、指针靠近才出现在摘要起点，单击复制（用户原话：点击是为了“鼠标即使靠近隐藏也能复制那段”）；面板加快捷操作按钮（只在右侧面板）。已知：WinAPIDock 与行为分析样本页的 showDetailsForIndex 在面板收起成把手时只更新内容不展开。首页深度类别卡片：风险中心列出的“无法检查”行（例如回调来源在本机定位失败）计入 `unverifiable` 并把类别状态提为 Partial（首页结论“有 N 类未查完”按状态统计，卡片与结论必须同一判断），卡片写“N 个无法检查”；来源本身失败另置 `DeepCategorySourceIncomplete` 位，才写“部分来源失败或结果不完整”；风险中心摘要同样单列“无法检查 N”（`ArkRiskTally::unverifiable`，不计入 total）。

**约束（用户明确要求）**：不挪 Dock/页签、首页不拆内页签；“实验室”只在目录和搜索里成组；杂项只改了默认选中页（→扫描器）。见 [[ksword-ui-architecture]]。

**Why:** 老用户肌肉记忆优先；新用户靠常驻目录和首次引导上手，引导不能变成常驻“牛皮藓”。
**How to apply:** 新增页要进目录就改 `UI/FeatureCatalog.cpp` 精选表并写 summary；新列表页的判定筛选沿用上面的 id 命名并实现 `applyNavigationFilter`；新的耗时操作用 InlineProgressStrip，能安全停的才给取消。

**未做（后续）**：其余约 40 页逐页接骨架（适配层第 5 轮已做好）。已知遗留：历史快照行的签名文字“历史快照”被判成“无法检查”；检测行按 PID 匹配时整行标红但判定列可能写“可信”。另有首页网络类、阶段 4 演示快照、列表页引导单独重放入口。编译只靠 CI 验证，GUI 未实机验收（用户自测）。
