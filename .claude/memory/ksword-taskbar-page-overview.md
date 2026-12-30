# Taskbar 页面平铺导航

- 救援模式由 `Ksword5.1.exe` 自身的监护入口负责。主菜单与两个程序的 SOS 监听共用 `shared/rescue/SosHotkeyLauncher`，Taskbar 只负责派发。监护入口先于 Qt 和普通实例互斥处理，使用自身模块路径启动客户端。实际会话仍需验证 UAC、物理输入和桌面返回。见 [SOS 救援桌面](../../docs/SOS救援桌面.md)。

- 入口在独立 `Taskbar` 右侧网格按钮，不在 KSword 主窗口标题栏。`PageOverviewWindow` 是置顶无边框透明工具窗，一级 Dock 各占一列、二三级页缩进，支持名称/完整路径搜索、Enter 跳首项、Esc 收起、拖动和缩放。RGB 只用于列顶和交互面；可见时更新并遵守系统动画开关。底板半透明，文字保持完整不透明度。
- 真实目录由主程序 `UI/PageNavigationBridge` 读取，不在 Taskbar 硬编码菜单。目录在一级 Dock 框架准备好后发布，逐 Dock 初始化并分片发送；不遍历表格单元格、不切换 Tab 以采集。QTabWidget 的显式隐藏项和禁用态保留，内存工作台的五个自绘分段内容页通过 `ksword_navigation_page_titles` 登记。
- R3 协议在 `shared/usermode/KswordPageNavigation.h`，使用有长度上限的 UTF-8 JSON / WM_COPYDATA。双方校验窗口所属 exe 位于同一发行目录，请求令牌和目录代次隔离旧响应；Taskbar 只请求目录或服务端已登记的页面 ID，不传控件指针/函数地址/命令。实际路由保存 QPointer，激活时按外到内恢复 Tab 链并复核可见和启用状态，过期页面要求刷新目录。
- Taskbar 未找到新版 KSword 时显示显式启动入口；运行时点开页面会收起总览并把焦点交给 KSword。主程序和 Taskbar 都要重新构建至统一 `Ksword5.1/x64/Release`，使用者需运行匹配版本。GUI 与跳转效果由用户验收，不能把编译成功当成运行验收。

## 可调背景模糊与字号

- `PageOverviewBackdrop` 在 Qt layered 前景下方维护独立的无激活、无输入原生合成窗口。Windows 11 的 `DWMWA_USE_HOSTBACKDROPBRUSH` 允许桌面采样，`HostBackdropBrush` 自带系统柔化，再接自定义 D2D GaussianBlur 效果；滑条实时写入 `Blur.Amount` 标准差，不以透明度冒充模糊强度。0 隐藏整个模糊层，非零范围为 1–40，默认 20。旧系统或合成初始化失败保留原透明导航，并将调节器标为不可用。
- 背景位置与层序在 `WM_WINDOWPOSCHANGED` 同步，从前景 HWND 读取物理矩形，避免跨 DPI 重复缩放。隐藏时立即隐藏背景，析构关闭合成目标；不截屏、不读取桌面像素、不排除用户截图。底栏调节值保存在 EXE 同目录 `TaskbarPageOverview.ini`。
- 页面正文 11pt、列标题 12pt，顶部控件 10.5pt；仍使用 184px 列宽、25px 页面行、34px 列标题和原窗口尺寸比例。顶部按原 9pt 工具行测量并锁定高度，再增大字体；模糊控件放入原底栏，不新增工具行。GUI 模糊和字号效果仍由用户实机验收。

## 三种形态与主程序入口（2026-12-29）

- 形态约定只在 `shared/usermode/KswordTaskbarLayout.h`：`Taskbar.ini` 的 `Layout/Mode`（docked/autohide/floating）由 Taskbar 自己写，主程序只读；主程序切形态一律运行 `Taskbar.exe --layout <名称>`。Taskbar 已运行时新进程广播登记消息 `KSword.Taskbar.ApplyLayout.v1`（lParam 固定值过滤），旧实例保存后走 PID 接替重启；接替参数会剥掉 `--layout`，否则设置里改过的形态在重启时被旧命令行覆盖。旧实例对该消息调用 `ChangeWindowMessageFilterEx`，以便普通权限主程序能通知管理员权限的 Taskbar。转交形态的第二个进程必须先关掉自己的单实例句柄，否则接替实例会误判已有实例而退出；形态只有真正写进 ini 才重启。ini 写不进去时实际形态可能和配置不同：Taskbar 在窗口属性 `KSword.Taskbar.RunningLayout.v1` 上公布实际形态，主程序判断“当前形态”要读它（`activeLayoutMode()`），不能只读 ini。
- 自动隐藏条不登记 AppBar，用 100ms 读 `GetCursorPos`：贴顶 250ms 才显示（避免甩到顶端点浏览器标签误弹），离开 700ms 收起；地震预警强制显示；前台窗口覆盖整块显示器且非最大化时不弹出。浮窗只建一个窗口，`Qt::ToolTip` 窗口没有系统菜单，`startSystemMove()` 会失败，需回退 `WM_NCLBUTTONDOWN/HTCAPTION`，并在 nativeEvent 里放行 `SC_MOVE`；位置在 `WM_EXITSIZEMOVE` 保存。
- 主程序入口：标题栏“Taskbar”按钮、工具菜单 Taskbar/开机自启、功能目录，统一打开 `TaskbarCompanion/TaskbarIntroDialog`。示意图是 `Resource/TaskbarIntro/*.svg`，按 Taskbar 源码配色/尺寸/按钮图标路径绘制，图内不放需翻译的文字。
- 主程序默认以管理员运行，介绍窗“启动 Taskbar”在 KSword 已提权时不能直接 QProcess 启动：程序目录可能被普通权限改写，子进程会继承管理员令牌。现在经桌面外壳（IShellWindows → 桌面视图 → Shell.Application.ShellExecute）以资源管理器的普通令牌启动，外壳不可用就报错、不退回提权启动。Taskbar 要想以管理员运行只能走带目录权限检查的计划任务。相应地 Taskbar 的 main 把 CreateMutexExW 的 ERROR_ACCESS_DENIED 当作“已有实例”（普通权限打不开管理员实例的互斥体），照常转交形态。
- 自启名称（Run 值名、快捷方式名、`\KSword\` 下任务名）固定在 `shared/usermode/KswordAutostart.h`，不可翻译，否则换语言后找不到已写入的项。计划任务用任务计划程序 COM 接口写入（`AutostartTaskRegistration.cpp`）：已提权时在本进程直接注册，未提权时以管理员身份运行 KSword 自己（`--ksword-autostart-register <taskbar|main|hud> <SID>`，在 main 最前面处理，完成即退出）。不用 `schtasks /SC ONLOGON`：它默认禁止电池启动，72 小时后还会结束进程。不用 `/XML` 临时文件：等待 UAC 时它可能被同用户的低权限进程替换。也不用提权 PowerShell：它是 .NET 程序，会按用户可改的 `COR_ENABLE_PROFILING`/`COR_PROFILER_PATH` 在脚本运行前加载任意 DLL。写入 Run/启动文件夹时会删掉“启动应用”(StartupApproved) 里的禁用记录，否则新写的项仍按禁用处理。KSword 主程序默认“启动时自动请求管理员权限”，用 Run 键或启动文件夹自启会在登录后弹一次 UAC。
- 计划任务的两条安全约束（评审逐轮补出来的）：任务名必须带账户 SID（`\KSword\Taskbar-<SID>`），否则同机多账户互相覆盖、互相误报“已开启”；“最高权限”只能指向只有 SYSTEM/Administrators/TrustedInstaller 能改的目录（`AutostartLocationCheck.cpp`）。标准用户也不能跳过：设置时要以管理员身份运行同目录的 KSword 注册助手，它的 DLL 在 main 之前加载，助手里的复查来不及，必须在 ShellExecuteEx 前拦住。只用当前账户的非提权令牌做 AccessCheck 不够，别的标准用户单独持有的写 ACE 查不出来，必须同时扫描所有者和 DACL 白名单，还要覆盖上级目录链（能改名就能整体替换）。还有第三条：所有提权进程（计划任务启动的目标，以及注册助手）都继承用户环境，HKCU\Environment 可被普通进程修改，QT_PLUGIN_PATH 等能让 Qt 在管理员进程里加载可写目录的 DLL。任务动作要带 `--ksword-autostart-task`；Run 键和启动文件夹条目带 `--ksword-autostart-entry`：KSword 默认启动时会 runas 重新运行自己并原样转交参数，提权后的进程按 HKCU\Environment 重新生成环境（不继承父进程），只能凭标记在提权后的进程里清理。三个目标程序和注册助手在 main 第一行调用 `shared/usermode/KswordAutostartLaunchGuard.h` 清理环境：按前缀删 QT_*/QML*/KSWORD*（插件目录、插件 Python、Ghidra/Java、驱动偏移数据等覆盖项）以及 PYTHON*/COR_*/DOTNET_*/JAVA_*/NODE_* 等子进程会读取的注入变量，PATH 换成固定的系统目录（System32/Windows/Wbem/WindowsPowerShell/OpenSSH，不沿用机器 PATH：安装程序会往里加用户可写目录，管理员进程按裸名找 powershell.exe 会命中），重置 SystemRoot/windir/ComSpec，执行 SetDllDirectoryW("")。MSVC CRT 有自己的环境副本，Qt 用 getenv_s 读的就是它，所以必须同时调 `_putenv_s`/`_wputenv_s`，只调 SetEnvironmentVariableW 无效。
- 启动 Windows 自带程序一律用绝对路径：`shared/usermode/KswordSystemExecutable.h`（`WindowsPowerShellPath()`，System32 由 GetSystemDirectoryW 取得）。KSword 默认以管理员运行，按裸名启动 `powershell.exe` 或用 `QStandardPaths::findExecutable` 会按 PATH 查找，PATH 里任一普通用户可写目录都能让同名程序以管理员运行。`CodeIntegrity.cpp` 属于 Light/CLI 工程，用的是文件内的同名写法。插件找 `python.exe`/`py.exe` 仍按 PATH 查找，未处理。
