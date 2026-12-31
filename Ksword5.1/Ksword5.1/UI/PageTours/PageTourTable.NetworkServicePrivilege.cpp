#include "PageTourTables.h"

// ============================================================
// PageTourTable.NetworkServicePrivilege.cpp
// 作用：逐页首次引导步骤表——网络、服务、权限 Dock 及其对话框。
// 格式与规则见 PageTourTables.h：每行一个步骤，同一页的行连续排列。
// 说明：
// - 父页签的子页是独立目录页时，按每个子页 id 各写一份；纯容器父页（防火墙、网络分析、WFP、NDIS、账号）不写；
// - 网络分析各分区共用顶部刷新按钮，每个子页都带这一步；进程详情窗里嵌入的网络分析页不属于网络 Dock 宿主，不会触发这里的引导；
// - 服务 Dock 的列表没有独立目录 id，打开时当前页总是右侧“常规”页签，列表引导因此写在 service.general 下；
// - 未接入界面的“进程限速”“连接管理”页不写；防火墙规则编辑、路由编辑是模态对话框，不加引导；
// - 报文详情、HTTPS 详情两个独立详情窗按页签分别写（宿主键 packet_detail / https_detail）。
// ============================================================

namespace ks::ui::page_tours
{
    const QVector<PageTourRow>& NetworkServicePrivilegeRows()
    {
        // rows：本分组全部步骤；每行依次为 宿主键 / 页 id / 版本 / 目标 objectName / 标题 / 正文。
        static const QVector<PageTourRow> rows{
            // ---- 网络 › 流量监控 ----
            {"network", "traffic", 1, "", "流量监控", "实时查看各进程的网络收发与数据包"},
            {"network", "traffic", 1, "ks_network_traffic_start", "开始监控", "开始抓取本机收发的报文，点“停止监控”可随时结束。"},
            {"network", "traffic", 1, "ks_network_traffic_filter", "网络筛选器", "组内条件需同时满足，任一规则组命中即显示，改完点“应用”。"},
            {"network", "traffic", 1, "ks_network_traffic_table", "报文列表", "每行一个报文，双击可查看完整内容和十六进制字节。"},
            // ---- 网络 › QoS 管理 ----
            {"network", "qos", 1, "", "QoS 管理", "为程序设定上行限速或优先级标记，保存后写入系统策略。"},
            {"network", "qos", 1, "ks_network_qos_scope", "策略对象", "先选作用范围，指定程序时再填写 exe 路径。"},
            {"network", "qos", 1, "ks_network_qos_save", "保存策略", "保存后立即写入系统 QoS 策略，读取和写入需要几秒。"},
            {"network", "qos", 1, "ks_network_qos_table", "现有策略", "选中一条可载入编辑、启用或删除，删除后立即失效。"},
            // ---- 网络 › NIDS ----
            {"network", "nids", 1, "", "入侵检测", "按规则检查流量里的可疑攻击行为"},
            {"network", "nids", 1, "ks_network_nids_start_capture", "开始流量监控", "检测只分析流量监控抓到的报文，未抓包时不会出现告警。"},
            {"network", "nids", 1, "ks_network_nids_severity", "告警等级", "选择最低等级，只看达到该等级的告警。"},
            {"network", "nids", 1, "ks_network_nids_alert_table", "告警列表", "命中规则的报文逐条列出，双击查看触发它的报文。"},
            // ---- 网络 › 防火墙 › 事件监控 ----
            {"network", "firewall.events", 1, "", "事件监控", "查看系统防火墙放行或拦截连接的记录，可按程序和端点排查。"},
            {"network", "firewall.events", 1, "ks_network_firewall_history", "刷新历史", "读取系统保留的历史事件，记录多时需要几秒，可随时停止。"},
            {"network", "firewall.events", 1, "ks_network_firewall_live", "开启实时监控", "需要管理员权限，开启后新事件会持续追加到列表。"},
            {"network", "firewall.events", 1, "ks_network_firewall_event_table", "事件列表", "每行一条放行或拦截记录，勾选“仅 DROP”只看被拦截的连接。"},
            // ---- 网络 › 防火墙 › 规则管理 ----
            {"network", "firewall.rules", 1, "", "规则管理", "查看系统全部入站和出站规则，可新增、编辑、启停或删除。"},
            {"network", "firewall.rules", 1, "ks_network_firewall_rule_add", "新增规则", "填写方向、动作和程序，确认后立即写入系统防火墙，需管理员权限。"},
            {"network", "firewall.rules", 1, "ks_network_firewall_rule_delete", "删除规则", "从系统移除所选规则且不可撤销，删除前请核对规则名。"},
            {"network", "firewall.rules", 1, "ks_network_firewall_rule_table", "规则列表", "选中一条规则可查看完整详情，双击可编辑。"},
            // ---- 网络 › 网络分析 › TCP/UDP Cross-View ----
            {"network", "audit.cross-view", 1, "", "连接对比", "对比多种连接枚举结果，标出隐藏连接"},
            {"network", "audit.cross-view", 1, "ks_network_audit_refresh", "刷新", "重新采集各分区数据，部分来源需要驱动，采集时显示进度。"},
            {"network", "audit.cross-view", 1, "ks_network_audit_cross_search", "搜索", "按 PID、进程、端点或状态同时筛选三张表。"},
            {"network", "audit.cross-view", 1, "ks_network_audit_cross_terminate", "终止 TCP", "断开所选 TCP 连接，使用它的程序会立即掉线，不可撤销。"},
            // ---- 网络 › 网络分析 › AFD ----
            {"network", "audit.afd", 1, "", "AFD 句柄", "列出各进程打开的套接字句柄，可看出哪些进程在用网络。"},
            {"network", "audit.afd", 1, "ks_network_audit_refresh", "刷新", "重新采集各分区数据，部分来源需要驱动，采集时显示进度。"},
            // ---- 网络 › 网络分析 › WFP › Provider ----
            {"network", "audit.wfp.provider", 1, "", "WFP 提供者", "列出向网络过滤平台登记的提供者，可看出哪些软件在过滤网络。"},
            {"network", "audit.wfp.provider", 1, "ks_network_audit_refresh", "刷新", "重新采集各分区数据，部分来源需要驱动，采集时显示进度。"},
            // ---- 网络 › 网络分析 › WFP › Sublayer ----
            {"network", "audit.wfp.sublayer", 1, "", "WFP 子层", "列出过滤规则所属的子层及其权重和提供者。"},
            {"network", "audit.wfp.sublayer", 1, "ks_network_audit_refresh", "刷新", "重新采集各分区数据，部分来源需要驱动，采集时显示进度。"},
            // ---- 网络 › 网络分析 › WFP › Callout ----
            {"network", "audit.wfp.callout", 1, "", "WFP 标注", "列出驱动登记的标注函数，安全软件和抓包工具常在这里挂接。"},
            {"network", "audit.wfp.callout", 1, "ks_network_audit_refresh", "刷新", "重新采集各分区数据，部分来源需要驱动，采集时显示进度。"},
            // ---- 网络 › 网络分析 › WFP › Filter ----
            {"network", "audit.wfp.filter", 1, "", "WFP 过滤器", "列出全部过滤规则及其动作和条件，可找出放行或拦截流量的规则。"},
            {"network", "audit.wfp.filter", 1, "ks_network_audit_refresh", "刷新", "重新采集各分区数据，部分来源需要驱动，采集时显示进度。"},
            // ---- 网络 › 网络分析 › NDIS › Miniport ----
            {"network", "audit.ndis.miniport", 1, "", "网卡列表", "列出系统网卡及其状态、物理地址和速率。"},
            {"network", "audit.ndis.miniport", 1, "ks_network_audit_refresh", "刷新", "重新采集各分区数据，部分来源需要驱动，采集时显示进度。"},
            // ---- 网络 › 网络分析 › NDIS › Binding ----
            {"network", "audit.ndis.binding", 1, "", "绑定与过滤", "列出网卡上的协议绑定和过滤组件及其所属模块。"},
            {"network", "audit.ndis.binding", 1, "ks_network_audit_refresh", "刷新", "重新采集各分区数据，部分来源需要驱动，采集时显示进度。"},
            // ---- 网络 › 网络分析 › NDIS › Protocol ----
            {"network", "audit.ndis.protocol", 1, "", "协议接口", "列出各网卡上的 IPv4、IPv6 协议接口及其连接状态。"},
            {"network", "audit.ndis.protocol", 1, "ks_network_audit_refresh", "刷新", "重新采集各分区数据，部分来源需要驱动，采集时显示进度。"},
            // ---- 网络 › 网络分析 › NDIS › 未知/未证明 ----
            {"network", "audit.ndis.unknown", 1, "", "未证明组件", "列出无法确认类型的网络组件及所属模块，可作为排查线索。"},
            {"network", "audit.ndis.unknown", 1, "ks_network_audit_refresh", "刷新", "重新采集各分区数据，部分来源需要驱动，采集时显示进度。"},
            // ---- 网络 › 网络分析 › NSI ----
            {"network", "audit.nsi", 1, "", "NSI 指标", "列出系统网络接口返回的各类计数及是否截断，用来核对其他页签。"},
            {"network", "audit.nsi", 1, "ks_network_audit_refresh", "刷新", "重新采集各分区数据，部分来源需要驱动，采集时显示进度。"},
            // ---- 网络 › 端口诊断 ----
            {"network", "port-diagnostics", 1, "", "端口诊断", "查看端口被谁占用，必要时解除占用"},
            {"network", "port-diagnostics", 1, "ks_network_port_number", "本地端口", "填写要检查的本机端口并选择协议，IPv4 和 IPv6 都会检查。"},
            {"network", "port-diagnostics", 1, "ks_network_port_diagnose", "诊断", "查询占用进程并检测能否独占绑定，只读取不改动系统。"},
            {"network", "port-diagnostics", 1, "ks_network_port_release", "解除占用", "会结束所选占用进程及其全部连接，未保存的数据会丢失。"},
            // ---- 网络 › 请求构造 ----
            {"network", "manual-request", 1, "", "请求构造", "手工构造并发送 TCP、UDP 数据"},
            {"network", "manual-request", 1, "ks_network_manual_mode", "请求模式", "先选 TCP 或 UDP，下方只显示该模式用得到的参数。"},
            {"network", "manual-request", 1, "ks_network_manual_remote", "远端地址", "填写目标 IPv4 地址和端口，请求会真实发到对方主机。"},
            {"network", "manual-request", 1, "ks_network_manual_execute", "发送请求", "按当前参数发送一次，调用结果和回应显示在执行记录里。"},
            // ---- 网络 › 多线程下载 ----
            {"network", "download", 1, "", "多线程下载", "分段并行下载文件"},
            {"network", "download", 1, "ks_network_download_url", "下载地址", "填写 HTTP 或 HTTPS 链接，再确认保存目录和线程数。"},
            {"network", "download", 1, "ks_network_download_start", "开始下载", "新建一个下载任务，进度显示在下方任务列表。"},
            {"network", "download", 1, "ks_network_download_tasks", "任务列表", "每行一个任务，选中后可在下方查看各分段进度。"},
            // ---- 网络 › HTTPS解析 ----
            {"network", "https", 1, "", "HTTPS解析", "用本地代理解密 HTTPS 流量，需信任根证书"},
            {"network", "https", 1, "ks_network_https_trust_cert", "信任证书", "会把根证书加入当前用户的受信任列表，只在自己的环境中使用。"},
            {"network", "https", 1, "ks_network_https_start_proxy", "启动代理", "启动后再点“应用系统代理”，浏览器流量才会经过这里。"},
            {"network", "https", 1, "ks_network_https_apply_proxy", "应用系统代理", "会改写当前用户的系统代理，点“还原系统代理”可恢复原设置。"},
            // ---- 网络 › 路由表 ----
            {"network", "route", 1, "", "路由表", "查看本机的网络路由规则"},
            {"network", "route", 1, "ks_network_route_refresh", "刷新", "重新读取 IPv4 和 IPv6 路由表。"},
            {"network", "route", 1, "ks_network_route_add", "新增路由", "默认只在本次开机有效，勾选持久后重启仍会保留。"},
            {"network", "route", 1, "ks_network_route_remove", "删除路由", "会删除所选路由及其持久副本，删错可能导致断网。"},
            // ---- 网络 › ARP缓存 ----
            {"network", "arp", 1, "", "ARP缓存", "查看局域网地址与网卡地址的对应表"},
            {"network", "arp", 1, "ks_network_arp_add", "新增静态项", "依次填写 IP、MAC 和接口索引，写入后该 IP 固定指向此 MAC。"},
            {"network", "arp", 1, "ks_network_arp_flush", "清空全部", "清空全部条目，动态项会自动重新获取，静态项需要重新添加。"},
            // ---- 网络 › DNS缓存 ----
            {"network", "dns", 1, "", "DNS缓存", "查看和清理本机缓存的域名解析"},
            {"network", "dns", 1, "ks_network_dns_entry", "删除条目", "输入域名或在表格里多选，点删除后下次访问会重新解析。"},
            {"network", "dns", 1, "ks_network_dns_flush", "清空缓存", "清空全部缓存记录，之后访问的域名都会重新解析。"},
            // ---- 网络 › 存活主机 ----
            {"network", "alive-hosts", 1, "", "存活主机", "扫描局域网内在线的设备"},
            {"network", "alive-hosts", 1, "ks_network_alive_adapter", "扫描范围", "选网卡后点“填入”自动算出起止 IP，也可以手动修改。"},
            {"network", "alive-hosts", 1, "ks_network_alive_start", "开始扫描", "向范围内每个地址发送 ping，地址多时需要较长时间。"},
            {"network", "alive-hosts", 1, "ks_network_alive_table", "扫描结果", "回应的主机逐个列出，开了防火墙的主机可能不回应。"},
            // ---- 网络 › hosts文件编辑（目标为内置编辑器自带的保存按钮） ----
            {"network", "hosts-editor", 1, "", "hosts文件", "编辑本机域名到地址的固定对应"},
            {"network", "hosts-editor", 1, "code_editor_save", "保存", "会直接改写系统 hosts 文件，需要管理员权限，改错会让网站打不开。"},
            // ---- 服务（列表与常规页；列表没有独立目录 id） ----
            {"service", "service.general", 1, "", "服务", "查看、启动、停止和配置系统服务"},
            {"service", "service.general", 1, "ks_service_refresh_all", "刷新", "重新读取全部服务并校验签名，首次可能较慢，可中途停止。"},
            {"service", "service.general", 1, "ks_service_table", "服务列表", "选中一项，右侧可查看并修改它的启动类型等属性。"},
            {"service", "service.general", 1, "ks_service_stop", "停止服务", "停止后依赖它的程序和功能会失效，操作前请确认服务用途。"},
            // ---- 服务 › 登录 ----
            {"service", "service.logon", 1, "", "登录身份", "设置服务以哪个帐户运行，改动在服务下次启动时生效。"},
            {"service", "service.logon", 1, "ks_service_logon_apply", "应用登录设置", "指定帐户时要填对密码，密码错误会让服务无法启动。"},
            // ---- 服务 › 恢复 ----
            {"service", "service.recovery", 1, "", "失败恢复", "设置服务第一次、第二次和之后失败时自动执行的动作。"},
            {"service", "service.recovery", 1, "ks_service_recovery_apply", "应用恢复设置", "选“重新启动计算机”时，服务失败会让整台电脑重启。"},
            // ---- 服务 › 依存关系 ----
            {"service", "service.dependencies", 1, "", "依存关系", "列出所选服务依赖的服务，以及依赖它的服务。"},
            {"service", "service.dependencies", 1, "ks_service_dependency_tree", "相关服务", "双击一项即可在服务列表中定位到它。"},
            // ---- 服务 › 审计 ----
            {"service", "service.audit", 1, "", "审计", "汇总触发器、安全设置和风险提示，用来排查可疑服务。"},
            {"service", "service.audit", 1, "ks_service_audit_view", "审计信息", "可搜索字段，复制或导出全部内容。"},
            // ---- 权限 › 账号 › 账号管理 ----
            {"privilege", "privilege.workbench.tab.account_manager", 1, "", "账号管理", "查看本机用户账号和所属组"},
            {"privilege", "privilege.workbench.tab.account_manager", 1, "privilege_accounts_table", "本机账户", "选中一个账户，下方列出它所属的用户组。"},
            {"privilege", "privilege.workbench.tab.account_manager", 1, "ks_privilege_account_disable", "禁用账户", "禁用后该账户无法登录，确认前会先显示变更预览。"},
            {"privilege", "privilege.workbench.tab.account_manager", 1, "privilege_groups_navigation", "关联查看", "按所选账户跳到用户组、权限分配或登录会话页面。"},
            // ---- 权限 › 账号 › 创建与重置 ----
            {"privilege", "privilege.workbench.tab.account_tools", 1, "", "创建与重置", "创建本机标准用户，或直接重置已有账号的密码，需要管理员权限。"},
            {"privilege", "privilege.workbench.tab.account_tools", 1, "ks_privilege_create_user_name", "创建用户", "填写用户名并输入两次密码，新用户会加入 Users 组。"},
            {"privilege", "privilege.workbench.tab.account_tools", 1, "ks_privilege_reset_password", "重置密码", "直接覆盖目标账号的密码，它加密的文件和已存凭据将无法使用。"},
            {"privilege", "privilege.workbench.tab.account_tools", 1, "ks_privilege_account_tools_table", "账号列表", "选中一行会把用户名自动填入重置区。"},
            // ---- 权限 › 权限 ----
            {"privilege", "privilege.tab.permissions", 1, "", "权限", "查看和评估账号、组拥有的系统权限"},
            {"privilege", "privilege.tab.permissions", 1, "ks_privilege_permission_refresh", "刷新", "重新读取全部用户、组和权限，只读取不改动系统。"},
            {"privilege", "privilege.tab.permissions", 1, "ks_privilege_permission_table", "权限列表", "逐行列出本机用户、组和当前进程的特权及其状态。"},
            // ---- 权限 › 用户组 ----
            {"privilege", "privilege.workbench.tab.groups", 1, "", "用户组", "查看本地组的成员，添加或移除成员"},
            {"privilege", "privilege.workbench.tab.groups", 1, "ks_privilege_groups_table", "本地用户组", "选中一组，右侧列出它的全部成员。"},
            {"privilege", "privilege.workbench.tab.groups", 1, "ks_privilege_groups_add", "加入成员", "把输入的账户加入所选组，加入管理员组会获得完全控制权。"},
            {"privilege", "privilege.workbench.tab.groups", 1, "ks_privilege_groups_lookup", "查所属组", "输入账户名，查询它直接或间接属于哪些本地组。"},
            // ---- 权限 › 权限分配 ----
            {"privilege", "privilege.workbench.tab.rights", 1, "", "权限分配", "按账户查它拥有哪些系统权限，或按权限反查分给了谁。"},
            {"privilege", "privilege.workbench.tab.rights", 1, "privilege_rights_account_input", "按账户查", "输入账户后选择只看直接权限，或连同所在组的权限一起查。"},
            {"privilege", "privilege.workbench.tab.rights", 1, "privilege_rights_right_input", "按权限查", "选一项权限，列出直接分到它的账户和组。"},
            {"privilege", "privilege.workbench.tab.rights", 1, "privilege_rights_add", "分配权限", "给左侧账户分配右侧权限，对方重新登录后才会生效。"},
            // ---- 权限 › 令牌对比 ----
            {"privilege", "privilege.workbench.tab.tokens", 1, "", "令牌对比", "选两个进程，逐项对比它们令牌的用户、组、特权和完整性。"},
            {"privilege", "privilege.workbench.tab.tokens", 1, "privilege_token_pid_a", "选择进程", "在 A、B 两侧各选一个进程，也可直接输入 PID。"},
            {"privilege", "privilege.workbench.tab.tokens", 1, "privilege_token_compare", "刷新并对比", "读取两个令牌并逐项对比，只读取不调整目标进程。"},
            {"privilege", "privilege.workbench.tab.tokens", 1, "privilege_token_differences", "只显示差异", "勾选后隐藏相同字段，快速找出权限差别。"},
            // ---- 权限 › 访问诊断 ----
            {"privilege", "privilege.workbench.tab.access", 1, "", "访问诊断", "判断所选进程能否以指定权限打开文件、注册表项或服务。"},
            {"privilege", "privilege.workbench.tab.access", 1, "privilege_access_kind", "诊断对象", "选择对象类型并填写名称，再选要请求的权限。"},
            {"privilege", "privilege.workbench.tab.access", 1, "privilege_access_assess", "评估描述符", "只读取对象的安全设置并推算结果，不会真正打开对象。"},
            {"privilege", "privilege.workbench.tab.access", 1, "privilege_access_probe", "测试实际打开", "以该进程身份实际打开一次并立即关闭，用来核对评估结果。"},
            // ---- 权限 › 登录会话 ----
            {"privilege", "privilege.workbench.tab.sessions", 1, "", "登录会话", "列出本机所有登录会话及其账号，选中一项可看到它的进程。"},
            {"privilege", "privilege.workbench.tab.sessions", 1, "ks_privilege_sessions_refresh", "刷新登录会话", "重新读取会话和进程令牌，进程多时需要几秒。"},
            {"privilege", "privilege.workbench.tab.sessions", 1, "privilege_logon_processes_table", "关联进程", "双击进程打开详情，读不到令牌的进程会单独标明。"},
            // ---- 权限 › 指定身份启动 ----
            {"privilege", "privilege.workbench.tab.launch", 1, "", "指定身份启动", "以指定用户或权限启动程序"},
            {"privilege", "privilege.workbench.tab.launch", 1, "ks_privilege_launch_image", "启动目标", "选择要启动的程序，可附带命令行参数。"},
            {"privilege", "privilege.workbench.tab.launch", 1, "ks_privilege_launch_identity", "运行身份", "选择以哪个身份启动，暂不可用的身份会变灰。"},
            {"privilege", "privilege.workbench.tab.launch", 1, "privilege_identity_launch", "以所选身份启动", "程序会立即运行并拥有该身份的全部权限，只启动可信的程序。"},
            // ---- 权限 › 权限快照 ----
            {"privilege", "privilege.workbench.tab.snapshots", 1, "", "权限快照", "采集账号、组、权限分配和令牌状态，与基线对比找出变化。"},
            {"privilege", "privilege.workbench.tab.snapshots", 1, "ks_privilege_snapshot_baseline", "设为基线", "先采集一次作为基线，之后点“采集当前并对比”查看变化。"},
            {"privilege", "privilege.workbench.tab.snapshots", 1, "ks_privilege_snapshot_table", "差异列表", "逐条列出与基线不同的条目及其原值和现值。"},
            // ---- 报文详情窗 › 常规信息 ----
            {"packet_detail", "general", 1, "", "报文详情", "显示这条报文的时间、进程、协议、端点和长度。"},
            {"packet_detail", "general", 1, "ks_packet_detail_fields", "字段列表", "可搜索字段，复制或导出全部内容。"},
            // ---- 报文详情窗 › 十六进制 ----
            {"packet_detail", "hex", 1, "", "十六进制", "以十六进制显示这条记录的原始字节。"},
            {"packet_detail", "hex", 1, "ks_packet_detail_hex", "原始字节", "支持 Ctrl+F 查找、Ctrl+G 跳转，以及批量复制和导出。"},
            // ---- HTTPS 详情窗 › 常规信息 ----
            {"https_detail", "general", 1, "", "HTTPS 详情", "显示这条事件的目标、请求、状态码和证书信息。"},
            {"https_detail", "general", 1, "ks_https_detail_fields", "字段列表", "可搜索字段，复制或导出全部内容。"},
            // ---- HTTPS 详情窗 › 十六进制 ----
            {"https_detail", "hex", 1, "", "十六进制", "以十六进制显示这条记录的原始字节。"},
            {"https_detail", "hex", 1, "ks_https_detail_hex", "原始字节", "支持 Ctrl+F 查找、Ctrl+G 跳转，以及批量复制和导出。"},
            // ---- HTTPS 详情窗 › 文本 ----
            {"https_detail", "text", 1, "", "文本", "把原始字节按文本显示，便于阅读请求头和正文。"},
            {"https_detail", "text", 1, "ks_https_detail_text", "文本内容", "内容只读，可选中后复制。"},
        };
        return rows;
    }
}
