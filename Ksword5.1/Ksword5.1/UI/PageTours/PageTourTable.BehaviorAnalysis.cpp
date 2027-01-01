#include "PageTourTables.h"

// ============================================================
// PageTourTable.BehaviorAnalysis.cpp
// 作用：逐页首次引导步骤表——监控 › 行为分析的七个子页。
// 格式与规则见 PageTourTables.h：每行一个步骤，同一页的行连续排列；
// 页 id 与 MonitorDock/MonitorNavigationSchema.h 的行为分析导航 ID 一致。
// 目标名优先用页面控件已有的 objectName；页面根控件由工作台用 ks_tour_target 属性登记，
// 子页控件尚无稳定名字时先指向页面根控件，待对应页面补齐 objectName 后再细化并把版本号加一。
// ============================================================

namespace ks::ui::page_tours
{
    // BehaviorAnalysisRows 作用：返回行为分析七个子页的静态引导步骤表。
    // 调用方式：PageTour.cpp 的 allTables() 汇总时调用一次；只在 GUI 线程调用。
    // 返回：进程生命周期内有效的步骤表引用。
    const QVector<PageTourRow>& BehaviorAnalysisRows()
    {
        // rows：本分组全部步骤；每行依次为 宿主键 / 页 id / 版本 / 目标 / 标题 / 正文。
        static const QVector<PageTourRow> rows{
            // ---- 监控 › 行为分析 › 项目 ----
            {"monitor", "monitor.behavior_analysis.samples", 1, "", "行为分析项目", "项目文件夹保存每次监控的采样，可随时打开回看。"},
            {"monitor", "monitor.behavior_analysis.samples", 1, "behavior_analysis_create_project", "新建项目", "选一个文件夹并命名，之后的监控都保存到这里。"},
            {"monitor", "monitor.behavior_analysis.samples", 1, "behavior_analysis_open_project", "打开项目", "选择已有项目里的 project.ksaproj 文件。"},
            {"monitor", "monitor.behavior_analysis.samples", 1, "behavior_analysis_samples", "采样列表", "每行是一次监控的结果，双击查看记录，右键有更多操作。"},
            {"monitor", "monitor.behavior_analysis.samples", 1, "behavior_analysis_new_scan", "开始监控", "转到监控与事件页，选择目标后开始新一次监控。"},
            // ---- 监控 › 行为分析 › 监控与事件 ----
            // 版本 2：页面改为按状态分三屏，第一步改指“监控方式”分区，看过旧版引导的用户再看一次。
            // 版本 3：开始监控不再先确认，“开始监控”一步去掉相应说明。
            {"monitor", "monitor.behavior_analysis.overview", 3, "", "监控与事件", "选择目标开始监控，事件和关系会实时显示在这里。"},
            // 开始表单屏首次进入即可见：指向“监控方式”分区（原开关按钮在开始表单屏隐藏）。
            {"monitor", "monitor.behavior_analysis.overview", 3, "behavior_analysis_start_modes", "开始监控", "先选启动程序、附加进程等方式，再填写目标。"},
            {"monitor", "monitor.behavior_analysis.overview", 3, "aa_overview_session_bar", "会话操作", "监控进行中可在这里暂停、继续、结束，或打开会话详情。"},
            {"monitor", "monitor.behavior_analysis.overview", 3, "aa_archive_event_table", "事件列表", "每行是一条记录，右键可转到进程、文件或注册表。"},
            {"monitor", "monitor.behavior_analysis.overview", 3, "aa_propagation_fullscreen", "关系图", "查看进程之间的创建、写入和执行关系。"},
            // ---- 监控 › 行为分析 › 断点 ----
            {"monitor", "monitor.behavior_analysis.breakpoints", 1, "", "断点", "在代码位置或内存写入时暂停目标，停下后查看现场。"},
            {"monitor", "monitor.behavior_analysis.breakpoints", 1, "behavior_analysis_breakpoint_steps", "操作步骤", "按顺序选进程或程序、选位置、启动，停下后查看或继续。"},
            {"monitor", "monitor.behavior_analysis.breakpoints", 1, "behavior_analysis_breakpoint_definitions", "断点列表", "保存到项目的断点，可在进程中启用。"},
            {"monitor", "monitor.behavior_analysis.breakpoints", 1, "behavior_analysis_watch_site_kind", "监视对象", "选择启动并停在入口、模块位置或内存地址。"},
            {"monitor", "monitor.behavior_analysis.breakpoints", 1, "behavior_analysis_watch_status", "当前状态", "显示断点是否已命中以及下一步可做什么。"},
            // ---- 监控 › 行为分析 › 进程集合（控件 objectName 由进程集合页设置） ----
            {"monitor", "monitor.behavior_analysis.process_group", 1, "", "进程集合", "把多个进程编成一组，统一暂停、继续或保存证据。"},
            {"monitor", "monitor.behavior_analysis.process_group", 1, "behavior_analysis_group_process", "选择进程", "输入进程名或 PID，从候选里选中要加入的进程。"},
            {"monitor", "monitor.behavior_analysis.process_group", 1, "behavior_analysis_group_add", "加入集合", "把选中的进程加入下方成员表，可以加入多个。"},
            {"monitor", "monitor.behavior_analysis.process_group", 1, "behavior_analysis_group_configure", "核验集合", "确认全部成员并开始统一控制，之后可暂停、继续或保存证据。"},
            {"monitor", "monitor.behavior_analysis.process_group", 1, "behavior_analysis_group_members", "成员表", "列出集合里的进程，可选中部分成员单独操作。"},
            // ---- 监控 › 行为分析 › 执行组（控件 objectName 由执行组页设置） ----
            {"monitor", "monitor.behavior_analysis.execution_group", 1, "", "执行组", "在多个进程的指定位置同时下断点并统一控制。"},
            {"monitor", "monitor.behavior_analysis.execution_group", 1, "execution_group_site_kind", "断点类型", "先选择断点位置的类型，再填写模块或地址。"},
            {"monitor", "monitor.behavior_analysis.execution_group", 1, "execution_group_add", "加入列表", "把填好的断点位置加入列表，可以加入多个进程。"},
            {"monitor", "monitor.behavior_analysis.execution_group", 1, "execution_group_start", "开始监控", "在列表里的全部位置同时设断点，命中的进程会停下。"},
            {"monitor", "monitor.behavior_analysis.execution_group", 1, "execution_group_members", "成员表", "列出命中的进程，可以单独或一起继续、单步。"},
            // ---- 监控 › 行为分析 › 网络流量（控件 objectName 由网络流量页设置） ----
            {"monitor", "monitor.behavior_analysis.network_traffic", 1, "", "网络流量", "抓取分析目标的网络报文，或回放采样里的流量。"},
            {"monitor", "monitor.behavior_analysis.network_traffic", 1, "network_traffic_sample", "选择采样", "报文保存到项目里的这项采样，也可以读取它已保存的流量。"},
            {"monitor", "monitor.behavior_analysis.network_traffic", 1, "network_traffic_process", "目标进程", "选择要抓取网络报文的进程。"},
            {"monitor", "monitor.behavior_analysis.network_traffic", 1, "network_traffic_capture", "开始监控", "按选定的方式和时长抓取报文，保存到所选采样。"},
            {"monitor", "monitor.behavior_analysis.network_traffic", 1, "network_traffic_packets", "数据包", "每行一个报文，选中后下方显示字段和十六进制内容。"},
            // ---- 监控 › 行为分析 › 行为规则（规则命中、规则试验页签默认不显示，引导只指向默认页签的控件） ----
            {"monitor", "monitor.behavior_analysis.rules", 1, "", "行为规则", "规则在监控时自动运行；在项目页选中采样可回放。"},
            {"monitor", "monitor.behavior_analysis.rules", 1, "ks_behavior_rules_tabs", "三个页签", "管理规则、查看规则命中、试验新规则分别在三个页签里。"},
            {"monitor", "monitor.behavior_analysis.rules", 1, "ks_behavior_rules_table", "规则管理", "查看和修改判定规则，保存后对新采样生效。"},
            {"monitor", "monitor.behavior_analysis.rules", 1, "ks_behavior_rules_save", "保存规则", "保存后只影响之后的新监控，已有采样不变。"},
            // ---- 关系图窗口（独立窗口宿主，由关系图构造时 InstallPageTourHost 登记，无页签，页 id 为空） ----
            {"behavior_analysis_graph", "", 1, "", "关系图", "查看这次采样里进程、线程和落地文件之间的调用关系。"},
            {"behavior_analysis_graph", "", 1, "aa_propagation_legend", "图例", "实线表示已确认目标执行，虚线表示只记录到调用，点线连接线程和所属进程。"},
            {"behavior_analysis_graph", "", 1, "aa_propagation_canvas", "右键节点", "单击选中，双击回到事件列表；右键可查看详情、复制标识或挂起进程。"},
            {"behavior_analysis_graph", "", 1, "aa_propagation_fit", "缩放与适应窗口", "用滚轮或旁边的按钮缩放，点这里让本页全部节点显示在窗口内。"},
        };
        return rows;
    }
}
