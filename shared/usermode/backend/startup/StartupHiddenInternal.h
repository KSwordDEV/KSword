#pragma once

// ============================================================
// shared/usermode/backend/startup/StartupHiddenInternal.h
// 命名空间：ks::r3::startup::detail
// 作用：
// - 隐藏项扫描拆成多个翻译单元后共用的记录结构与入口；
// - StartupHidden.cpp 实现 AppendHiddenFinding（统一把一条发现转换成 StartupEntry）；
// - StartupHiddenTasks.cpp 实现计划任务缓存与任务计划程序接口的交叉比对。
// 来源：主程序 ksword/startup/startup_hidden_internal.h 的语义移植，命名空间改为 ks::r3::startup。
// 说明：仅限后端内部使用，Light、CLI 与界面层不得包含本头文件。
// ============================================================

#include "StartupInternal.h" // ks::r3::startup::StartupEntry 与共用的注册表/文本工具函数。

#include <string> // std::string：发现记录里的 UTF-8 文本字段。
#include <vector> // std::vector：启动项输出列表。

namespace ks::r3::startup::detail
{
    // HiddenFinding：
    // - 作用：一条“隐藏项”类发现在转换成 StartupEntry 之前需要的全部字段；
    // - 调用方式：扫描函数填好字段后交给 AppendHiddenFinding，由它统一补齐签名、动作禁用和风险等级。
    struct HiddenFinding
    {
        std::string uniqueSuffixText;  // uniqueSuffixText：拼在 HIDDEN| 前缀后面的稳定身份。
        std::string sourceTypeText;    // sourceTypeText：稳定的机器可读子类型，例如 Hidden-MaskedRegistryValue。
        std::string itemNameText;      // itemNameText：隐藏对象的显示名称。
        std::string commandText;       // commandText：载荷文本，例如命令行、映像路径或原始数据预览。
        std::string imagePathText;     // imagePathText：能推断出来时的映像路径。
        std::string locationText;      // locationText：注册表键、文件路径或服务名。
        std::string locationGroupText; // locationGroupText：注册表树视图使用的分组位置。
        std::string userText;          // userText：作用范围文字（本机、当前用户等）。
        std::string detailText;        // detailText：证据，说明哪两种视图对不上、怎样对不上。
        std::string riskReasonCode;    // riskReasonCode：稳定的原因代码，前端按它区分具体原因。
        std::string riskReasonText;    // riskReasonText：给用户看的原因与处置说明。
        bool canOpenRegistryLocation = false; // canOpenRegistryLocation：locationText 是否可在注册表页打开。
    };

    // AppendHiddenFinding：
    // - 作用：把一条隐藏项发现转换成统一后端记录并追加到 entries；
    // - 调用方式：各隐藏项扫描在后台枚举线程里调用；记录只报告不可操作；
    //   风险等级由 StartupHiddenVerdict.h 的 HiddenVerdictRiskLevel 按 sourceTypeText 分级：
    //   确认隐藏为 Critical，疑似隐藏为 Elevated，注册表异常、无法检查、残留与扫描状态行为 Normal；
    // - 传入：entries 为输出列表；finding 为待转换的发现（按值传入后被移动）；
    // - 传出：无返回值，结果追加到 entries 末尾。
    void AppendHiddenFinding(std::vector<StartupEntry>& entries, HiddenFinding finding);

    // AppendGhostScheduledTaskEntries：
    // - 作用：对比 TaskCache 注册表缓存与任务计划程序 COM 接口，按结构化原因报告对不上的计划任务；
    // - 调用方式：EnumerateHiddenEntries 在后台枚举线程里调用，函数内部自行初始化/释放 COM；
    // - 传入：entries 为输出列表；
    // - 传出：无返回值，隐藏、疑似隐藏、无法检查、注册表异常、残留与扫描状态行追加到 entries。
    void AppendGhostScheduledTaskEntries(std::vector<StartupEntry>& entries);
}
