#include "ProcessCreateFlagCatalog.h"

#include "../UI/NumericValueEdit.h"

#include <QString>

#include <cstddef>
#include <iterator>

// ============================================================
// ProcessCreateFlagCatalog.cpp
// 作用：把 CreateProcess / STARTUPINFO / 令牌访问相关常量整理成共享参数控件的选项列表。
// 说明：
// - 表格中的中文文字是界面源文，运行时由语言包翻译；
// - 常量名只出现在悬停提示里（“常量名 = 0x数值”），不参与翻译；
// - 数值与旧页面的位定义逐项一致，未改变任何位的含义。
// ============================================================

namespace
{
    // CatalogFlag 作用：一条位标志的静态定义。
    struct CatalogFlag
    {
        std::uint32_t mask = 0;         // mask：标志位掩码。
        const char* labelText = "";     // labelText：复选框中文文字（界面源文）。
        const char* constantName = "";  // constantName：WDK/SDK 常量名，只用于悬停提示。
    };

    // CatalogEnum 作用：一条命名取值的静态定义。
    struct CatalogEnum
    {
        qint64 value = 0;               // value：原始数值。
        const char* labelText = "";     // labelText：选项中文名称（界面源文）。
        const char* descriptionText = ""; // descriptionText：一句说明（界面源文）。
        bool risky = false;             // risky：是否标记为风险选项。
    };

    // constantToolTip 作用：生成“常量名 = 0x数值”格式的悬停提示。
    // 调用方式：constantToolTip("CREATE_SUSPENDED", 0x4)。
    // 传入：constantName 为常量名；mask 为数值。传出：补零到 8 位十六进制的提示文字。
    QString constantToolTip(const char* const constantName, const std::uint32_t mask)
    {
        return QStringLiteral("%1 = %2").arg(
            QString::fromLatin1(constantName),
            ks::ui::NumericValueEdit::formatValue(mask, 16, 8));
    }

    // buildFlagOptions 作用：把静态表转换成 FlagMaskOption 列表。
    // 调用方式：buildFlagOptions(kTable, std::size(kTable))。
    // 传入：table 为静态表首地址；count 为条目数。传出：选项列表，顺序与静态表一致。
    QList<ks::ui::FlagMaskOption> buildFlagOptions(const CatalogFlag* const table, const std::size_t count)
    {
        QList<ks::ui::FlagMaskOption> options;
        options.reserve(static_cast<qsizetype>(count));

        // 逐条转换：文字保留中文源文，提示写常量名与数值。
        for (std::size_t index = 0; index < count; ++index)
        {
            const CatalogFlag& entry = table[index];
            ks::ui::FlagMaskOption option;
            option.mask = entry.mask;
            option.label = QString::fromUtf8(entry.labelText);
            option.toolTip = constantToolTip(entry.constantName, entry.mask);
            options.push_back(option);
        }
        return options;
    }

    // buildEnumOptions 作用：把静态表转换成 EnumValueOption 列表。
    // 调用方式：buildEnumOptions(kTable, std::size(kTable))。
    // 传入：table 为静态表首地址；count 为条目数。传出：选项列表。
    QList<ks::ui::EnumValueOption> buildEnumOptions(const CatalogEnum* const table, const std::size_t count)
    {
        QList<ks::ui::EnumValueOption> options;
        options.reserve(static_cast<qsizetype>(count));

        // 逐条转换：名称、说明与风险标记原样保留。
        for (std::size_t index = 0; index < count; ++index)
        {
            const CatalogEnum& entry = table[index];
            ks::ui::EnumValueOption option;
            option.value = entry.value;
            option.label = QString::fromUtf8(entry.labelText);
            option.description = QString::fromUtf8(entry.descriptionText);
            option.risky = entry.risky;
            options.push_back(option);
        }
        return options;
    }

    // CreateProcess.dwCreationFlags 常用且可组合的位标志全集（数值与旧页面一致）。
    constexpr CatalogFlag kCreationFlags[] = {
        { 0x00000001U, "调试子进程及其后代", "DEBUG_PROCESS" },
        { 0x00000002U, "只调试此进程", "DEBUG_ONLY_THIS_PROCESS" },
        { 0x00000004U, "创建后挂起主线程", "CREATE_SUSPENDED" },
        { 0x00000008U, "不使用父控制台", "DETACHED_PROCESS" },
        { 0x00000010U, "新建控制台窗口", "CREATE_NEW_CONSOLE" },
        { 0x00000020U, "普通优先级", "NORMAL_PRIORITY_CLASS" },
        { 0x00000040U, "空闲优先级", "IDLE_PRIORITY_CLASS" },
        { 0x00000080U, "高优先级", "HIGH_PRIORITY_CLASS" },
        { 0x00000100U, "实时优先级（高风险）", "REALTIME_PRIORITY_CLASS" },
        { 0x00000200U, "新建进程组", "CREATE_NEW_PROCESS_GROUP" },
        { 0x00000400U, "环境块为 Unicode", "CREATE_UNICODE_ENVIRONMENT" },
        { 0x00000800U, "独立 16 位虚拟机", "CREATE_SEPARATE_WOW_VDM" },
        { 0x00001000U, "共享 16 位虚拟机", "CREATE_SHARED_WOW_VDM" },
        { 0x00002000U, "强制 DOS 模式", "CREATE_FORCEDOS" },
        { 0x00004000U, "低于普通优先级", "BELOW_NORMAL_PRIORITY_CLASS" },
        { 0x00008000U, "高于普通优先级", "ABOVE_NORMAL_PRIORITY_CLASS" },
        { 0x00010000U, "继承父进程亲和性", "INHERIT_PARENT_AFFINITY" },
        { 0x00040000U, "受保护进程", "CREATE_PROTECTED_PROCESS" },
        { 0x00080000U, "扩展启动信息", "EXTENDED_STARTUPINFO_PRESENT" },
        { 0x00100000U, "进入后台模式", "PROCESS_MODE_BACKGROUND_BEGIN" },
        { 0x00200000U, "退出后台模式", "PROCESS_MODE_BACKGROUND_END" },
        { 0x00400000U, "安全进程", "CREATE_SECURE_PROCESS" },
        { 0x01000000U, "脱离作业对象", "CREATE_BREAKAWAY_FROM_JOB" },
        { 0x02000000U, "保持代码授权级别", "CREATE_PRESERVE_CODE_AUTHZ_LEVEL" },
        { 0x04000000U, "默认错误模式", "CREATE_DEFAULT_ERROR_MODE" },
        { 0x08000000U, "不创建控制台窗口", "CREATE_NO_WINDOW" },
        { 0x10000000U, "用户态性能统计", "PROFILE_USER" },
        { 0x20000000U, "内核态性能统计", "PROFILE_KERNEL" },
        { 0x40000000U, "服务器性能统计", "PROFILE_SERVER" },
        { 0x80000000U, "忽略系统默认设置", "CREATE_IGNORE_SYSTEM_DEFAULT" }
    };

    // STARTUPINFO.dwFlags 位标志全集（数值与旧页面一致）。
    constexpr CatalogFlag kStartupFlags[] = {
        { 0x00000001U, "使用显示方式", "STARTF_USESHOWWINDOW" },
        { 0x00000002U, "使用窗口大小", "STARTF_USESIZE" },
        { 0x00000004U, "使用窗口位置", "STARTF_USEPOSITION" },
        { 0x00000008U, "使用控制台缓冲区大小", "STARTF_USECOUNTCHARS" },
        { 0x00000010U, "使用控制台颜色", "STARTF_USEFILLATTRIBUTE" },
        { 0x00000020U, "全屏启动", "STARTF_RUNFULLSCREEN" },
        { 0x00000040U, "显示忙碌光标", "STARTF_FORCEONFEEDBACK" },
        { 0x00000080U, "不显示忙碌光标", "STARTF_FORCEOFFFEEDBACK" },
        { 0x00000100U, "使用标准句柄", "STARTF_USESTDHANDLES" },
        { 0x00000200U, "使用热键", "STARTF_USEHOTKEY" },
        { 0x00000800U, "标题为快捷方式路径", "STARTF_TITLEISLINKNAME" },
        { 0x00001000U, "标题为应用 ID", "STARTF_TITLEISAPPID" },
        { 0x00002000U, "禁止固定到任务栏", "STARTF_PREVENTPINNING" },
        { 0x00008000U, "命令来源不可信", "STARTF_UNTRUSTEDSOURCE" },
        { 0x00040000U, "全息启动", "STARTF_HOLOGRAPHIC" }
    };

    // STARTUPINFO.dwFillAttribute 控制台颜色/样式位（数值与旧页面一致）。
    constexpr CatalogFlag kConsoleFillFlags[] = {
        { 0x0001U, "前景蓝", "FOREGROUND_BLUE" },
        { 0x0002U, "前景绿", "FOREGROUND_GREEN" },
        { 0x0004U, "前景红", "FOREGROUND_RED" },
        { 0x0008U, "前景加亮", "FOREGROUND_INTENSITY" },
        { 0x0010U, "背景蓝", "BACKGROUND_BLUE" },
        { 0x0020U, "背景绿", "BACKGROUND_GREEN" },
        { 0x0040U, "背景红", "BACKGROUND_RED" },
        { 0x0080U, "背景加亮", "BACKGROUND_INTENSITY" },
        { 0x0100U, "双字节前导", "COMMON_LVB_LEADING_BYTE" },
        { 0x0200U, "双字节后继", "COMMON_LVB_TRAILING_BYTE" },
        { 0x0400U, "顶部网格线", "COMMON_LVB_GRID_HORIZONTAL" },
        { 0x0800U, "左侧网格线", "COMMON_LVB_GRID_LVERTICAL" },
        { 0x1000U, "右侧网格线", "COMMON_LVB_GRID_RVERTICAL" },
        { 0x4000U, "反色显示", "COMMON_LVB_REVERSE_VIDEO" },
        { 0x8000U, "下划线", "COMMON_LVB_UNDERSCORE" }
    };

    // 令牌访问权限位（OpenProcessToken / DuplicateTokenEx 路径，数值与旧页面一致）。
    constexpr CatalogFlag kTokenAccessFlags[] = {
        { 0x00000001U, "设为主令牌", "TOKEN_ASSIGN_PRIMARY" },
        { 0x00000002U, "复制令牌", "TOKEN_DUPLICATE" },
        { 0x00000004U, "模拟令牌", "TOKEN_IMPERSONATE" },
        { 0x00000008U, "查询令牌", "TOKEN_QUERY" },
        { 0x00000010U, "查询令牌来源", "TOKEN_QUERY_SOURCE" },
        { 0x00000020U, "调整特权", "TOKEN_ADJUST_PRIVILEGES" },
        { 0x00000040U, "调整组", "TOKEN_ADJUST_GROUPS" },
        { 0x00000080U, "调整默认设置", "TOKEN_ADJUST_DEFAULT" },
        { 0x00000100U, "调整会话 ID", "TOKEN_ADJUST_SESSIONID" },
        { 0x00010000U, "删除对象", "DELETE" },
        { 0x00020000U, "读取安全信息", "READ_CONTROL" },
        { 0x00040000U, "修改访问控制", "WRITE_DAC" },
        { 0x00080000U, "修改所有者", "WRITE_OWNER" },
        { 0x01000000U, "访问审计设置", "ACCESS_SYSTEM_SECURITY" },
        { 0x02000000U, "最大允许权限", "MAXIMUM_ALLOWED" },
        { 0x10000000U, "全部权限", "GENERIC_ALL" },
        { 0x20000000U, "通用执行", "GENERIC_EXECUTE" },
        { 0x40000000U, "通用写入", "GENERIC_WRITE" },
        { 0x80000000U, "通用读取", "GENERIC_READ" }
    };

    // STARTUPINFO.wShowWindow 的 SW_* 取值（数值来自 WinUser.h）。
    constexpr CatalogEnum kShowWindowValues[] = {
        { 0, "隐藏窗口", "启动后不显示窗口", false },
        { 1, "正常显示", "激活并按原大小显示", false },
        { 2, "最小化显示", "激活并最小化", false },
        { 3, "最大化显示", "激活并最大化", false },
        { 4, "显示但不激活", "按原大小显示，不抢占焦点", false },
        { 5, "显示并激活", "按当前大小和位置显示", false },
        { 6, "最小化", "最小化并激活下一个窗口", false },
        { 7, "最小化不激活", "最小化，不抢占焦点", false },
        { 8, "显示不激活", "按当前状态显示，不抢占焦点", false },
        { 9, "还原窗口", "从最小化或最大化恢复", false },
        { 10, "程序默认", "按程序自己的默认方式显示", false },
        { 11, "强制最小化", "程序无响应时也会最小化", false }
    };

    // 创建方式：0 直接调用 CreateProcessW；1 借用其它进程令牌（CreateProcessAsUserW 路径）。
    constexpr CatalogEnum kCreateMethodValues[] = {
        { 0, "直接创建", "调用 CreateProcessW，使用 KSword 当前的令牌", false },
        { 1, "使用其它进程的令牌", "打开指定进程的令牌后创建，可先调整特权", false }
    };
}

namespace process_create_catalog
{
    QList<ks::ui::FlagMaskOption> CreationFlagOptions()
    {
        return buildFlagOptions(kCreationFlags, std::size(kCreationFlags));
    }

    QList<ks::ui::FlagMaskOption> StartupFlagOptions()
    {
        return buildFlagOptions(kStartupFlags, std::size(kStartupFlags));
    }

    QList<ks::ui::FlagMaskOption> ConsoleFillOptions()
    {
        return buildFlagOptions(kConsoleFillFlags, std::size(kConsoleFillFlags));
    }

    QList<ks::ui::FlagMaskOption> TokenAccessOptions()
    {
        return buildFlagOptions(kTokenAccessFlags, std::size(kTokenAccessFlags));
    }

    QList<ks::ui::EnumValueOption> ShowWindowOptions()
    {
        return buildEnumOptions(kShowWindowValues, std::size(kShowWindowValues));
    }

    QList<ks::ui::EnumValueOption> CreateMethodOptions()
    {
        return buildEnumOptions(kCreateMethodValues, std::size(kCreateMethodValues));
    }
}
