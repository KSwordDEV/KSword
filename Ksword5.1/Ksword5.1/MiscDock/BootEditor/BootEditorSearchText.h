#pragma once

// ============================================================
// BootEditorSearchText.h
// 作用：
// 1) 集中登记 BCD 引导编辑页的可搜索文字（分区标题、字段标签、说明行、选项、按钮）
//    与它们对应的稳定 objectName；
// 2) 页面构造（BootEditorTab.cpp / BootEditorTab.Parameters.cpp）和冷页搜索正文
//    （BootEditorTab::coldSearchBody）共用同一张表，避免两处文字漂移；
// 3) 表项顺序必须与 BootSearchText 枚举完全一致，末尾 static_assert 负责核对数量。
// 调用方式：
//   bootSearchSource(BootSearchText::DeviceCaption) 取中文源文；
//   bootSearchTarget(BootSearchText::DeviceCaption) 取目标控件 objectName。
// ============================================================

#include <QString>
#include <QStringList>

#include <cstddef>

namespace ks::misc::boot_editor
{
    // BootSearchText：引导编辑页的全部可搜索文字编号，顺序与 kBootSearchTexts 一一对应。
    enum class BootSearchText
    {
        // 顶部工具栏。
        Filter, Admin, NonAdmin,
        // 分区：目标条目。
        TargetSection, TargetNote, IdentifierCaption, Identifier, IdentifierHelp, TypeCaption, Type,
        // 分区：菜单显示（沿用原“基础字段”分组的 objectName）。
        Basic, BasicNote, DescriptionCaption, DescriptionPlaceholder, DescriptionHelp,
        LocaleCaption, LocalePlaceholder, LocaleHelp,
        PolicyCaption, PolicyUnchanged, PolicyStandard, PolicyLegacy,
        // 分区：启动文件位置。
        LocationSection, LocationNote, DeviceCaption, DevicePlaceholder, DeviceHelp,
        PathCaption, PathPlaceholder, PathHelp, OsDeviceCaption, OsDevicePlaceholder, OsDeviceHelp,
        SystemRootCaption, SystemRootPlaceholder, SystemRootHelp,
        // 分区：启动管理器（全局参数）。
        BootMgrSection, BootMgrNote, TimeoutCaption, TimeoutHelp,
        // 分区：安全与调试（默认展开的折叠分区）。
        FlagsSection, FlagsNote, TestSigning, TestSigningHelp, NoIntegrity, NoIntegrityHelp,
        Debug, DebugHelp, NxCaption, NxUnchanged, NxOptIn, NxOptOut, NxAlwaysOn, NxAlwaysOff,
        // 分区：诊断与恢复。
        RecoverySection, RecoveryNote, BootLog, BootLogHelp, BaseVideo, BaseVideoHelp,
        Recovery, RecoveryHelp, SafeCaption, SafeOff, SafeMinimal, SafeNetwork, SafeShell,
        // 默认折叠的低频分区（收起时正文不参与冷页搜索）。
        LegacySection, CustomSection,
        // 固定动作栏。
        ApplyEntry, ApplyTimeout, Reload,
        // 结果区：条目表头、原始输出与状态。
        HeaderIdentifier, HeaderDescription, HeaderType, HeaderDevice, HeaderPath, HeaderState,
        Output, Status,
        // Count：枚举项总数，仅用于核对表长度。
        Count
    };

    // BootSearchEntry：一条可搜索文字。
    struct BootSearchEntry
    {
        const char* target;  // target：目标控件 objectName（Latin-1）。
        const char* source;  // source：中文源文（UTF-8），也是语言包键。
        bool mnemonic;       // mnemonic：文字是否来自按钮/复选框，搜索时需去掉助记符。
    };

    // kBootSearchTexts：按 BootSearchText 顺序排列的文字表。
    inline constexpr BootSearchEntry kBootSearchTexts[] = {
        // ---------- 顶部工具栏 ----------
        {"ks_boot_filter", "筛选：标识符/描述/路径/类型", false},
        {"ks_boot_admin", "权限：管理员（可编辑）", false},
        {"ks_boot_admin", "权限：非管理员（多数写操作会失败）", false},
        // ---------- 目标条目 ----------
        {"ks_boot_target_section", "目标条目", false},
        {"ks_boot_target_note", "写入只作用于右侧列表中选中的条目", false},
        {"ks_boot_identifier_caption", "标识符", false},
        {"ks_boot_identifier", "-", false},
        {"ks_boot_identifier_help", "{current} 是正在运行的系统，{bootmgr} 是启动管理器", false},
        {"ks_boot_type_caption", "对象类型", false},
        {"ks_boot_type", "-", false},
        // ---------- 菜单显示 ----------
        {"ks_boot_basic", "菜单显示", false},
        {"ks_boot_basic_note", "启动菜单中显示的名称、语言和样式", false},
        {"ks_boot_description_caption", "描述 description", false},
        {"ks_boot_description", "例如 Windows 11", false},
        {"ks_boot_description_help", "启动菜单里显示的名称；留空不修改", false},
        {"ks_boot_locale_caption", "区域 locale", false},
        {"ks_boot_locale", "zh-CN", false},
        {"ks_boot_locale_help", "启动菜单与恢复界面的语言；留空不修改", false},
        {"ks_boot_policy_caption", "启动菜单策略", false},
        {"ks_boot_policy", "不修改", false},
        {"ks_boot_policy", "Standard", false},
        {"ks_boot_policy", "Legacy", false},
        // ---------- 启动文件位置 ----------
        {"ks_boot_location_section", "启动文件位置", false},
        {"ks_boot_location_note", "填错会导致此项无法启动；留空不修改", false},
        {"ks_boot_device_caption", "设备 device", false},
        {"ks_boot_device", "partition=C:", false},
        {"ks_boot_device_help", "存放启动程序的分区", false},
        {"ks_boot_path_caption", "加载路径 path", false},
        {"ks_boot_path", "\\Windows\\system32\\winload.efi", false},
        {"ks_boot_path_help", "启动程序在该分区内的路径", false},
        {"ks_boot_osdevice_caption", "OS 设备 osdevice", false},
        {"ks_boot_osdevice", "partition=C:", false},
        {"ks_boot_osdevice_help", "Windows 所在的分区，通常与设备相同", false},
        {"ks_boot_systemroot_caption", "系统根 systemroot", false},
        {"ks_boot_systemroot", "\\Windows", false},
        {"ks_boot_systemroot_help", "Windows 系统目录在该分区内的路径", false},
        // ---------- 启动管理器 ----------
        {"ks_boot_bootmgr_section", "启动管理器", false},
        {"ks_boot_bootmgr_note", "对全部引导项生效，需单独应用", false},
        {"ks_boot_timeout_caption", "菜单等待超时", false},
        {"ks_boot_timeout_help", "启动菜单等待的秒数，0 表示直接进入默认项", false},
        // ---------- 安全与调试 ----------
        {"ks_boot_flags_section", "安全与调试", true},
        {"ks_boot_flags_note", "改动会降低系统防护，重启后生效", false},
        {"ks_boot_testsigning", "开启测试签名 (testsigning)", true},
        {"ks_boot_testsigning_help", "允许加载测试签名的驱动，降低驱动签名防护", false},
        {"ks_boot_nointegrity", "关闭完整性检查 (nointegritychecks)", true},
        {"ks_boot_nointegrity_help", "跳过启动文件签名校验，降低系统防护", false},
        {"ks_boot_debug", "开启内核调试 (debug)", true},
        {"ks_boot_debug_help", "允许内核调试器连接，调试端口需另行设置", false},
        {"ks_boot_nx_caption", "数据执行保护 nx", false},
        {"ks_boot_nx", "不修改", false},
        {"ks_boot_nx", "OptIn", false},
        {"ks_boot_nx", "OptOut", false},
        {"ks_boot_nx", "AlwaysOn", false},
        {"ks_boot_nx", "AlwaysOff", false},
        // ---------- 诊断与恢复 ----------
        {"ks_boot_recovery_section", "诊断与恢复", false},
        {"ks_boot_recovery_note", "排查启动问题时使用，重启后生效", false},
        {"ks_boot_bootlog", "开启启动日志 (bootlog)", true},
        {"ks_boot_bootlog_help", "把启动时加载的驱动记录到启动日志", false},
        {"ks_boot_basevideo", "使用基础视频驱动 (basevideo)", true},
        {"ks_boot_basevideo_help", "改用基础显示驱动启动，用于排查显卡问题", false},
        {"ks_boot_recovery", "启用恢复环境 (recoveryenabled)", true},
        {"ks_boot_recovery_help", "关闭后启动失败不再自动进入恢复环境", false},
        {"ks_boot_safeboot_caption", "safeboot 模式", false},
        {"ks_boot_safeboot", "关闭安全模式", false},
        {"ks_boot_safeboot", "最小安全模式", false},
        {"ks_boot_safeboot", "网络安全模式", false},
        {"ks_boot_safeboot", "命令行安全模式", false},
        // ---------- 折叠分区 ----------
        {"ks_boot_legacy_section", "传统引导（Legacy/F8）", true},
        {"ks_boot_custom_section", "自定义命令", true},
        // ---------- 固定动作栏 ----------
        {"ks_boot_apply_entry", "应用当前条目", true},
        {"ks_boot_apply_timeout", "应用 bootmgr 超时", true},
        {"ks_boot_reload", "重读当前条目", true},
        // ---------- 结果区 ----------
        {"ks_boot_entries", "标识符", false},
        {"ks_boot_entries", "描述", false},
        {"ks_boot_entries", "类型", false},
        {"ks_boot_entries", "设备", false},
        {"ks_boot_entries", "路径", false},
        {"ks_boot_entries", "状态", false},
        {"ks_boot_output", "原始输出", false},
        {"ks_boot_status", "状态：尚未加载 BCD 数据", false},
    };

    // 表长度必须与枚举数量一致，否则按编号取文字会错位（不带消息，避免被当作界面文案提取）。
    static_assert(
        sizeof(kBootSearchTexts) / sizeof(kBootSearchTexts[0]) == static_cast<std::size_t>(BootSearchText::Count));

    // bootSearchEntry：
    // - 作用：按编号取一条可搜索文字记录；
    // - 入参 id：BootSearchText 编号（不得传 Count）；
    // - 返回：表中对应记录的常量引用。
    inline const BootSearchEntry& bootSearchEntry(BootSearchText id)
    {
        return kBootSearchTexts[static_cast<int>(id)];
    }

    // bootSearchSource：
    // - 作用：取中文源文，供控件 setText/setTitle/addField 直接使用；
    // - 入参 id：BootSearchText 编号；
    // - 返回：UTF-8 解码后的中文源文。
    inline QString bootSearchSource(BootSearchText id)
    {
        return QString::fromUtf8(bootSearchEntry(id).source);
    }

    // bootSearchTarget：
    // - 作用：取目标控件 objectName，页面构造与冷页搜索共用；
    // - 入参 id：BootSearchText 编号；
    // - 返回：Latin-1 解码后的 objectName。
    inline QString bootSearchTarget(BootSearchText id)
    {
        return QString::fromLatin1(bootSearchEntry(id).target);
    }

    // bootSearchHeaders：
    // - 作用：返回条目表的六个列标题源文，顺序与表格列一致；
    // - 入参：无；
    // - 返回：列标题源文列表。
    inline QStringList bootSearchHeaders()
    {
        return {
            bootSearchSource(BootSearchText::HeaderIdentifier),
            bootSearchSource(BootSearchText::HeaderDescription),
            bootSearchSource(BootSearchText::HeaderType),
            bootSearchSource(BootSearchText::HeaderDevice),
            bootSearchSource(BootSearchText::HeaderPath),
            bootSearchSource(BootSearchText::HeaderState)
        };
    }
}
