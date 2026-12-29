#pragma once

// ============================================================
// ProcessCreateFlagCatalog.h
// 作用：
// 1) 集中登记“创建进程”页用到的位标志与命名取值，供 FlagMaskEditor / EnumValueCombo 直接使用；
// 2) 复选框文字使用简短中文（界面按当前语言翻译），悬停提示写 WDK 常量名与数值，
//    方便熟悉 API 的用户对照文档；
// 3) 同时导出 STARTF_* 位常量，页面据此决定“窗口与控制台”分区里哪些字段需要显示。
//
// 调用方式：
//   editor->setFlags(process_create_catalog::CreationFlagOptions());
//   combo->setOptions(process_create_catalog::ShowWindowOptions());
// ============================================================

#include "../UI/EnumValueCombo.h"
#include "../UI/FlagMaskEditor.h"

#include <QList>

#include <cstdint>

namespace process_create_catalog
{
    // ---------- STARTUPINFO.dwFlags 中决定字段是否生效的位 ----------
    inline constexpr std::uint32_t kStartfUseShowWindow = 0x00000001U;   // 使用 wShowWindow。
    inline constexpr std::uint32_t kStartfUseSize = 0x00000002U;         // 使用 dwXSize/dwYSize。
    inline constexpr std::uint32_t kStartfUsePosition = 0x00000004U;     // 使用 dwX/dwY。
    inline constexpr std::uint32_t kStartfUseCountChars = 0x00000008U;   // 使用 dwXCountChars/dwYCountChars。
    inline constexpr std::uint32_t kStartfUseFillAttribute = 0x00000010U; // 使用 dwFillAttribute。

    // ---------- 默认值 ----------
    inline constexpr std::uint32_t kDefaultTokenDesiredAccess = 0x00000FABU; // 令牌访问掩码默认值（沿用旧页面）。
    inline constexpr std::uint32_t kCreationFlagUnicodeEnvironment = 0x00000400U; // CREATE_UNICODE_ENVIRONMENT。

    // CreationFlagOptions 作用：返回 dwCreationFlags 的全部可组合位。
    // 调用方式：FlagMaskEditor::setFlags(CreationFlagOptions())。
    // 传入：无。传出：按数值从小到大排列的选项列表。
    QList<ks::ui::FlagMaskOption> CreationFlagOptions();

    // StartupFlagOptions 作用：返回 STARTUPINFO.dwFlags（STARTF_*）的全部位。
    // 调用方式：FlagMaskEditor::setFlags(StartupFlagOptions())。
    // 传入：无。传出：选项列表。
    QList<ks::ui::FlagMaskOption> StartupFlagOptions();

    // ConsoleFillOptions 作用：返回 STARTUPINFO.dwFillAttribute 的控制台颜色/样式位。
    // 调用方式：FlagMaskEditor::setFlags(ConsoleFillOptions())。
    // 传入：无。传出：选项列表。
    QList<ks::ui::FlagMaskOption> ConsoleFillOptions();

    // TokenAccessOptions 作用：返回打开/复制令牌时可申请的访问权限位。
    // 调用方式：FlagMaskEditor::setFlags(TokenAccessOptions())。
    // 传入：无。传出：选项列表。
    QList<ks::ui::FlagMaskOption> TokenAccessOptions();

    // ShowWindowOptions 作用：返回 STARTUPINFO.wShowWindow 的 SW_* 命名取值。
    // 调用方式：EnumValueCombo::setOptions(ShowWindowOptions())。
    // 传入：无。传出：带一句说明的选项列表。
    QList<ks::ui::EnumValueOption> ShowWindowOptions();

    // CreateMethodOptions 作用：返回创建方式（0=直接创建，1=借用其它进程令牌）。
    // 调用方式：EnumValueCombo::setOptions(CreateMethodOptions())；value()==1 表示令牌模式。
    // 传入：无。传出：两项选项。
    QList<ks::ui::EnumValueOption> CreateMethodOptions();
}
