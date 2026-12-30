#pragma once

// ============================================================
// ApplicationControlAsrCatalog.h
// 作用：
// 1) 攻击面减少（ASR）规则 GUID 与官方中文规则名的唯一对照表；应用控制页的
//    “新增 ASR 规则”对话框、新增确认框和 Defender 表“说明”列都从这里取规则名，
//    三处显示的名称因此始终一致；
// 2) 中文名是语言包源文本，en-US 语言包中对应的值就是 Microsoft 官方英文规则名；
// 3) 提供一个按 GUID 查找中文名的函数，查不到时返回空串，由调用方回退到 GUID 或原始说明。
//
// 调用方式：
//   // 遍历全部规则（例如构建规则下拉框）：
//   for (const auto& entry : ks::misc::application_control::kAsrRuleCatalog) { ... }
//   // 按 GUID 查找规则名（返回中文源文本，显示前再按当前语言翻译）：
//   const QString name = ks::misc::application_control::AsrRuleChineseName(guidText);
// ============================================================

#include <QString>

namespace ks::misc::application_control
{
    // AsrRuleCatalogEntry：ASR 规则目录中的一项。
    struct AsrRuleCatalogEntry
    {
        const char* guidText;          // guidText：规则 GUID，小写、不带花括号。
        const char16_t* chineseName;   // chineseName：官方中文规则名（语言包源文本），显示前按当前语言翻译。
    };

    // kAsrRuleCatalog：攻击面减少（ASR）规则 GUID 与官方名称对照表，共 19 条。
    // 来源：https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference
    // 日期：2026-12-14 版；只收录该页列出的 GUID，不得凭记忆增删改。
    // 每行上方注释为官方英文原名，即语言包 en-US 中对应中文名的值。
    // 顺序即新增对话框规则下拉框的顺序（先列标准保护规则，其余按官方英文名排列）。
    // 官方备注：LSASS 凭据窃取规则与 Office 代码注入规则不支持警告（Warn）模式。
    inline constexpr AsrRuleCatalogEntry kAsrRuleCatalog[] = {
        // Block abuse of exploited vulnerable signed drivers (Device)
        { "56a863a9-875e-4185-98a7-b882c64b5ce5", u"阻止滥用被利用的有漏洞签名驱动（设备）" },
        // Block credential stealing from the Windows local security authority subsystem
        { "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", u"阻止从 Windows 本地安全机构子系统窃取凭据" },
        // Block persistence through WMI event subscription
        { "e6db77e5-3df2-4cf1-b95a-636979351e5b", u"阻止通过 WMI 事件订阅实现持久化" },
        // Block Adobe Reader from creating child processes
        { "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", u"阻止 Adobe Reader 创建子进程" },
        // Block all Office applications from creating child processes
        { "d4f940ab-401b-4efc-aadc-ad5f3c50688a", u"阻止所有 Office 应用创建子进程" },
        // Block executable content from email client and webmail
        { "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", u"阻止来自邮件客户端和网页邮箱的可执行内容" },
        // Block executable files from running unless they meet a prevalence, age, or trusted list criterion
        { "01443614-cd74-433a-b99e-2ecdc07bfc25", u"阻止运行不满足普及度、存在时长或受信任列表条件的可执行文件" },
        // Block execution of potentially obfuscated scripts
        { "5beb7efe-fd9a-4556-801d-275e5ffc04cc", u"阻止执行可能经过混淆的脚本" },
        // Block JavaScript or VBScript from launching downloaded executable content
        { "d3e037e1-3eb8-44c8-a917-57927947596d", u"阻止 JavaScript 或 VBScript 启动已下载的可执行内容" },
        // Block Office applications from creating executable content
        { "3b576869-a4ec-4529-8536-b80a7769e899", u"阻止 Office 应用创建可执行内容" },
        // Block Office applications from injecting code into other processes
        { "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", u"阻止 Office 应用向其他进程注入代码" },
        // Block Office communication application from creating child processes
        { "26190899-1602-49e8-8b27-eb1d0a1ce869", u"阻止 Office 通信应用创建子进程" },
        // Block process creations originating from PSExec and WMI commands
        { "d1e49aac-8f56-4280-b9ba-993a6d77406c", u"阻止源自 PSExec 和 WMI 命令的进程创建" },
        // Block rebooting machine in Safe Mode
        { "33ddedf1-c6e0-47cb-833e-de6133960387", u"阻止将计算机重启到安全模式" },
        // Block untrusted and unsigned processes that run from USB
        { "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", u"阻止从 USB 运行的不受信任和未签名进程" },
        // Block use of copied or impersonated system tools
        { "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb", u"阻止使用复制或仿冒的系统工具" },
        // Block Webshell creation for Servers
        { "a8f5898e-1dc8-49a9-9878-85004b8a61e6", u"阻止在服务器上创建 Webshell" },
        // Block Win32 API calls from Office macros
        { "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", u"阻止 Office 宏调用 Win32 API" },
        // Use advanced protection against ransomware
        { "c1db55ab-c21a-4637-bb3f-a12568109d35", u"使用高级勒索软件防护" }
    };

    // AsrRuleChineseName：
    // - 作用：按 GUID 在 kAsrRuleCatalog 中查找官方中文规则名；
    // - 调用方式：AsrRuleChineseName(guidText)，得到的源文本经 ks::i18n::sourceText 等翻译后再显示；
    // - 传入：guidText 为规则 GUID，大小写不限，可带花括号和首尾空白；
    // - 传出：找到时返回中文名源文本，找不到返回空串。
    inline QString AsrRuleChineseName(const QString& guidText)
    {
        // normalizedGuid：去掉花括号和空白并转小写，便于与目录逐项比较。
        QString normalizedGuid = guidText.trimmed().toLower();
        normalizedGuid.remove(QLatin1Char('{'));
        normalizedGuid.remove(QLatin1Char('}'));

        // 目录只有 19 条，逐项比较 GUID 文本即可。
        for (const AsrRuleCatalogEntry& entry : kAsrRuleCatalog)
        {
            if (normalizedGuid == QLatin1String(entry.guidText))
            {
                return QString::fromUtf16(entry.chineseName);
            }
        }
        return QString();
    }
}
