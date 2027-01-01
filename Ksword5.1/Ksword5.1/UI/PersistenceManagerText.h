#pragma once

// ============================================================
// UI/PersistenceManagerText.h
// 作用：持久化内容管理器的界面文字：把 ks::persist 的枚举、标志与行数据转成当前语言的文字。
// - 所有函数只在 UI 线程调用，返回已翻译的 QString；
// - 清单条目文字以 UTF-8 中文源文保存，经 ks::i18n::sourceText(QString::fromUtf8(...)) 翻译；
// - 不拼接确认框整段文字（那部分在 PersistenceManagerPage.Actions.cpp）。
// 实现：PersistenceManagerText.cpp。
// ============================================================

#include "../ksword/persist/persist_types.h"

#include <QString>

#include <cstdint>
#include <string>
#include <vector>

namespace ks::ui::persistence_text
{
    // SourceText 作用：翻译一段 UTF-8 中文源文。传入：utf8Source 可为 nullptr。传出：nullptr 或空串返回空 QString。
    QString SourceText(const char* utf8Source);

    // CategoryText 作用：类别名称（设置、配置文件……其他）；Count 返回“全部类别”。
    QString CategoryText(ks::persist::Category category);

    // NoticeText 作用：告知程度（未告知、部分告知、已告知）。
    QString NoticeText(ks::persist::Notice notice);

    // ProgramText 作用：写入程序名称（主程序、驱动、Taskbar、KswordHUD、Launcher、KswordARKLight、API 监控组件、主程序与 Light 共用）。
    QString ProgramText(ks::persist::Program program);

    // RowStateText 作用：状态列文字（存在、未发现、被占用、无法读取、无法检查、退出时删除、位置是链接）。
    QString RowStateText(ks::persist::RowState state);

    // HandlingText 作用：处理方式列文字；行状态为未发现或无法检查时调用方显示“—”，不调用本函数。
    QString HandlingText(ks::persist::Handling handling);

    // HandlingToolTip 作用：处理方式列与按钮禁用时的悬停说明（按 row.reason、blockingProcess、ownerKey 拼出）。
    QString HandlingToolTip(const ks::persist::ScanRow& row);

    // RemovalActionText 作用：确认框目标行末尾的动作（移到回收站、删除注册表项、删除注册表值、删除服务、删除证书、停止会话）。
    QString RemovalActionText(const ks::persist::ScanRow& row);

    // SkipReasonText 作用：确认框“另有 %1 项本次不处理”里每项的原因（只能退出时删除、%1 正在运行……）。
    QString SkipReasonText(const ks::persist::ScanRow& row);

    // FailureReasonText 作用：删除回执的失败原因（已不存在、位置已变化……错误码放末尾）。
    QString FailureReasonText(const ks::persist::RemoveOutcome& outcome);

    // RemoveSummaryText 作用：删除完成后的状态行（全部删除数与移到回收站数、部分删除项、未删除项与原因）。
    // 处理：部分删除项写“已删除 X / Y 个位置”、移到回收站的位置数与私钥残留；Y 取提交时的位置数，
    //       证书已删而私钥未删时回执把同一位置同时计入已删除与失败，不能用两者相加。
    // 调用方式：作为状态行生成函数的主体，语言切换时重新调用。
    // 传入：outcomes 为 Remove 的回执；itemCounts 为提交时与目标同序的位置数，个数与回执不一致时按回执计数估算。
    // 传出：已翻译文字。
    QString RemoveSummaryText(const std::vector<ks::persist::RemoveOutcome>& outcomes,
        const std::vector<std::uint32_t>& itemCounts);

    // RecycleRestoreText 作用：确认框里“移到回收站的文件能否还原”的一行。
    // 处理：KSword 以与当前登录用户不同的账户运行（如以 SYSTEM 重启）时，文件进的是该账户的回收站，
    //       登录用户的回收站里看不到，改写成相应说明；账户判断在首次调用时做一次。
    // 调用方式：删除与退出时删除确认框含移到回收站的目标时调用。传出：已翻译文字。
    QString RecycleRestoreText();

    // OwnerPageTitle 作用：原页面导航键对应的页面名称（启动项、HTTPS解析、防火墙、QoS 管理、引导、CKS 管理、
    // DDMA、Shell 关联管理、设置、插件、开机自启）；未知键返回空串。
    QString OwnerPageTitle(const std::string& ownerKey);

    // EntryTitle 作用：条目标题（翻译 titleSource）。
    QString EntryTitle(const ks::persist::EntryDef& entry);

    // EntryWhenText 作用：写入时机（翻译 whenSource）。
    QString EntryWhenText(const ks::persist::EntryDef& entry);

    // EntryAfterText 作用：删除后影响（翻译 afterSource）。
    QString EntryAfterText(const ks::persist::EntryDef& entry);

    // RowTitle 作用：名称列文字：条目标题，有 instanceLabel 时加 " · 后缀"。
    QString RowTitle(const ks::persist::ScanRow& row);

    // RowNoteText 作用：选中说明的“说明”内容（唯一副本、含敏感信息、写入程序、注册表值行涉及的值名、重新生成、首次使用、硬链接、最新一份），
    // 用“ · ”连接（中英文界面通用）；没有可说明的内容时返回空串（调用方隐藏该行）。
    QString RowNoteText(const ks::persist::ScanRow& row);

    // ExitSkipReasonText 作用：一行不能登记退出时删除的原因（受信任的根证书、体积可能很大、已不存在，其余同 SkipReasonText）。
    // 调用方式：退出时删除确认框的“本次不处理”列表与按钮禁用时的悬停说明。
    QString ExitSkipReasonText(const ks::persist::ScanRow& row);

    // SizeText 作用：大小列文字（ks::network::FormatByteCount）；sizeBytes 为 -1 时返回“—”。
    QString SizeText(const ks::persist::ScanRow& row);

    // SizeToolTip 作用：大小列悬停（“%1 个文件”或“%1 个子键，%2 个值”，含硬链接时追加说明）。
    QString SizeToolTip(const ks::persist::ScanRow& row);

    // PageIntroMarkdown 作用：页头说明（用户原文，Markdown 渲染，最后一句加粗）。
    QString PageIntroMarkdown();
}
