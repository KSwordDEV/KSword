#pragma once

// ============================================================
// BehaviorRuleText.h
// 作用：行为规则相关页面共用的界面文字翻译。
// - 后端保留稳定诊断码（如 rules-profile-unavailable、archive-truncated），界面只调用这里，
//   得到“发生了什么 + 怎么办（原始码）”形式的当前语言文字；
// - 规则管理、规则命中、规则试验、事件详情共用同一份写法，避免各页各写一套。
// 调用方式：#include "BehaviorRuleText.h" 后直接调用对应函数；全部函数只在 UI 线程调用。
// ============================================================

#include <QString>
#include <QStringList>
#include <QtGlobal>

#include <string_view>

class QWidget;

namespace Ksword::BehaviorAnalysis::Rules
{
    enum class ReplayIssue : unsigned;
}

namespace ks::i18n
{
    class SourceTextSnapshot;
}

namespace ks::behavior_analysis
{
    // BehaviorEvidenceText：
    // - 作用：把规则命中的证据级别码翻译为界面写法（API 返回确认 / 调用观察 / 规则信号 / 调用方异常 等）；
    // - 入参 code：后端 ApiPresetBehavior::evidence 原值；
    // - 返回：当前语言文字；未登记的码原样返回，空码返回“未知”。
    QString BehaviorEvidenceText(const QString& code);
    QString BehaviorEvidenceText(std::string_view code);

    // RuleProfileErrorText：
    // - 作用：翻译规则文件加载、校验、保存时的诊断码；
    // - 入参 code：如 rules-profile-unavailable、rules-profile-invalid-predicate/<规则>/<原因>、
    //   rules-profile-duplicate-rule-id/<分组>/<第几条>/<规则 ID>；
    // - 返回：“发生了什么，怎么办（码）”；带位置的码会说出分组、第几条和出错的字段或 ID；空码返回空字符串。
    QString RuleProfileErrorText(const QString& code);

    // RuleProfileErrorText（快照版）：
    // - 作用：同上，但翻译使用调用方在 UI 线程冻结的词条快照，可在后台线程调用（报告生成用）；
    // - 入参 texts：ks::i18n::LanguageManager 导出的 SourceTextSnapshot。
    QString RuleProfileErrorText(const QString& code, const ks::i18n::SourceTextSnapshot& texts);

    // RuleExpressionErrorText：
    // - 作用：翻译条件表达式诊断码（expression-*），只返回原因短句，不带码；
    // - 入参 code：规则引擎 ExpressionErrorId 的返回值；
    // - 返回：当前语言短句；未登记时返回“条件写法有误”。
    QString RuleExpressionErrorText(const QString& code);

    // RuleDraftErrorText：
    // - 作用：翻译“规则试验”页草稿检查的诊断码（含 JSON 语法状态名和表达式诊断码）；
    // - 入参 code：BehaviorRuleCheck::error 原值；
    // - 返回：“原因（码）”；空码返回空字符串。
    QString RuleDraftErrorText(const QString& code);

    // PresetReplayErrorText：
    // - 作用：翻译“用规则分析采样”的失败码（archive-*）；
    // - 入参 code：PresetReplayResult::error；configError：规则文件加载失败时的原始码，可空；
    // - 返回：“发生了什么，怎么办（码）”；规则文件失败时追加规则文件原因。
    QString PresetReplayErrorText(const QString& code, const QString& configError = QString());

    // PresetReplayEndText：
    // - 作用：翻译采样读取终止状态码（ArchiveEndCode 的输出），用于“只分析了已保存部分”等提示；
    // - 入参 code：archive-* 终止码，空码表示完整读完；
    // - 返回：短句，不带码；空码返回空字符串。
    QString PresetReplayEndText(const QString& code);

    // ReplayIssueText：
    // - 作用：把试运行的诊断位翻译成以“ · ”分隔的短句；
    // - 入参 flags：规则引擎 ReplayIssue 位字段；
    // - 返回：当前语言文字；没有诊断位时返回空字符串。
    QString ReplayIssueText(Ksword::BehaviorAnalysis::Rules::ReplayIssue flags);

    // BehaviorRuleGroupText：
    // - 作用：把规则所在分组或来源规则种类翻译为“分类”列文字；
    // - 入参 group：grouped / by-category / behaviorRules / sandboxRules / sandboxOriginalRules / sigma / yara-bytes；
    // - 返回：当前语言文字；未登记时原样返回。
    QString BehaviorRuleGroupText(const QString& group);

    // FiletimeLocalText：
    // - 作用：把 FILETIME（UTC，100ns）显示为本地时间 yyyy-MM-dd HH:mm:ss；
    // - 入参 filetime：原值，0 表示未知；
    // - 返回：本地时间文字；0 或超出范围时返回“未知”。
    QString FiletimeLocalText(quint64 filetime);

    // HexText：
    // - 作用：数值按十六进制显示并加 0x 前缀，供地址、句柄、标志位等字段共用；
    // - 入参 value：原值；
    // - 返回：如 0x7FF6A0001000。
    QString HexText(quint64 value);

    // NtStatusText：
    // - 作用：NTSTATUS 显示为“0xC0000022（STATUS_ACCESS_DENIED）”，未登记的码只显示十六进制；
    // - 入参 status：原 32 位状态码；
    // - 返回：显示文字。
    QString NtStatusText(quint32 status);

    // AskRuleChoice：
    // - 作用：规则页共用的确认框；按钮直接写动作本身，最后自动追加“取消”，默认按钮和 Esc 都落在取消；
    // - 入参 parent：父窗口；title：窗口标题；text：第一行结论；detail：补充说明（可空）；
    //   actions：动作按钮文字（已翻译），第一个为主动作；
    // - 返回：被点击动作的下标（从 0 开始）；取消、关闭或父窗口在等待期间被销毁时返回 -1。
    int AskRuleChoice(QWidget* parent, const QString& title, const QString& text,
        const QString& detail, const QStringList& actions);
}
