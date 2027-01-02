#include "BehaviorRuleText.h"
#include "../Internationalization/LanguageManager.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/AnalysisRun.h"

#include <QAbstractButton>
#include <QDateTime>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QStringList>
#include <QTimeZone>

#include <functional>
#include <iterator>
#include <limits>
#include <utility>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;
    namespace rule = Ksword::BehaviorAnalysis::Rules;
    constexpr qint64 kFiletimeEpochOffsetMs = 11644473600000; // FILETIME 纪元（1601）与 Unix 纪元的毫秒差。

    // 一条“诊断码 → 中文源文”的对应；源文由调用方交给 sourceText 翻译。
    struct CodeText
    {
        const char* code; // 后端稳定诊断码。
        const char16_t* text; // 中文源文（u"" 字面量，供 QString 构造）。
    };

    // LookupCode：
    // - 作用：在给定表中按诊断码查找中文源文；
    // - 入参 table/count：对应表及条目数；code：要查的码；
    // - 返回：找到时返回源文，否则返回空字符串。
    QString LookupCode(const CodeText* table, std::size_t count, const QString& code)
    {
        for (std::size_t index = 0; index < count; ++index)
        {
            // 逐条比较（不区分大小写，JSON 语法状态名以小写登记），表很小，不需要哈希。
            if (code.compare(QLatin1String(table[index].code), Qt::CaseInsensitive) == 0)
            {
                return QString::fromUtf16(table[index].text);
            }
        }
        return {};
    }

    // 表达式诊断码表：只写原因短句，调用方决定是否附带原始码。
    constexpr CodeText kExpressionErrors[] = {
        {"expression-byte-limit", u"条件太长"},
        {"expression-expected-predicate", u"缺少判断条件"},
        {"expression-expected-literal", u"缺少比较值"},
        {"expression-expected-close-paren", u"缺少右括号"},
        {"expression-expected-comma", u"参数之间缺少逗号"},
        {"expression-unexpected-token", u"条件中有无法识别的符号"},
        {"expression-invalid-field-path", u"字段名写法不对"},
        {"expression-unsupported-function", u"使用了不支持的函数"},
        {"expression-invalid-u64", u"数字写法不对"},
        {"expression-u64-overflow", u"数字超出范围"},
        {"expression-invalid-string", u"字符串写法不对"},
        {"expression-unsupported-escape", u"字符串里有不支持的转义"},
        {"expression-nesting-limit", u"括号嵌套太深"},
        {"expression-node-limit", u"条件太复杂"},
        {"expression-preparation-failed", u"条件无法加载"},
        {"expression-expected-quality-comparison", u"字段状态只能和状态值比较"},
        {"expression-invalid-quality", u"字段状态值不对"},
        {"expression-expected-u64-operands", u"运算两侧都要是数字"},
        {"expression-parenthesize-bitwise-before-comparison", u"位运算参与比较时要加括号"},
        {"expression-unsupported-profile", u"表达式版本不受支持"},
        {"expression-expected-conditional-colon", u"条件表达式缺少冒号"},
        {"expression-expected-boolean-condition", u"问号前要写判断条件"},
        {"expression-conditional-branch-type-mismatch", u"两个分支的类型要一致"},
        {"expression-unknown-variable", u"使用了未知变量"},
        {"expression-variable-not-collected", u"变量对应的数据没有采集"},
        {"expression-variable-unsupported", u"此处不支持该变量"},
        {"expression-unterminated-comment", u"注释没有结束"},
        {"expression-invalid-regex", u"正则表达式写法不对"},
        {"expression-invalid", u"条件写法有误"}
    };

    // 草稿检查诊断码表：JSON 语法状态名（以小写登记，比较时不区分大小写）与草稿字段诊断。
    constexpr CodeText kDraftErrors[] = {
        {"empty", u"草稿是空的"},
        {"syntax", u"JSON 语法错误"},
        {"depthlimit", u"JSON 嵌套太深"},
        {"sizelimit", u"草稿超过 256 KiB"},
        {"nodelimit", u"草稿内容太多"},
        {"floatingpointrejected", u"数字不能带小数"},
        {"integeroverflow", u"数字超出范围"},
        {"trailingdata", u"JSON 结束后还有多余内容"},
        {"duplicatekey", u"有重复的键"},
        {"expected-object", u"这里要写成对象 {…}"},
        {"unknown-member", u"有不认识的字段"},
        {"missing-selector", u"缺少 step 或 anchor"},
        {"invalid-event-type", u"事件类型只能用字母、数字和 - _ ."},
        {"invalid-phase", u"阶段不受支持"},
        {"missing-predicate", u"缺少条件 predicate"},
        {"unknown-field", u"字段不在可用字段列表中"},
        {"unsupported-operator", u"运算符不受支持"},
        {"missing-value", u"这个运算需要比较值"},
        {"unexpected-value", u"这个运算不需要比较值"},
        {"expected-u64-string", u"数值要写成带引号的十进制数字，如 “42”"},
        {"expected-text", u"这里要写文本"},
        {"invalid-field-catalog", u"字段列表无效"},
        {"predicate-node-limit", u"条件太复杂"},
        {"invalid-predicate-tree", u"条件结构无效"},
        {"predicate-depth-limit", u"条件嵌套太深"},
        {"field-unavailable-in-phase", u"这个字段在该阶段不可用"},
        {"operand-type-mismatch", u"比较两侧类型不一致"},
        {"literal-limit", u"比较值太长"},
        {"invalid-utf8", u"含有无效字符"},
        {"invalid-predicate", u"条件无效"},
        {"u32-out-of-range", u"PID 或 TID 超出范围"},
        {"unsupported-kind", u"kind 必须是 semantic-rule"},
        {"unsupported-version", u"version 必须是 1"},
        {"invalid-rule-id", u"规则 ID 只能用字母、数字和 - _ ."},
        {"unsupported-mode", u"规则类型不受支持"},
        {"invalid-window", u"时间窗要在 0 到 3600 秒之间"},
        {"invalid-threshold", u"阈值无效；“先后顺序”类型不填阈值"},
        {"expected-event-array", u"示例事件 replay 要写成数组"},
        {"invalid-replay-request", u"试运行参数无效"},
        {"invalid-replay-event", u"示例事件无效"},
        {"conflicting-event-id", u"示例事件的 ordinal 有重复"},
        {"replay-input-limit", u"示例事件太多"},
        {"invalid-replay", u"试运行失败"}
    };

    // 规则文件诊断码表（不含带参数的前缀码，前缀码在函数内单独处理）。
    constexpr CodeText kProfileErrors[] = {
        {"rules-profile-unavailable", u"找不到规则文件。确认 profiles 目录里有规则文件后重试"},
        {"rules-profile-read-failed", u"读取规则文件失败。检查文件是否被占用后重试"},
        {"rules-profile-path-unavailable", u"无法确定程序所在目录，规则没有加载"},
        {"rules-profile-load-failed", u"加载规则时出错。重新加载后再试"},
        {"rules-profile-allocation-failed", u"内存不足，规则没有加载"},
        {"rules-profile-capacity-overflow", u"规则文件过大，无法加载"},
        {"rules-profile-invalid-header", u"规则文件缺少版本号或规则集名称"},
        {"rules-profile-unsupported-expression-profile", u"规则文件声明的表达式版本不受支持"},
        {"rules-profile-invalid-list", u"规则分组为空或格式不对"},
        {"rules-profile-invalid-entry", u"有规则缺少名称、条件或说明"},
        {"rules-profile-invalid-source", u"有规则的来源信息不完整"},
        {"rules-profile-invalid-evidence", u"有规则使用了不支持的证据级别"},
        {"rules-profile-sandbox-source-required", u"沙箱规则缺少来源信息"},
        {"rules-profile-invalid-sandbox-original-source", u"导入的原规则来源信息无效"},
        {"rules-profile-invalid-sandbox-original-id", u"导入的原规则编号无效或重复"},
        {"rules-profile-invalid-sandbox-display-text", u"导入的原规则缺少显示名称或说明"},
        {"rules-profile-invalid-sandbox-severity", u"规则级别调整的格式不对，已忽略"},
        {"rules-profile-sha256-failed", u"无法计算规则文件摘要"},
        {"rules-profile-too-large", u"规则文件超过 4 MiB，无法打开"},
        {"rules-profile-invalid-utf8", u"规则文件不是 UTF-8 编码。转为 UTF-8 后重试"},
        {"rules-profile-size-or-encoding-invalid", u"规则内容过大或含有无效字符"},
        {"rules-profile-changed-externally", u"规则文件已被其它程序修改。重新加载后再保存"},
        {"rules-default-backup-failed", u"无法保存默认规则备份，规则没有保存。检查 profiles 目录是否可写"},
        {"rules-default-backup-missing", u"找不到默认规则备份"}
    };

    // 采样分析失败码表。
    constexpr CodeText kReplayErrors[] = {
        {"archive-unavailable", u"找不到采样数据。确认项目文件夹完整后重试"},
        {"archive-truncated", u"采样数据不完整，只能分析已保存的部分"},
        {"archive-invalid", u"采样数据已损坏，无法分析"},
        {"archive-unsupported", u"采样数据版本不受支持"},
        {"archive-preview-limit", u"采样太大，只分析了最近的部分"},
        {"archive-canceled", u"已取消分析"},
        {"archive-wrong-sample", u"采样内容和项目记录不一致。重新打开项目后重试"},
        {"archive-invalid-checkpoint", u"采样的保存记录无效，无法翻到这一页"},
        {"archive-incomplete", u"采样还没有完整保存。等监控结束后重试"},
        {"archive-unpublished-api-follow", u"旧版本的跟随采样缺少完成标记，无法分析"},
        {"archive-not-api-monitor-import", u"这个采样没有 API 记录，不能用规则分析"},
        {"archive-missing-api-row", u"采样里有记录缺少 API 信息"},
        {"archive-preset-invalid", u"规则文件无法加载。打开规则管理检查后重试"},
        {"archive-projection-invalid", u"规则结果和记录对不上。重新加载规则后重试"}
    };

    // 采样终止状态短句表（不带操作建议，用在部分结果提示里）。
    constexpr CodeText kReplayEnds[] = {
        {"archive-unavailable", u"后续数据不可读"},
        {"archive-truncated", u"后续数据不完整"},
        {"archive-invalid", u"后续数据已损坏"},
        {"archive-unsupported", u"后续数据版本不受支持"},
        {"archive-preview-limit", u"超过单次分析上限"},
        {"archive-canceled", u"已取消"},
        {"archive-wrong-sample", u"采样内容不一致"},
        {"archive-invalid-checkpoint", u"保存记录无效"},
        {"archive-incomplete", u"采样仍在保存"}
    };

    // 证据级别表：按术语表统一写法。
    constexpr CodeText kEvidence[] = {
        {"reported-api-return", u"API 返回确认"},
        {"classified-api-observation", u"调用观察"},
        {"sandbox-rule-signal", u"规则信号"},
        {"api-caller-anomaly", u"调用方异常"},
        {"reported-executable-memory-candidate", u"API 返回确认（可执行内存）"},
        {"reported-cross-process-request", u"API 返回确认（跨进程请求）"},
        {"sigma-event-match", u"来源规则命中"},
        {"schema-checked-provider-report", u"系统报告"}
    };

    // 规则分组与来源规则种类表。
    constexpr CodeText kGroups[] = {
        {"grouped", u"调用汇总"},
        {"by-category", u"调用分类"},
        {"behaviorRules", u"行为规则"},
        {"sandboxRules", u"沙箱规则"},
        {"sandboxOriginalRules", u"导入的原规则"},
        {"sigma", u"Sigma 事件规则"},
        {"yara-bytes", u"YARA 内容规则"}
    };
}

// 证据级别翻译：未登记的码保留原值，便于和 CLI 输出对照。
QString BehaviorEvidenceText(const QString& code)
{
    if (code.isEmpty())
    {
        return sourceText(QStringLiteral("未知"));
    }
    const auto text = LookupCode(kEvidence, std::size(kEvidence), code); // 登记过的中文源文。
    return text.isEmpty() ? code : sourceText(text);
}

// std::string_view 重载：后端结构体里的证据级别是 UTF-8 字符串。
QString BehaviorEvidenceText(std::string_view code)
{
    return BehaviorEvidenceText(QString::fromUtf8(code.data(), static_cast<qsizetype>(code.size())));
}

namespace
{
    // Translate：中文源文 → 当前语言文字的翻译函数（界面用 LanguageManager，后台用冻结的词条快照）。
    using Translate = std::function<QString(const QString&)>;

    // ExpressionReason：表达式诊断码 → 原因短句（用给定翻译函数）。
    QString ExpressionReason(const QString& code, const Translate& tr)
    {
        const auto text = LookupCode(kExpressionErrors, std::size(kExpressionErrors), code); // 已登记原因。
        return tr(text.isEmpty() ? QStringLiteral("条件写法有误") : text);
    }

    // GroupName：规则分组键 → 显示名（用给定翻译函数）；未登记的分组原样返回。
    QString GroupName(const QString& group, const Translate& tr)
    {
        const auto text = LookupCode(kGroups, std::size(kGroups), group); // 已登记分组。
        return text.isEmpty() ? group : tr(text);
    }

    // EntryFieldName：条目字段键 → 显示名；未登记的字段原样返回。
    QString EntryFieldName(const QString& field, const Translate& tr)
    {
        if (field == QLatin1String("ruleId"))
        {
            return tr(QStringLiteral("规则 ID"));
        }
        if (field == QLatin1String("predicate"))
        {
            return tr(QStringLiteral("条件"));
        }
        if (field == QLatin1String("summary"))
        {
            return tr(QStringLiteral("说明"));
        }
        if (field == QLatin1String("summaryZh"))
        {
            return tr(QStringLiteral("中文说明"));
        }
        return field;
    }

    // LocatedEntryText：带位置的条目诊断码（<码>/<分组>/<第几条>[/<附加>]）的文字；不是这类码返回空串。
    QString LocatedEntryText(const QString& code, const Translate& tr)
    {
        const auto parts = code.split(QLatin1Char('/')); // [码, 分组, 第几条, 附加]。
        const auto base = parts.value(0); // 不带参数的码。
        const auto group = GroupName(parts.value(1), tr); // 分组显示名。
        const auto position = parts.value(2); // 第几条（从 1 开始）。
        if (base == QLatin1String("rules-profile-invalid-entry") && parts.size() == 4)
        {
            return tr(QStringLiteral("规则分组“%1”第 %2 条缺少%3，或格式不对（%4）"))
                .arg(group, position, EntryFieldName(parts.value(3), tr), code);
        }
        if (base == QLatin1String("rules-profile-invalid-rule-id") && parts.size() == 3)
        {
            return tr(QStringLiteral("规则分组“%1”第 %2 条的规则 ID 只能用字母、数字和 - _ .（%3）"))
                .arg(group, position, code);
        }
        if (base == QLatin1String("rules-profile-duplicate-rule-id") && parts.size() == 4)
        {
            return tr(QStringLiteral("规则 ID %1 重复，出现在规则分组“%2”第 %3 条。所有分组共用一套规则 ID（%4）"))
                .arg(parts.value(3), group, position, code);
        }
        if (base == QLatin1String("rules-profile-invalid-sandbox-original-id") && parts.size() == 3)
        {
            return tr(QStringLiteral("导入的原规则第 %1 条缺少编号，或编号含有不允许的字符（%2）")).arg(position, code);
        }
        if (base == QLatin1String("rules-profile-invalid-sandbox-original-id") && parts.size() == 4)
        {
            return tr(QStringLiteral("导入的原规则编号 %1 重复（%2）")).arg(parts.value(3), code);
        }
        if (base == QLatin1String("rules-profile-invalid-list") && parts.size() == 2)
        {
            return tr(QStringLiteral("规则分组“%1”为空或格式不对（%2）")).arg(group, code);
        }
        if (base == QLatin1String("rules-profile-invalid-source") && parts.size() == 2)
        {
            return tr(QStringLiteral("规则 %1 的来源信息不完整（%2）")).arg(parts.value(1), code);
        }
        if (base == QLatin1String("rules-profile-invalid-evidence") && parts.size() == 2)
        {
            return tr(QStringLiteral("规则 %1 使用了不支持的证据级别（%2）")).arg(parts.value(1), code);
        }
        // 码形如 rules-profile-ambiguous-family/<分组>/<分类名>：第三段是分类名，不是序号；这是提示，规则照常运行。
        if (base == QLatin1String("rules-profile-ambiguous-family") && parts.size() == 3)
        {
            return tr(QStringLiteral("规则分组“%1”里有多条分类规则同时匹配 %2，按文件里先出现的一条处理（%3）"))
                .arg(group, parts.value(2), code);
        }
        // 规则选择器的四个提示码：写错的停用项被忽略，其余规则照常运行。
        if (base == QLatin1String("rules-profile-disable-classification") && parts.size() == 2)
        {
            return tr(QStringLiteral("分类规则 %1 决定调用归到哪一类，不能停用，已忽略（%2）")).arg(parts.value(1), code);
        }
        if (base == QLatin1String("rules-profile-disabled-rule-unknown") && parts.size() == 2)
        {
            return tr(QStringLiteral("停用列表里的规则 %1 不存在，已忽略（%2）")).arg(parts.value(1), code);
        }
        if (base == QLatin1String("rules-profile-disabled-source-unknown") && parts.size() == 2)
        {
            return tr(QStringLiteral("停用列表里的来源 %1 没有对应的规则，已忽略（%2）")).arg(parts.value(1), code);
        }
        if (base == QLatin1String("rules-profile-invalid-disabled-list") && parts.size() == 2)
        {
            return tr(QStringLiteral("%1 应当是由 ID 组成的列表，格式不对，已忽略（%2）")).arg(parts.value(1), code);
        }
        // 显示文字与级别调整里多出来或写错的一条：忽略这一条，规则沿用来源原文。
        if (base == QLatin1String("rules-profile-invalid-sandbox-display-text") && parts.size() == 2)
        {
            return tr(QStringLiteral("显示文字里的 %1 没有对应规则，或文字不完整，已忽略（%2）")).arg(parts.value(1), code);
        }
        if (base == QLatin1String("rules-profile-invalid-sandbox-severity") && parts.size() == 2)
        {
            return tr(QStringLiteral("级别调整里的 %1 没有对应规则，或级别写错，已忽略（%2）")).arg(parts.value(1), code);
        }
        return {};
    }

    // ProfileErrorText：规则文件诊断的文字（界面与报告共用，只是翻译函数不同）。
    // 顺序：JSON 语法 → 条件错误 → 原规则加载失败 → 来源规则包 → 带位置的条目码 → 固定码表 → 通用说明。
    QString ProfileErrorText(const QString& code, const Translate& tr)
    {
        if (code.isEmpty())
        {
            return {};
        }
        // 1) JSON 语法错误：rules-profile-json/<状态名>。
        if (code.startsWith(QStringLiteral("rules-profile-json/")))
        {
            return tr(QStringLiteral("规则文件不是有效的 JSON。在 JSON 编辑器里修正后重试（%1）")).arg(code);
        }
        // 2) 条件错误：rules-profile-invalid-predicate/<规则 ID>/<表达式码>。
        if (code.startsWith(QStringLiteral("rules-profile-invalid-predicate/")))
        {
            const auto parts = code.split(QLatin1Char('/')); // [前缀, 规则 ID, 表达式码]。
            const auto ruleId = parts.value(1); // 出错的规则。
            const auto reason = ExpressionReason(parts.value(2), tr); // 条件错误原因。
            return tr(QStringLiteral("规则 %1 的条件有误：%2（%3）")).arg(ruleId, reason, code);
        }
        // 3) 导入原规则加载失败：rules-profile-sandbox-original-prepare-failed/<规则 ID>。
        if (code.startsWith(QStringLiteral("rules-profile-sandbox-original-prepare-failed/")))
        {
            const auto ruleId = code.section(QLatin1Char('/'), 1); // 出错的原规则编号。
            return tr(QStringLiteral("导入的原规则 %1 无法加载（%2）")).arg(ruleId, code);
        }
        // 4) 来源规则包（Sigma/YARA）加载失败：source-rules-*。
        if (code.startsWith(QStringLiteral("source-rules")))
        {
            return tr(QStringLiteral("来源规则包无法加载。确认 profiles 目录里的来源规则文件完整（%1）")).arg(code);
        }
        // 5) 带位置的条目码：直接说出分组、第几条和缺的字段或重复的 ID。
        if (const auto located = LocatedEntryText(code, tr); !located.isEmpty())
        {
            return located;
        }
        // 6) 其余固定码；查表前去掉可能附带的参数。
        const auto base = code.section(QLatin1Char('/'), 0, 0); // 去掉参数后的码。
        const auto text = LookupCode(kProfileErrors, std::size(kProfileErrors), base); // 已登记说明。
        if (!text.isEmpty())
        {
            return tr(QStringLiteral("%1（%2）")).arg(tr(text), code);
        }
        return tr(QStringLiteral("规则操作失败（%1）")).arg(code);
    }
}

// 表达式诊断只返回原因短句；未知码统一为“条件写法有误”。
QString RuleExpressionErrorText(const QString& code)
{
    return ExpressionReason(code, [](const QString& source) { return sourceText(source); });
}

// 规则文件诊断（界面线程）：翻译走 LanguageManager。
QString RuleProfileErrorText(const QString& code)
{
    return ProfileErrorText(code, [](const QString& source) { return sourceText(source); });
}

// 规则文件诊断（任意线程）：翻译走调用方冻结的词条快照，报告生成线程使用。
QString RuleProfileErrorText(const QString& code, const ks::i18n::SourceTextSnapshot& texts)
{
    return ProfileErrorText(code, [&texts](const QString& source) { return texts.sourceText(source); });
}

// 草稿诊断：表达式码交给表达式表，其余查草稿表。
QString RuleDraftErrorText(const QString& code)
{
    if (code.isEmpty())
    {
        return {};
    }
    QString text; // 原因短句（已翻译）。
    if (code.startsWith(QStringLiteral("expression-")))
    {
        text = RuleExpressionErrorText(code);
    }
    else
    {
        const auto source = LookupCode(kDraftErrors, std::size(kDraftErrors), code); // 草稿表中的源文。
        text = sourceText(source.isEmpty() ? QStringLiteral("草稿无效") : source);
    }
    return sourceText(QStringLiteral("%1（%2）")).arg(text, code);
}

// 采样分析失败：规则文件失败时把规则原因接在后面，用户能直接看到真实原因。
QString PresetReplayErrorText(const QString& code, const QString& configError)
{
    if (code.isEmpty())
    {
        return {};
    }
    const auto source = LookupCode(kReplayErrors, std::size(kReplayErrors), code); // 已登记说明。
    auto text = source.isEmpty()
        ? sourceText(QStringLiteral("分析采样失败（%1）")).arg(code)
        : sourceText(QStringLiteral("%1（%2）")).arg(sourceText(source), code); // 主句及原始码。
    if (!configError.isEmpty())
    {
        // 规则文件的真实原因单独成行，方便定位到哪一条规则。
        text += QLatin1Char('\n');
        text += RuleProfileErrorText(configError);
    }
    return text;
}

// 终止状态短句：空码表示读到了末尾。
QString PresetReplayEndText(const QString& code)
{
    if (code.isEmpty())
    {
        return {};
    }
    const auto source = LookupCode(kReplayEnds, std::size(kReplayEnds), code); // 已登记短句。
    return sourceText(source.isEmpty() ? QStringLiteral("后续数据不可用") : source);
}

// 试运行诊断位：按位逐一翻译，用顿号连接。
QString ReplayIssueText(rule::ReplayIssue flags)
{
    // 诊断位与中文源文的对应，顺序与引擎定义一致。
    const std::pair<rule::ReplayIssue, QString> entries[] = {
        {rule::ReplayIssue::Coverage, QStringLiteral("示例事件无法证明采集完整")},
        {rule::ReplayIssue::ActorThread, QStringLiteral("缺少线程信息")},
        {rule::ReplayIssue::Clock, QStringLiteral("缺少时间或时钟不一致")},
        {rule::ReplayIssue::Order, QStringLiteral("缺少先后顺序信息")},
        {rule::ReplayIssue::PredicateUnknown, QStringLiteral("条件用到的字段没有采集")},
        {rule::ReplayIssue::PredicateInvalid, QStringLiteral("条件无法计算")},
        {rule::ReplayIssue::Budget, QStringLiteral("计算量超出上限")},
        {rule::ReplayIssue::WindowLimit, QStringLiteral("时间窗内事件过多")}
    };
    QStringList texts; // 实际出现的诊断。
    for (const auto& [issue, text] : entries)
    {
        if (rule::HasIssue(flags, issue))
        {
            texts << sourceText(text);
        }
    }
    return texts.join(QStringLiteral(" · ")); // 中性分隔符，中英文界面都适用。
}

// 分组翻译：来源规则种类和配置分组共用。
QString BehaviorRuleGroupText(const QString& group)
{
    const auto text = LookupCode(kGroups, std::size(kGroups), group); // 已登记分组。
    return text.isEmpty() ? group : sourceText(text);
}

// FILETIME 转本地时间；0 视为未知，避免显示 1601 年。
QString FiletimeLocalText(quint64 filetime)
{
    if (filetime == 0 || filetime / 10000 > static_cast<quint64>((std::numeric_limits<qint64>::max)()))
    {
        return sourceText(QStringLiteral("未知"));
    }
    const auto milliseconds = static_cast<qint64>(filetime / 10000) - kFiletimeEpochOffsetMs; // Unix 毫秒。
    const auto utc = QDateTime::fromMSecsSinceEpoch(milliseconds, QTimeZone::utc()); // UTC 时间点。
    if (!utc.isValid())
    {
        return sourceText(QStringLiteral("未知"));
    }
    return utc.toLocalTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
}

// 十六进制统一写法：大写数字并加 0x 前缀。
QString HexText(quint64 value)
{
    return QStringLiteral("0x") + QString::number(value, 16).toUpper();
}

// NTSTATUS 名称表只收常见值；未登记的码只显示十六进制。
QString NtStatusText(quint32 status)
{
    // 常见 NTSTATUS 及其符号名，按数值排列，便于核对。
    constexpr std::pair<quint32, const char*> names[] = {
        {0x00000000u, "STATUS_SUCCESS"},
        {0x00000103u, "STATUS_PENDING"},
        {0x40000018u, "STATUS_SECTION_PROTECTION"},
        {0x8000000Du, "STATUS_PARTIAL_COPY"},
        {0xC0000001u, "STATUS_UNSUCCESSFUL"},
        {0xC0000002u, "STATUS_NOT_IMPLEMENTED"},
        {0xC0000004u, "STATUS_INFO_LENGTH_MISMATCH"},
        {0xC0000005u, "STATUS_ACCESS_VIOLATION"},
        {0xC0000008u, "STATUS_INVALID_HANDLE"},
        {0xC000000Du, "STATUS_INVALID_PARAMETER"},
        {0xC0000017u, "STATUS_NO_MEMORY"},
        {0xC0000018u, "STATUS_CONFLICTING_ADDRESSES"},
        {0xC0000019u, "STATUS_NOT_MAPPED_VIEW"},
        {0xC000001Au, "STATUS_UNABLE_TO_FREE_VM"},
        {0xC0000022u, "STATUS_ACCESS_DENIED"},
        {0xC0000023u, "STATUS_BUFFER_TOO_SMALL"},
        {0xC0000024u, "STATUS_OBJECT_TYPE_MISMATCH"},
        {0xC000002Du, "STATUS_NOT_COMMITTED"},
        {0xC0000045u, "STATUS_INVALID_PAGE_PROTECTION"},
        {0xC000009Fu, "STATUS_FREE_VM_NOT_AT_BASE"},
        {0xC00000A0u, "STATUS_MEMORY_NOT_ALLOCATED"},
        {0xC00000BBu, "STATUS_NOT_SUPPORTED"},
        {0xC000010Au, "STATUS_PROCESS_IS_TERMINATING"},
        {0xC000010Bu, "STATUS_INVALID_CID"},
        {0xC0000021u, "STATUS_ALREADY_COMMITTED"}
    };
    // 固定 8 位十六进制，数字部分大写，前缀保持小写 0x。
    const auto hex = QStringLiteral("0x") + QStringLiteral("%1").arg(status, 8, 16, QLatin1Char('0')).toUpper();
    for (const auto& [value, name] : names)
    {
        if (value == status)
        {
            return QStringLiteral("%1 (%2)").arg(hex, QLatin1String(name));
        }
    }
    return hex;
}

// 共用确认框：堆上创建并用 QPointer 守护，父窗口在等待期间被销毁时不重复释放。
int AskRuleChoice(QWidget* parent, const QString& title, const QString& text,
    const QString& detail, const QStringList& actions)
{
    QPointer<QMessageBox> box = new QMessageBox(QMessageBox::Question, title, text, QMessageBox::NoButton, parent); // 确认框。
    if (!detail.isEmpty())
    {
        box->setInformativeText(detail);
    }
    QList<QAbstractButton*> buttons; // 动作按钮，下标与 actions 一致。
    for (qsizetype index = 0; index < actions.size(); ++index)
    {
        // 第一个为主动作，其余为并列动作。
        buttons.append(box->addButton(actions.at(index), index == 0 ? QMessageBox::AcceptRole : QMessageBox::ActionRole));
    }
    auto* cancel = box->addButton(sourceText(QStringLiteral("取消")), QMessageBox::RejectRole); // 取消按钮。
    box->setDefaultButton(cancel);
    box->setEscapeButton(cancel);
    box->exec();
    if (box.isNull())
    {
        return -1;
    }
    const int choice = static_cast<int>(buttons.indexOf(box->clickedButton())); // 被点击的动作。
    delete box.data();
    return choice;
}
}
