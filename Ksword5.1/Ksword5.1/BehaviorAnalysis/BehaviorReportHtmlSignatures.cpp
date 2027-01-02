#include "BehaviorReportHtmlParts.h"
#include "../../../shared/evidence/AttackCatalog.h"

#include <QStringList>

#include <algorithm>
#include <vector>

// ============================================================
// BehaviorReportHtmlSignatures.cpp
// 作用：HTML 报告的行为签名与 ATT&CK 两节：
// - 行为签名：每条签名一张可展开的卡片（级别、标题、ATT&CK 技术、次数、进程），展开后是说明与依据；
//   命中规则与内存加载模式排在同一份清单里，末尾折叠全部命中明细与规则来源；
// - ATT&CK：按战术分列的矩阵，格子颜色表示级别，点击跳到对应签名；没有观察到的战术只列名称；
// - SignatureChips：进程树节点上的签名标签。
// 样本内容只经 Writer::value / Writer::text 输出；跳转用固定编号的锚点，不含样本内容，不用脚本。
// ============================================================

namespace ks::behavior_analysis::report::html
{
namespace
{
    namespace attack = Ksword::Evidence::Attack;

    // kBasisItemsShown：每条命中最多显示的依据条数。
    constexpr std::size_t kBasisItemsShown = 32;
    // kChipsPerProcess：进程树节点上最多显示的签名标签数。
    constexpr std::size_t kChipsPerProcess = 8;

    // kTacticTexts：战术名称（键同 AttackCatalog 的 TacticKey）。
    constexpr KeyText kTacticTexts[] = {
        {"reconnaissance", u"侦察"},
        {"resource-development", u"资源开发"},
        {"initial-access", u"初始访问"},
        {"execution", u"代码执行"},
        {"persistence", u"持久化"},
        {"privilege-escalation", u"提升权限"},
        {"stealth", u"隐蔽"},
        {"defense-impairment", u"削弱防御"},
        {"credential-access", u"凭据访问"},
        {"discovery", u"环境发现"},
        {"lateral-movement", u"横向移动"},
        {"collection", u"收集"},
        {"command-and-control", u"命令与控制"},
        {"exfiltration", u"数据外泄"},
        {"impact", u"影响"}};

    // RuleTitle：按报告语言选规则标题；没有标题时用说明，再没有用规则 ID。
    QString RuleTitle(const Writer& writer, const Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior& behavior)
    {
        const auto& title = writer.chinese() && !behavior.titleZh.empty() ? behavior.titleZh : behavior.title; // 标题原值。
        const auto& summary = writer.chinese() && !behavior.summaryZh.empty() ? behavior.summaryZh : behavior.summary; // 说明原值。
        if (!title.empty())
        {
            return QString::fromStdString(title);
        }
        return summary.empty() ? QString::fromStdString(behavior.ruleId) : QString::fromStdString(summary);
    }

    // SourceLabel：规则来源（已转义）；未登记的来源显示原 ID。
    QString SourceLabel(const Writer& writer, const QString& sourceId)
    {
        const auto source = LookupSource(kRuleSourceTexts, sourceId); // 登记的源文。
        return source.isEmpty() ? writer.value(sourceId, 256) : writer.label(source);
    }

    // EvidenceLabel：证据级别（已转义）；未登记的代码原样显示。
    QString EvidenceLabel(const Writer& writer, const QString& code)
    {
        if (code.isEmpty())
        {
            return writer.label(QStringLiteral("未知"));
        }
        const auto source = LookupSource(kEvidenceTexts, code); // 登记的源文。
        return source.isEmpty() ? writer.value(code, 256) : writer.label(source);
    }

    // AppendRuleNotes：规则身份与覆盖范围说明（按当前规则文件回放）。
    void AppendRuleNotes(Writer& writer, const ReportData& data)
    {
        const auto& coverage = data.coverage; // 覆盖范围。
        const auto unknown = writer.tr(QStringLiteral("未知")); // 缺失值的写法。
        const auto orUnknown = [&unknown](const QString& text) { return text.isEmpty() ? unknown : text; };
        writer.raw(QStringLiteral("<p class=\"small\">") + writer.text(writer.tr(QStringLiteral("规则按当前规则文件回放，结果可能与采集时不同。回放规则集：%1（摘要 %2）"))
            .arg(orUnknown(coverage.replayPresetSet), orUnknown(coverage.replaySourceSha256))) + QStringLiteral("</p>\n"));
        if (coverage.replayDisabledRuleCount > 0)
        {
            // 停用的规则不会命中：提醒读者“没有命中”可能是规则被停用了。
            writer.note(writer.text(writer.tr(QStringLiteral("规则文件停用了 %1 条规则，这些规则没有运行，也不会出现在命中里。停用项见技术信息。"))
                .arg(coverage.replayDisabledRuleCount)));
        }
        if (!coverage.replaySourceSha256.isEmpty() && !coverage.recordedSourceSha256.isEmpty()
            && coverage.replaySourceSha256.compare(coverage.recordedSourceSha256, Qt::CaseInsensitive) != 0)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("回放用的规则与采集时不同（采集时：%1，摘要 %2）。"))
                .arg(orUnknown(coverage.recordedPresetSet), orUnknown(coverage.recordedSourceSha256))), true);
        }
        // 命中记录的覆盖：全采样命中数、列出数、上限与补读失败。
        quint64 eligible = 0; // 全采样命中记录数。
        for (const auto& [lane, count] : coverage.eligibleRows)
        {
            Q_UNUSED(lane);
            eligible += count;
        }
        if (data.hitRowsListed < eligible)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("全采样有 %1 条记录命中规则，报告列出 %2 条。")).arg(eligible).arg(data.hitRowsListed)), true);
        }
        if (data.hitsTruncated)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("命中记录超过上限 %1 条，其余没有列出。")).arg(data.hitRowLimit)), true);
        }
        if (coverage.earlierHitPagesFailed || !coverage.historyError.isEmpty())
        {
            writer.note(writer.label(QStringLiteral("读取更早的命中时有一页没有读完，命中可能不全。")), true);
        }
    }

    // AppendHitDetail：一条命中的证据块。
    void AppendHitDetail(Writer& writer, const ReportData& data, const ReportRuleHit& hit)
    {
        const auto& behavior = hit.behavior; // 命中规则。
        writer.raw(QStringLiteral("<div class=\"hit\"><h4>") + writer.severityBadge(hit.severity) + QStringLiteral(" ")
            + writer.value(RuleTitle(writer, behavior), 512) + QStringLiteral("</h4>\n<table class=\"kv\"><tbody>\n"));
        // 1) 命中的事件。
        writer.row(writer.label(QStringLiteral("时间")), writer.relative(hit.event.clock));
        writer.row(writer.label(QStringLiteral("进程")), writer.processLabel(hit.event.pid, hit.event.processName));
        writer.row(writer.label(QStringLiteral("动作")), ActionCell(writer, hit.event));
        writer.row(writer.label(QStringLiteral("对象")), ObjectCell(writer, data, hit.event), true);
        // 2) 规则身份与来源署名。
        const auto summary = QString::fromStdString(writer.chinese() && !behavior.summaryZh.empty()
            ? behavior.summaryZh : behavior.summary); // 说明。
        if (!summary.isEmpty() && summary != RuleTitle(writer, behavior))
        {
            writer.row(writer.label(QStringLiteral("说明")), writer.value(summary));
        }
        writer.row(writer.label(QStringLiteral("证据级别")), EvidenceLabel(writer, QString::fromStdString(behavior.evidence)));
        writer.row(writer.label(QStringLiteral("规则 ID")), writer.value(QString::fromStdString(behavior.ruleId), 512), true);
        writer.row(writer.label(QStringLiteral("来源")), SourceLabel(writer, QString::fromStdString(behavior.sourceId)));
        if (!behavior.sourceRuleId.empty())
        {
            writer.row(writer.label(QStringLiteral("来源规则 ID")), writer.value(QString::fromStdString(behavior.sourceRuleId), 512), true);
        }
        if (!hit.attack.isEmpty())
        {
            writer.row(writer.text(QStringLiteral("ATT&CK")), writer.value(hit.attack.join(QStringLiteral(", ")), 512));
        }
        const auto author = ReportMetadataText(behavior.sourceMetadata, "author"); // 作者。
        const auto license = ReportMetadataText(behavior.sourceMetadata, "license"); // 许可。
        const auto url = ReportSourceUrl(behavior); // 原规则链接（纯文本显示）。
        if (!author.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("作者")), writer.value(author, 512));
        }
        if (!license.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("许可")), writer.value(license, 512));
        }
        if (!url.isEmpty())
        {
            writer.row(writer.label(QStringLiteral("原规则链接")), writer.value(url, 2048), true);
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
        // 3) 依据：规则实际读到的条件与值（原样 JSON，转义后显示）。
        const auto& basis = behavior.basis; // 条件依据。
        if (basis.isNull())
        {
            writer.raw(QStringLiteral("</div>\n"));
            return;
        }
        writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral("依据")) + QStringLiteral("</p><ol class=\"basis\">"));
        std::vector<const Ksword::Evidence::JsonValue*> items; // 依据条目。
        if (const auto* array = basis.asArray())
        {
            for (const auto& item : *array)
            {
                items.push_back(&item);
            }
        }
        else
        {
            items.push_back(&basis);
        }
        for (std::size_t position = 0; position < items.size() && position < kBasisItemsShown; ++position)
        {
            writer.raw(QStringLiteral("<li class=\"v\">") + writer.value(QString::fromStdString(Ksword::Evidence::WriteJson(*items[position])))
                + QStringLiteral("</li>"));
        }
        writer.raw(QStringLiteral("</ol>\n</div>\n"));
    }

    // SignatureTitle：签名标题（已转义）：规则取规则标题，内存签名取加载模式标题。
    QString SignatureTitle(const Writer& writer, const ReportData& data, const ReportSignature& signature)
    {
        if (signature.ruleStat >= 0 && static_cast<std::size_t>(signature.ruleStat) < data.ruleStats.size())
        {
            // 标题也会放进悬停属性，只截断不附加标记。
            return writer.text(StatTitle(writer, data.ruleStats[static_cast<std::size_t>(signature.ruleStat)]).left(300));
        }
        return signature.evidence.empty() ? writer.text(signature.key)
            : MemoryFindingTitle(writer, data.memoryFindings[signature.evidence.front()]);
    }

    // SignatureAnchor：签名卡片的锚点名。
    QString SignatureAnchor(const std::size_t index)
    {
        return QStringLiteral("sig-") + QString::number(index);
    }

    // TechniqueChips：签名涉及的 ATT&CK 技术标签（编号 + 名称，已转义）。
    QString TechniqueChips(const Writer& writer, const ReportData& data, const std::size_t signature)
    {
        QString chips; // 标签。
        for (const auto& item : data.attack)
        {
            if (std::find(item.signatures.begin(), item.signatures.end(), signature) != item.signatures.end())
            {
                chips += QStringLiteral("<span class=\"chip\">") + writer.text(item.id + QLatin1Char(' ') + item.name) + QStringLiteral("</span>");
            }
        }
        return chips;
    }

    // ProcessNames：签名涉及的进程（名称 + PID，最多 4 个，已转义）。
    QString ProcessNames(const Writer& writer, const ReportData& data, const std::set<quint32>& pids)
    {
        QStringList names; // 进程文本。
        for (const auto pid : pids)
        {
            if (names.size() == 4)
            {
                names.append(writer.text(writer.tr(QStringLiteral("另有 %1 个")).arg(Writer::number(pids.size() - 4))));
                break;
            }
            const auto node = std::find_if(data.processes.begin(), data.processes.end(),
                [pid](const ReportProcessNode& item) { return item.pid == pid; }); // 进程树里的同 PID 节点。
            names.append(writer.processLabel(pid, node == data.processes.end() ? QString() : node->name));
        }
        return names.join(QStringLiteral(" · "));
    }

    // AppendRuleEvidence：规则签名展开后的内容：说明与前几条命中。
    void AppendRuleEvidence(Writer& writer, const ReportData& data, const ReportSignature& signature)
    {
        if (!signature.evidence.empty())
        {
            const auto& behavior = data.hits[signature.evidence.front()].behavior; // 首条命中的规则说明。
            const auto& summary = writer.chinese() && !behavior.summaryZh.empty() ? behavior.summaryZh : behavior.summary; // 按语言选说明。
            writer.raw(QStringLiteral("<p>") + writer.value(QString::fromStdString(summary), 2048) + QStringLiteral("</p>\n"));
        }
        TableHead(writer, {writer.label(QStringLiteral("时间")), writer.label(QStringLiteral("进程")),
            writer.label(QStringLiteral("动作")), writer.label(QStringLiteral("对象"))});
        for (const auto index : signature.evidence)
        {
            const auto& event = data.hits[index].event; // 命中的事件。
            writer.raw(QStringLiteral("<tr>") + Cell(writer.relative(event.clock)) + Cell(writer.processLabel(event.pid, event.processName))
                + Cell(ActionCell(writer, event)) + MonoCell(ObjectCell(writer, data, event)) + QStringLiteral("</tr>\n"));
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
    }

    // AppendMemoryEvidence：内存签名展开后的内容：后果说明与各处区域，调用明细在“内存与代码执行”。
    void AppendMemoryEvidence(Writer& writer, const ReportData& data, const ReportSignature& signature)
    {
        QString items; // 各条结论。
        for (const auto index : signature.evidence)
        {
            const auto& finding = data.memoryFindings[index]; // 加载链结论。
            items += QStringLiteral("<li>") + writer.processLabel(finding.pid, finding.processName) + QStringLiteral(" · ")
                + MemoryRegionText(writer, finding.regionBase, finding.regionBytes) + QStringLiteral(" · ")
                + MemoryFindingConsequence(writer, finding) + QStringLiteral("</li>");
        }
        writer.raw(QStringLiteral("<ul class=\"st-sub\">") + items + QStringLiteral("</ul>\n<p class=\"small\"><a href=\"#memory\">")
            + writer.label(QStringLiteral("查看依据调用")) + QStringLiteral("</a></p>\n"));
    }

    // AppendSignatureCard：一条签名；高危与可疑默认展开前几条。
    void AppendSignatureCard(Writer& writer, const ReportData& data, const std::size_t index, const bool open)
    {
        const auto& signature = data.signatures[index]; // 签名。
        QString meta = writer.text(writer.tr(QStringLiteral("%1 次")).arg(Writer::number(signature.count))); // 次数、得分、进程、首次时间。
        meta += QStringLiteral(" · ") + writer.text(writer.tr(QStringLiteral("得分 +%1")).arg(signature.points));
        meta += QStringLiteral(" · ") + ProcessNames(writer, data, signature.pids);
        if (signature.firstUtc != 0)
        {
            meta += QStringLiteral(" · ") + writer.relative({QStringLiteral("filetime"), signature.firstUtc});
        }
        writer.raw(QStringLiteral("<details class=\"sig sig%1\" id=\"%2\"").arg(QString::number(signature.severity), SignatureAnchor(index))
            + (open ? QStringLiteral(" open>") : QStringLiteral(">")) + QStringLiteral("<summary>") + writer.severityBadge(signature.severity)
            + QStringLiteral(" <b>") + SignatureTitle(writer, data, signature) + QStringLiteral("</b> ") + TechniqueChips(writer, data, index)
            + QStringLiteral("<br><span class=\"small\">") + meta + QStringLiteral("</span></summary>\n"));
        if (signature.kind == QLatin1String("memory"))
        {
            AppendMemoryEvidence(writer, data, signature);
        }
        else
        {
            AppendRuleEvidence(writer, data, signature);
        }
        writer.raw(QStringLiteral("</details>\n"));
    }

    // AppendAllHits：全部命中明细与依据，默认折叠；网页显示有上限，完整清单在 JSON。
    void AppendAllHits(Writer& writer, const ReportData& data)
    {
        if (data.hits.empty())
        {
            return;
        }
        writer.raw(QStringLiteral("<details><summary>")
            + writer.text(writer.tr(QStringLiteral("命中明细与依据（%1 条）")).arg(Writer::number(data.hits.size()))) + QStringLiteral("</summary>\n"));
        if (data.hits.size() > kHitsShown)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("网页里最多显示 %1 条命中明细，完整清单见同名 JSON 文件。")).arg(kHitsShown)), true);
        }
        for (std::size_t position = 0; position < data.hits.size() && position < kHitsShown; ++position)
        {
            AppendHitDetail(writer, data, data.hits[position]);
        }
        writer.raw(QStringLiteral("</details>\n"));
    }

    // TacticLabel：战术名称（已翻译、已转义）。
    QString TacticLabel(const Writer& writer, const attack::Tactic tactic)
    {
        const auto key = attack::TacticKey(tactic); // 稳定键。
        return writer.label(LookupSource(kTacticTexts, QString::fromLatin1(key.data(), static_cast<qsizetype>(key.size()))));
    }

    // AppendMatrixColumn：矩阵的一列：战术名称与属于它的技术。
    void AppendMatrixColumn(Writer& writer, const ReportData& data, const attack::Tactic tactic,
        const std::vector<const ReportAttackItem*>& items)
    {
        QString cells; // 技术格子。
        for (const auto* item : items)
        {
            QStringList titles; // 涉及的签名标题，作为悬停说明。
            for (const auto index : item->signatures)
            {
                titles.append(SignatureTitle(writer, data, data.signatures[index]));
            }
            cells += QStringLiteral("<a class=\"atk-c sig%1\" href=\"#%2\" title=\"%3\">").arg(QString::number(item->severity),
                    SignatureAnchor(item->signatures.front()), titles.join(QStringLiteral("；")))
                + QStringLiteral("<b>") + writer.text(item->id) + QStringLiteral("</b>")
                + (item->parentName.isEmpty() ? QString() : writer.text(item->parentName) + QStringLiteral(" · ")) + writer.text(item->name)
                + QStringLiteral("<span class=\"small\"> ") + writer.text(writer.tr(QStringLiteral("%1 次")).arg(Writer::number(item->count)))
                + QStringLiteral("</span></a>");
        }
        writer.raw(QStringLiteral("<div class=\"atk-col\"><h4>") + TacticLabel(writer, tactic) + QStringLiteral("</h4>") + cells
            + QStringLiteral("</div>\n"));
    }
}

// StatTitle：规则统计的标题（按语言选中文或默认标题）。
QString StatTitle(const Writer& writer, const ReportRuleStat& stat)
{
    const auto& title = writer.chinese() && !stat.titleZh.isEmpty() ? stat.titleZh : stat.title; // 标题。
    return title.isEmpty() ? stat.ruleId : title;
}

QString SignatureChips(const Writer& writer, const ReportData& data, const quint32 pid, const quint64 creation)
{
    QString chips; // 标签。
    std::size_t shown = 0; // 已输出的标签数。
    quint64 rest = 0; // 超出上限的签名数。
    for (std::size_t index = 0; index < data.signatures.size(); ++index)
    {
        const auto& signature = data.signatures[index]; // 签名（已按级别排序）。
        // PID 会被系统重新分配：创建时间都知道时必须一致，否则会把签名算到另一个进程上。
        const bool involved = creation == 0 ? signature.pids.contains(pid)
            : signature.instances.contains({pid, creation}) || signature.instances.contains({pid, 0}); // 是否涉及这个进程实例。
        if (!involved)
        {
            continue;
        }
        if (shown == kChipsPerProcess)
        {
            ++rest;
            continue;
        }
        ++shown;
        chips += QStringLiteral("<a class=\"chip sig%1\" href=\"#%2\">").arg(QString::number(signature.severity), SignatureAnchor(index))
            + SignatureTitle(writer, data, signature) + QStringLiteral("</a>");
    }
    return rest == 0 ? chips : chips + QStringLiteral("<span class=\"chip\">")
        + writer.text(writer.tr(QStringLiteral("另有 %1 个")).arg(Writer::number(rest))) + QStringLiteral("</span>");
}

// ATT&CK 矩阵：只画观察到技术的战术列，其余战术在下方列名。
void AppendAttackSection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"attack\"><h2>") + writer.text(QStringLiteral("MITRE ATT&CK")) + QStringLiteral("</h2>\n"));
    if (data.attack.empty())
    {
        writer.note(writer.label(QStringLiteral("没有观察到可以对应到 ATT&CK 技术的行为。")));
        writer.raw(QStringLiteral("</section>\n"));
        return;
    }
    writer.raw(QStringLiteral("<div class=\"atk\">\n"));
    QStringList quiet; // 没有观察到技术的战术。
    for (int value = 0; value < static_cast<int>(attack::kTacticCount); ++value)
    {
        const auto tactic = static_cast<attack::Tactic>(value); // 当前战术。
        std::vector<const ReportAttackItem*> items; // 属于该战术的技术。
        for (const auto& item : data.attack)
        {
            if ((item.tactics >> value) & 1u)
            {
                items.push_back(&item);
            }
        }
        if (items.empty())
        {
            quiet.append(TacticLabel(writer, tactic));
        }
        else
        {
            AppendMatrixColumn(writer, data, tactic, items);
        }
    }
    writer.raw(QStringLiteral("</div>\n"));
    if (!quiet.isEmpty())
    {
        writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral("没有观察到的战术：")) + quiet.join(QStringLiteral("、"))
            + QStringLiteral("</p>\n"));
    }
    writer.raw(QStringLiteral("<p class=\"small\">") + writer.text(writer.tr(QStringLiteral("一项技术可以属于多个战术。目录版本 v%1。")).arg(data.attackVersion))
        + QStringLiteral(" © 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.</p>\n</section>\n"));
}

// 行为签名：命中规则与内存加载模式 → 全部命中明细 → 规则来源。
void AppendRulesSection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"rules\"><h2>") + writer.label(QStringLiteral("行为签名")) + QStringLiteral("</h2>\n"));
    const bool rulesRan = data.coverage.behaviorState == SegmentBehaviorState::Ready; // 规则是否运行。
    if (!rulesRan)
    {
        writer.note(writer.label(QStringLiteral("规则没有运行，原因见“概要”。")), true);
    }
    if (data.signatures.empty())
    {
        if (rulesRan)
        {
            writer.note(writer.label(QStringLiteral("没有规则命中。")));
        }
    }
    else
    {
        writer.raw(QStringLiteral("<p class=\"small\">") + writer.text(writer.tr(
            QStringLiteral("共 %1 条，合计 %2 分。最高级别决定分数区间，同一签名无论命中多少次只计一次分。"))
            .arg(Writer::number(data.signatures.size()), QString::number(data.score))) + QStringLiteral("</p>\n"));
        for (std::size_t index = 0; index < data.signatures.size(); ++index)
        {
            AppendSignatureCard(writer, data, index, index < 3 && data.signatures[index].severity >= 2);
        }
    }
    AppendAllHits(writer, data);
    if (rulesRan)
    {
        AppendRuleNotes(writer, data);
    }
    writer.raw(QStringLiteral("</section>\n"));
}
}
