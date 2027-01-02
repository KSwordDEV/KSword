#include "../Framework.h"
#include "BehaviorReportSignatures.h"
#include "../../../shared/evidence/AttackCatalog.h"
#include "../../../shared/evidence/BehaviorScore.h"

#include <algorithm>
#include <limits>
#include <map>
#include <tuple>
#include <vector>

// ============================================================
// BehaviorReportSignatures.cpp
// 作用：实现 BehaviorReportSignatures.h：合并签名 → 计分 → 归并 ATT&CK 技术。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    namespace attack = Ksword::Evidence::Attack;
    namespace scoring = Ksword::Evidence::Score;

    // Text：目录里的 UTF-8 文本转 QString。
    QString Text(const std::string_view value)
    {
        return QString::fromUtf8(value.data(), static_cast<qsizetype>(value.size()));
    }

    // Extend：把一次命中的时间并入签名的首末时间；未知时间（0）忽略。
    void Extend(ReportSignature& signature, const quint64 first, const quint64 last)
    {
        if (first != 0)
        {
            signature.firstUtc = signature.firstUtc == 0 ? first : (std::min)(signature.firstUtc, first);
        }
        signature.lastUtc = (std::max)(signature.lastUtc, last);
    }

    // AppendRuleSignatures：每条命中规则一条签名，记下涉及的进程与前几条命中的下标。
    void AppendRuleSignatures(ReportData& data)
    {
        std::map<QString, std::size_t> positions; // 规则 ID → 签名下标。
        for (std::size_t index = 0; index < data.ruleStats.size(); ++index)
        {
            const auto& stat = data.ruleStats[index]; // 规则统计。
            ReportSignature signature; // 新签名。
            signature.kind = QStringLiteral("rule");
            signature.key = stat.ruleId;
            signature.ruleStat = static_cast<int>(index);
            signature.severity = stat.severity;
            signature.count = stat.hits;
            signature.attack = stat.attack;
            Extend(signature, stat.firstUtc, stat.lastUtc);
            positions.emplace(stat.ruleId, data.signatures.size());
            data.signatures.push_back(std::move(signature));
        }
        for (std::size_t index = 0; index < data.hits.size(); ++index)
        {
            const auto& hit = data.hits[index]; // 一条命中。
            const auto found = positions.find(QString::fromStdString(hit.behavior.ruleId)); // 所属签名。
            if (found == positions.end())
            {
                continue;
            }
            auto& signature = data.signatures[found->second];
            signature.pids.insert(hit.event.pid);
            signature.instances.emplace(hit.event.pid, hit.event.creation);
            if (signature.evidence.size() < kReportSignatureEvidence)
            {
                signature.evidence.push_back(index);
            }
        }
    }

    // AppendMemorySignatures：同一种加载模式合并成一条签名，依据是加载链结论的下标。
    void AppendMemorySignatures(ReportData& data)
    {
        std::map<std::pair<QString, bool>, std::size_t> positions; // （模式键，是否跨进程）→ 签名下标。
        for (std::size_t index = 0; index < data.memoryFindings.size(); ++index)
        {
            const auto& finding = data.memoryFindings[index]; // 加载链结论。
            const auto [found, inserted] = positions.try_emplace({finding.key, finding.remote}, data.signatures.size());
            if (inserted)
            {
                ReportSignature signature; // 新签名。
                signature.kind = QStringLiteral("memory");
                signature.key = finding.key;
                data.signatures.push_back(std::move(signature));
            }
            auto& signature = data.signatures[found->second];
            signature.severity = (std::max)(signature.severity, finding.severity);
            ++signature.count;
            signature.pids.insert(finding.pid);
            signature.instances.emplace(finding.pid, finding.creation);
            Extend(signature, finding.firstUtc, finding.lastUtc);
            if (!finding.attack.isEmpty() && !signature.attack.contains(finding.attack))
            {
                signature.attack.append(finding.attack);
            }
            if (signature.evidence.size() < kReportSignatureEvidence)
            {
                signature.evidence.push_back(index);
            }
        }
    }

    // ScoreSignatures：按签名级别计分，贡献写回每条签名。
    void ScoreSignatures(ReportData& data)
    {
        std::vector<int> severities; // 与签名一一对应的级别。
        severities.reserve(data.signatures.size());
        for (const auto& signature : data.signatures)
        {
            severities.push_back(signature.severity);
        }
        const auto result = scoring::ScoreBehavior(severities); // 总分与贡献。
        data.score = result.score;
        for (std::size_t index = 0; index < data.signatures.size(); ++index)
        {
            data.signatures[index].points = result.contributions[index];
        }
    }

    // BuildAttack：把签名的技术编号换成现行目录里的技术，按技术归并。
    void BuildAttack(ReportData& data)
    {
        std::map<QString, ReportAttackItem> items; // 技术编号 → 归并结果。
        for (std::size_t index = 0; index < data.signatures.size(); ++index)
        {
            const auto& signature = data.signatures[index]; // 签名。
            for (const auto& tag : signature.attack)
            {
                const auto* technique = attack::FindTechnique(tag.toStdString()); // 现行技术；战术名等标签找不到。
                if (!technique)
                {
                    continue;
                }
                auto& item = items[Text(technique->id)];
                if (item.id.isEmpty())
                {
                    item.id = Text(technique->id);
                    item.name = Text(technique->name);
                    item.tactics = technique->tactics;
                    if (const auto* parent = attack::ParentTechnique(*technique))
                    {
                        item.parentName = Text(parent->name);
                    }
                }
                // 同一签名可能用两个旧编号指向同一现行技术，只计一次。
                if (std::find(item.signatures.begin(), item.signatures.end(), index) == item.signatures.end())
                {
                    item.signatures.push_back(index);
                    item.count += signature.count;
                    item.severity = (std::max)(item.severity, signature.severity);
                }
            }
        }
        data.attack.clear();
        for (auto& [id, item] : items)
        {
            Q_UNUSED(id);
            data.attack.push_back(std::move(item));
        }
        // 级别高的技术排在前面，同级按编号，矩阵每一列都沿用这个顺序。
        std::stable_sort(data.attack.begin(), data.attack.end(), [](const ReportAttackItem& left, const ReportAttackItem& right)
        {
            return left.severity > right.severity;
        });
        data.attackVersion = Text(attack::CatalogVersion());
    }
}

void BuildReportSignatures(ReportData& data)
{
    data.signatures.clear();
    AppendRuleSignatures(data);
    AppendMemorySignatures(data);
    // 级别高的在前，同级按首次出现时间，再按次数；下标随后被矩阵与进程树引用，排序必须先完成。
    std::stable_sort(data.signatures.begin(), data.signatures.end(), [](const ReportSignature& left, const ReportSignature& right)
    {
        const auto when = [](const quint64 utc) { return utc == 0 ? (std::numeric_limits<quint64>::max)() : utc; }; // 未知时间排最后。
        return std::make_tuple(-left.severity, when(left.firstUtc), right.count)
            < std::make_tuple(-right.severity, when(right.firstUtc), left.count);
    });
    ScoreSignatures(data);
    BuildAttack(data);
}
}
