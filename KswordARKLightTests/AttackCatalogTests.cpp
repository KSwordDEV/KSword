// ATT&CK 目录与威胁分（shared/evidence/AttackCatalog.h、BehaviorScore.h）的离线测试。
//
// 目录错了会让报告把技术放进错误的战术列，分数错了会和文字判定互相矛盾：
//   * 编号查询：大小写、首尾空白、已撤销编号、目录里没有的子技术；
//   * 战术归属：抽查几条官网上明确的对应关系，防止位掩码与枚举错位；
//   * 分数：区间与级别一致、次数不影响分数、到达上限后停止、贡献之和等于总分。

#include "TestSupport.h"

#include "../shared/evidence/AttackCatalog.h"
#include "../shared/evidence/BehaviorScore.h"

#include <numeric>
#include <set>
#include <string>
#include <vector>

namespace
{
using namespace Ksword::Evidence;

// Has：技术是否属于某个战术。
bool Has(const Attack::Technique* technique, Attack::Tactic tactic)
{
    return technique && (technique->tactics >> static_cast<int>(tactic)) & 1u;
}

// TestCatalog：目录数据自身的一致性。
void TestCatalog(KswordTests::Suite& suite)
{
    const auto all = Attack::Techniques(); // 全部技术。
    suite.expect(all.size() > 600 && !Attack::CatalogVersion().empty(), L"目录有数据和版本号");
    bool ordered = true; // 编号严格升序，二分查找依赖它。
    bool assigned = true; // 每条技术至少属于一个战术，且不越过战术数量。
    for (std::size_t index = 0; index < all.size(); ++index)
    {
        ordered = ordered && (index == 0 || all[index - 1].id < all[index].id);
        assigned = assigned && all[index].tactics != 0 && (all[index].tactics >> Attack::kTacticCount) == 0;
    }
    suite.expect(ordered, L"编号严格升序");
    suite.expect(assigned, L"每条技术都有有效战术");
    std::set<std::string_view> keys; // 战术稳定键不能重复。
    for (int index = 0; index < static_cast<int>(Attack::kTacticCount); ++index)
    {
        keys.insert(Attack::TacticKey(static_cast<Attack::Tactic>(index)));
    }
    suite.expect(keys.size() == Attack::kTacticCount && !keys.contains(""), L"战术稳定键齐全且不重复");
    suite.expect(Attack::TacticKey(Attack::Tactic::Count).empty(), L"越界战术返回空串");
}

// TestLookup：编号查询。
void TestLookup(KswordTests::Suite& suite)
{
    const auto* injection = Attack::FindTechnique("T1055"); // 进程注入。
    suite.expect(injection && injection->name == "Process Injection", L"按编号取名称");
    suite.expect(Has(injection, Attack::Tactic::PrivilegeEscalation) && Has(injection, Attack::Tactic::Stealth)
        && !Has(injection, Attack::Tactic::Execution), L"进程注入属于权限提升与隐蔽");
    suite.expect(Has(Attack::FindTechnique("T1547.001"), Attack::Tactic::Persistence), L"Run 键属于持久化");
    suite.expect(Has(Attack::FindTechnique("T1071.001"), Attack::Tactic::CommandAndControl), L"Web 协议属于命令与控制");
    suite.expect(Has(Attack::FindTechnique("T1486"), Attack::Tactic::Impact), L"数据加密属于影响");
    suite.expect(Attack::FindTechnique(" t1055.012 ") && Attack::FindTechnique("t1055.012")->id == "T1055.012", L"大小写与空白不影响查询");

    const auto* revoked = Attack::FindTechnique("T1562.001"); // 已撤销，现行目录改编号。
    suite.expect(revoked && revoked->id == "T1685" && Has(revoked, Attack::Tactic::DefenseImpairment), L"已撤销编号换成现行编号");
    suite.expect(Attack::FindTechnique("T1055.999") == injection, L"未知子技术退回父技术");
    suite.expect(!Attack::FindTechnique("T9999") && !Attack::FindTechnique("execution") && !Attack::FindTechnique(""), L"不是技术编号时返回空");
    suite.expect(Attack::ParentTechnique(*Attack::FindTechnique("T1055.012")) == injection, L"子技术的父技术");
    suite.expect(Attack::ParentTechnique(*injection) == nullptr, L"父技术没有上级");
}

// Total：总分。
int Total(const std::vector<int>& severities)
{
    return Score::ScoreBehavior(severities).score;
}

// TestScore：计分规则。
void TestScore(KswordTests::Suite& suite)
{
    suite.expect(Total({}) == 0, L"没有签名是 0 分");
    suite.expect(Total({3}) == 70 && Total({2}) == 40 && Total({1}) == 15 && Total({0}) == 5, L"单条签名取区间起点");
    suite.expect(Total({2, 3}) == 74 && Total({3, 2}) == 74, L"结果与输入顺序无关");
    suite.expect(Total(std::vector<int>(50, 2)) == 69, L"再多可疑签名也不会到高危区间");
    suite.expect(Total(std::vector<int>(50, 1)) == 39, L"再多提示也不会到可疑区间");
    suite.expect(Total(std::vector<int>(50, 3)) == 100, L"上限 100");
    suite.expect(Total({7}) == 70 && Total({-4}) == 5, L"越界级别按最近的有效值");
    const auto mixed = Score::ScoreBehavior(std::vector<int>{1, 3, 0, 2}); // 混合级别。
    suite.expect(mixed.contributions == std::vector<int>({2, 70, 1, 4}), L"逐项贡献与输入对应");
    suite.expect(std::accumulate(mixed.contributions.begin(), mixed.contributions.end(), 0) == mixed.score, L"贡献之和等于总分");
}
}

int RunAttackCatalogTests()
{
    KswordTests::Suite suite(L"BA attack and score"); // 套件名与 scripts/ksword-expected-suites.json 一致。
    TestCatalog(suite);
    TestLookup(suite);
    TestScore(suite);
    suite.report();
    return suite.failures();
}
