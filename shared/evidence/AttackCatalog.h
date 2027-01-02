#pragma once

// ============================================================
// AttackCatalog.h
// 作用：MITRE ATT&CK Enterprise 目录的只读查询：技术编号 → 官方名称与所属战术。
// 用途：行为报告把命中规则与内存加载链的技术编号排成 ATT&CK 矩阵（战术为列、技术为格）。
// 数据：AttackCatalogData.cpp 由 tools/behavior_analysis_rules/import_attack_catalog.py 从官网生成；
//       规则里仍在使用、但目录已撤销的编号会换成现行编号。
// 约束：纯计算，不依赖 Qt 与 Win32，任意线程可用。
//
// (c) 2026 The MITRE Corporation. This work is reproduced and distributed with the
// permission of The MITRE Corporation.
// ============================================================

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace Ksword::Evidence::Attack
{
    // Tactic：战术，顺序与官网矩阵的列顺序一致；数值同时是战术位掩码的位号。
    enum class Tactic : int
    {
        Reconnaissance = 0,  // 侦察。
        ResourceDevelopment, // 资源开发。
        InitialAccess,       // 初始访问。
        Execution,           // 执行。
        Persistence,         // 持久化。
        PrivilegeEscalation, // 权限提升。
        Stealth,             // 隐蔽（旧版目录里的“防御规避”拆出的一半）。
        DefenseImpairment,   // 削弱防御（旧版“防御规避”的另一半）。
        CredentialAccess,    // 凭据访问。
        Discovery,           // 发现。
        LateralMovement,     // 横向移动。
        Collection,          // 收集。
        CommandAndControl,   // 命令与控制。
        Exfiltration,        // 数据外泄。
        Impact,              // 影响。
        Count                // 战术数量，不是真实战术。
    };

    // kTacticCount：战术数量。
    inline constexpr std::size_t kTacticCount = static_cast<std::size_t>(Tactic::Count);

    // Technique：一条技术或子技术。
    struct Technique
    {
        std::string_view id;        // 编号，如 "T1055" 或 "T1055.012"。
        std::string_view name;      // 官方英文名称（UTF-8）；子技术只有自己的名称，不带父技术名。
        std::uint16_t tactics = 0;  // 所属战术位掩码，第 n 位对应 Tactic 的数值 n。
    };

    // RevokedTechnique：已撤销编号与它的现行编号。
    struct RevokedTechnique
    {
        std::string_view id;      // 旧编号。
        std::string_view current; // 现行编号。
    };

    // CatalogVersion：目录版本，如 "20.2"。
    std::string_view CatalogVersion();
    // Techniques：全部现行技术，按编号升序。
    std::span<const Technique> Techniques();
    // RevokedTechniques：规则仍在使用的已撤销编号。
    std::span<const RevokedTechnique> RevokedTechniques();

    // TacticKey：战术转稳定键（如 "defense-impairment"），供 JSON 与界面翻译表使用；越界返回空串。
    std::string_view TacticKey(Tactic value);
    // TacticId：战术转官方编号（如 "TA0112"）；越界返回空串。
    std::string_view TacticId(Tactic value);

    // FindTechnique：按编号查技术。
    // 传入 id：规则里的编号，大小写与首尾空白不限；已撤销的编号自动换成现行编号。
    // 传出：找到的技术；子技术不在目录里时退回父技术；不是技术编号或找不到时返回空指针。
    const Technique* FindTechnique(std::string_view id);

    // ParentTechnique：子技术的父技术；传入的已经是父技术或找不到时返回空指针。
    const Technique* ParentTechnique(const Technique& technique);
}
