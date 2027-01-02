"""从 attack.mitre.org 生成 MITRE ATT&CK Enterprise 技术目录（shared/evidence/AttackCatalogData.cpp）。

用途：行为报告的 ATT&CK 矩阵需要“技术编号 → 名称 → 战术”的对应关系。战术名称和归属会随版本变化
（例如 v19 起 Defense Evasion 拆成 Stealth 与 Defense Impairment），因此从官网现行页面生成，不手写。

调用方式（仓库根目录，只在开发期运行，不进构建）：
    python tools/behavior_analysis_rules/import_attack_catalog.py
传入：无。传出：改写 shared/evidence/AttackCatalogData.cpp，并在控制台打印版本、技术数与已撤销编号数。
规则文件里用到、但现行目录已经撤销的编号，按官网页面的跳转写进“旧编号 → 现行编号”表。
"""

import html
import json
import re
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SITE = "https://attack.mitre.org"
RULES = ROOT / "Ksword5.1/Ksword5.1/profiles/behavior_analysis_api_rules.json"
OUTPUT = ROOT / "shared/evidence/AttackCatalogData.cpp"
# 矩阵列顺序与官网一致；下标就是 C++ 侧 Tactic 枚举值和位掩码的位号。
TACTICS = ["TA0043", "TA0042", "TA0001", "TA0002", "TA0003", "TA0004", "TA0005", "TA0112",
           "TA0006", "TA0007", "TA0008", "TA0009", "TA0011", "TA0010", "TA0040"]


def fetch(path):
    """读取官网一个页面，返回 UTF-8 文本；网络错误直接抛出。"""
    request = urllib.request.Request(SITE + path, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read().decode("utf-8")


def cells(row):
    """取一行表格的单元格纯文本。"""
    found = re.findall(r"<td[^>]*>(.*?)</td>", row, re.S)
    return [html.unescape(re.sub(r"<[^>]+>", "", cell)).strip() for cell in found]


def read_tactic(tactic):
    """读取一个战术页面，逐条产出（技术编号, 名称）；子技术行只写 “.001”，沿用上一条父技术编号。"""
    body = fetch(f"/tactics/{tactic}/")
    table = body[body.index("<table"):body.rindex("</table>")]
    parent = ""
    for row in re.findall(r"<tr[^>]*>(.*?)</tr>", table, re.S):
        values = cells(row)
        if not values:
            continue
        if re.fullmatch(r"T\d{4}", values[0]):
            parent = values[0]
            yield parent, values[1]
            continue
        suffix = next((value for value in values if re.fullmatch(r"\.\d{3}", value)), None)
        if suffix and parent:
            yield parent + suffix, values[values.index(suffix) + 1]


def resolve_revoked(technique):
    """已撤销的编号：跟随官网页面的跳转，返回现行编号。"""
    for _ in range(4):
        body = fetch("/techniques/" + technique.replace(".", "/") + "/")
        target = re.search(r'http-equiv="refresh"[^>]*url=/techniques/(T\d{4})(?:/(\d{3}))?', body)
        if not target:
            return technique
        technique = target.group(1) + ("." + target.group(2) if target.group(2) else "")
    raise RuntimeError("too many redirects: " + technique)


def literal(text):
    """转成 C++ 窄字符串字面量；非 ASCII 字符写成 UTF-8 字节的三位八进制转义，不依赖编译器源码编码。"""
    parts = []
    for character in text:
        if character in '\\"':
            parts.append("\\" + character)
        elif ord(character) < 128:
            parts.append(character)
        else:
            parts.extend(f"\\{byte:03o}" for byte in character.encode("utf-8"))
    return '"' + "".join(parts) + '"'


def main():
    """抓取、核对并写出 C++ 数据文件。"""
    version = re.search(r"ATT&(?:amp;)?CK content v([\d.]+)", fetch("/")).group(1)
    techniques = {}  # 编号 → [名称, 战术位掩码]。
    for bit, tactic in enumerate(TACTICS):
        for technique, name in read_tactic(tactic):
            entry = techniques.setdefault(technique, [name, 0])
            entry[1] |= 1 << bit
    rules = json.loads(RULES.read_text("utf-8"))["sandboxOriginalRules"]["document"]["rules"]
    used = sorted({rule["mitreTechniqueId"] for rule in rules if rule.get("mitreTechniqueId")})
    revoked = {old: resolve_revoked(old) for old in used if old not in techniques}
    missing = [f"{old}->{new}" for old, new in revoked.items() if new not in techniques]
    if missing:
        raise RuntimeError("revoked techniques without a current entry: " + ", ".join(missing))

    lines = [
        '#include "AttackCatalog.h"',
        "",
        "// ============================================================",
        "// AttackCatalogData.cpp",
        "// 作用：MITRE ATT&CK Enterprise 技术目录数据（编号、名称、所属战术）。",
        "// 生成：tools/behavior_analysis_rules/import_attack_catalog.py，不手工修改。",
        "// 每行依次为：技术编号、官方英文名称、战术位掩码（第 n 位对应 Tactic 枚举值 n）。",
        "//",
        "// (c) 2026 The MITRE Corporation. This work is reproduced and distributed with the",
        "// permission of The MITRE Corporation.",
        "// ============================================================",
        "",
        "namespace Ksword::Evidence::Attack",
        "{",
        "    namespace",
        "    {",
        f"        // kTechniques：按编号排序的现行技术，共 {len(techniques)} 条。",
        "        constexpr Technique kTechniques[] = {",
    ]
    family = ""
    for technique in sorted(techniques):
        # 每个百位编号段加一行说明，方便人工查找。
        if technique[:3] != family:
            family = technique[:3]
            lines.append(f"            // {family}xx 编号段。")
        name, mask = techniques[technique]
        lines.append(f"            {{{literal(technique)}, {literal(name)}, 0x{mask:04X}u}},")
    lines += ["        };", "",
              "        // kRevoked：规则文件仍在使用、但目录已撤销的编号 → 现行编号。",
              "        constexpr RevokedTechnique kRevoked[] = {"]
    lines += [f"            {{{literal(old)}, {literal(new)}}}," for old, new in sorted(revoked.items())]
    lines += ["        };", "    }", "",
              "    std::string_view CatalogVersion()", "    {", f"        return {literal(version)};", "    }", "",
              "    std::span<const Technique> Techniques()", "    {", "        return kTechniques;", "    }", "",
              "    std::span<const RevokedTechnique> RevokedTechniques()", "    {", "        return kRevoked;", "    }", "}", ""]
    OUTPUT.write_text("\n".join(lines), "utf-8", newline="\n")
    print(f"ATT&CK v{version}: {len(techniques)} techniques, {len(revoked)} revoked ids -> {OUTPUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
