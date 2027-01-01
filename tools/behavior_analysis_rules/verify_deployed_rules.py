"""核对规则源、出厂副本、CLI 实际装载结果及错误诊断。仅读取正式配置。"""

import argparse
import copy
import hashlib
import json
import subprocess
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
PROJECT = ROOT / "Ksword5.1/Ksword5.1"
SOURCE = PROJECT / "profiles/behavior_analysis_api_rules.json"
RELEASE = PROJECT.parent / "x64/Release"
CLI = RELEASE / "KswordCLI.exe"


def check(condition, explanation):
    if not condition:
        raise ValueError(explanation)


def check_ids(data):
    """四个列表共享 ID 空间，仓库和新发布的文件不能依赖兼容分支。"""
    seen = set()
    for rows in (data["profiles"]["grouped"], data["profiles"]["by-category"],
                 data["behaviorRules"], data.get("sandboxRules", [])):
        if isinstance(rows, dict):  # CLI 目录在 rules 旁还列出了表达式字段。
            rows = rows["rules"]
        for row in rows:
            key = row["ruleId"]
            check(key and key not in seen, f"Missing or duplicated rule ID: {key!r}")
            seen.add(key)
    return len(seen)


def catalog(path, error=None, legacy=False):
    """调用实际 CLI，检查退出码、原字节摘要与兼容标志，不接受静默回退。"""
    result = subprocess.run([str(CLI), "analyze", "api-rule-catalog", "--rules", str(path), "--json"],
                            capture_output=True, timeout=120, check=False)
    check(result.returncode == (4 if error else 0),
          f"Catalog exit {result.returncode} for {path.name}: {result.stderr[:200]!r}")
    # CLI 可在输出外围附加命令元数据，按 JSON 字段检查。
    def find_catalog(node):
        if isinstance(node, dict):
            if "configError" in node or "legacyDuplicateIdsRemoved" in node:
                return node
            for child in node.values():
                found = find_catalog(child)
                if found is not None:
                    return found
        return None

    obj = find_catalog(json.loads(result.stdout))
    check(obj is not None, f"Missing catalog for {path.name}")
    if error:
        check(obj.get("configError") == error, f"Expected {error}, received {obj.get('configError')}")
        return
    check(obj.get("sourceSha256") == hashlib.sha256(path.read_bytes()).hexdigest(), "Wrong profile hash")
    check(obj.get("legacyDuplicateIdsRemoved") is legacy, "Wrong compatibility state")
    expected = json.loads(path.read_bytes())
    for name in ("grouped", "by-category"):
        ids = list(dict.fromkeys(row["ruleId"] for row in expected["profiles"][name]))
        actual = [row["ruleId"] for row in obj["profiles"][name]["rules"]]
        check(actual == ids, f"Unexpected classification order: {name}")
    check_ids(obj)


def check_drafts():
    """只在固定中间目录创建本次专用草稿。若文件已存在则保留并报错。"""
    path = PROJECT / "x64/Release/behavior-report-check.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    grouped = {"ruleId": "test.first", "predicate": 'api.family == "file-open"', "summary": "Test"}
    category = dict(grouped, ruleId="test.second")
    for patch, reason in (({"ruleId": "test.first"}, "duplicate-ruleId/test.first"),
                          ({"ruleId": "bad id"}, "ruleId"),
                          ({"predicate": ""}, "predicate/test.second"),
                          ({"summary": 42}, "summary/test.second"),
                          ({"summaryZh": ""}, "summaryZh/test.second")):
        draft = {"schemaVersion": 1, "presetSet": "test.v1", "expressionProfile": "predicate-expr-v3",
                 "profiles": {"grouped": [grouped], "by-category": [dict(category, **patch)]},
                 "behaviorRules": []}
        stream = path.open("xb")
        try:
            with stream:
                stream.write(json.dumps(draft).encode())
            catalog(path, "rules-profile-invalid-entry/by-category/1/" + reason)
        finally:
            path.unlink()


def check_legacy(path, deployed):
    """可选：用 e0404fa9 原始发行文件核对 LF、CRLF 和三条同谓词重复分类。"""
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    header = (ROOT / "KswordCLI/BehaviorAnalysis/Rules/BehaviorPresets.h").read_text(encoding="utf-8")
    for variant in (raw, raw.replace(b"\n", b"\r\n")):
        check('"' + hashlib.sha256(variant).hexdigest() + '"' in header, "Unrecognized fixture")
    data = json.loads(raw)
    original = copy.deepcopy(data)
    count = 0
    for rows in data["profiles"].values():
        seen = {}
        for row in rows:
            previous = seen.setdefault(row["ruleId"], row)
            if previous is not row:
                check(row["predicate"] == previous["predicate"], "Conflicting historical predicates")
                count += 1
        rows[:] = seen.values()
    check(count == 3, "Unexpected historical duplicate count")
    check_ids(data)
    try:
        check_ids(original)
    except ValueError:
        pass
    else:
        raise ValueError("The historical fixture should fail strict validation")
    if deployed:
        catalog(path, legacy=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deployed", action="store_true", help="还检查全新 Release 构建和 CLI")
    parser.add_argument("--legacy", type=Path, help="旧版出厂文件的只读路径")
    args = parser.parse_args()
    raw = SOURCE.read_bytes()
    print(f"Source OK: {check_ids(json.loads(raw))} unique IDs")
    if args.legacy:
        check_legacy(args.legacy.resolve(), args.deployed)
        print("Historical profile OK")
    if args.deployed:
        for name in (SOURCE.name, SOURCE.stem + ".default.json"):
            path = RELEASE / "profiles" / name
            check(path.read_bytes() == raw, f"Deployment mismatch: {name}")
            catalog(path)
        check_drafts()
        print("Deployed catalogs and rejection diagnostics OK")


if __name__ == "__main__":
    main()
