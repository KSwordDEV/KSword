#!/usr/bin/env python3
"""保留KswordSandbox完整原JSON规则，并兼容生成既有六条api.call转换。"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import sys


# 固定已审阅的源解释器；只读取原字节，不执行来源脚本、C# 或安装器。
SOURCE_ID = "ksword-sandbox"
SOURCE_COMMIT = "79525023f5c0373a6d31bbca896db2db9b7be5f4"
ENGINE_PATH = "src/KSword.Sandbox.Core/Rules/RuleEngine.cs"
MODEL_PATH = "src/KSword.Sandbox.Core/Rules/BehaviorRule.cs"
RULE_PATH = "rules/behavior-rules.json"
ENGINE_SHA256 = "5870c34127d77aa25f450aed49e74e4813b00d2c175812d7e43b17391e622753"
MODEL_SHA256 = "244f228fea91f23f0c8e98b38e6b734e81e4a6f693b5f1eb2725d1a3bc37ca00"
MAX_BYTES = 4 * 1024 * 1024  # 源 JSON 超过 1 MiB，不能错误沿用目标 profile 的大小限制。
SCOPE = "api.call/ksword-api-call-v1"

# 这四个源字段确有明确输入契约；details 的完整性由生产投影器保留为 Unknown。
FIELDS = {key: f"sandbox.{key}" for key in ("api", "operation", "operationName", "details")}
METADATA = {"id", "title", "titleZh", "severity", "confidence", "summary", "summaryZh",
            "mitreTechniqueId", "mitreTechniqueName", "tags", "evidenceFields", "eventTypes",
            "includeNonBehaviorEvidence"}
OPERATORS = {"dataEquals", "allDataEquals", "dataContains", "allDataContains",
             "dataContainsAll", "excludeDataEquals", "excludeDataContains"}


def unique_object(pairs: list[tuple[str, object]]) -> dict:
    """JSON 钩子：拒绝重复或大小写碰撞的键，防止静默覆盖条件。"""
    output = {}  # 当前 JSON 对象的完整原键值。
    folded = set()  # C# 属性名不区分大小写，转换器拒绝歧义。
    for key, value in pairs:
        if key.casefold() in folded:
            raise ValueError(f"duplicate-json-key:{key}")
        folded.add(key.casefold())
        output[key] = value
    return output


def digest(value: bytes) -> str:
    """对实际参与解析的原字节计算稳定来源身份。"""
    return hashlib.sha256(value).hexdigest()


def read(path: Path) -> bytes:
    """有界读取本地数据文件，不联网或调用来源工程。"""
    with path.open("rb") as stream:
        value = stream.read(MAX_BYTES + 1)  # 多读一字节用于判超限。
    if len(value) > MAX_BYTES:
        raise ValueError("source-too-large")
    return value


def document(value: bytes) -> dict:
    """解析严格 UTF-8 JSON，拒绝重复键和非有限数值。"""
    def invalid_number(token: str) -> None:
        raise ValueError(f"invalid-json-number:{token}")

    result = json.loads(value.decode("utf-8-sig"), object_pairs_hook=unique_object,
                        parse_constant=invalid_number)
    if not isinstance(result, dict):
        raise ValueError("invalid-json-root")
    return result


def joined(parts: list[str], operator: str) -> str:
    """构造平衡表达式，保留源组内 OR/AND，避免左结合长链超过生产深度。"""
    if not parts:
        return "true"
    if len(parts) == 1:
        return parts[0]
    middle = len(parts) // 2  # 分半维持对数级括号深度。
    return f"({joined(parts[:middle], operator)} {operator} {joined(parts[middle:], operator)})"


def truth(values: list[bool | None], all_of: bool) -> bool | None:
    """转换域检查采用三值逻辑，Unknown 不充当 false，也不作为肯定命中。"""
    decisive = False if all_of else True  # AND 的假值、OR 的真值可确定结果。
    if decisive in values:
        return decisive
    return None if None in values else not decisive


def compile_rule(rule: dict, names: list[str]) -> tuple[str, list[str]]:
    """转换全部声明条件；返回生产谓词及拒绝原因，不删掉不支持字段或排除。"""
    reasons = []  # 一个规则可同时缺少多个条件能力。
    groups = []  # 同一源规则各条件组之间为 AND。
    active = []  # 有界域检查所需的原条件，不执行来源语言。
    for key, value in rule.items():
        if key in METADATA:
            continue
        if key not in OPERATORS:
            reasons.append(f"unsupported-condition:{key}")
            continue
        if not isinstance(value, dict):
            reasons.append(f"invalid-condition:{key}")
            continue
        parts = []  # 当前字典中的全部字段条件。
        for field, patterns in value.items():
            if field not in FIELDS:
                reasons.append(f"unmapped-source-field:{key}/{field}")
                continue
            if not isinstance(patterns, list) or not 0 < len(patterns) <= 128 or any(
                    not isinstance(text, str) or not text or not text.isascii() or len(text) > 128
                    for text in patterns):
                reasons.append(f"unsupported-pattern:{key}/{field}")
                continue
            function = "Text.Equals" if "Equals" in key else "Text.Contains"
            tests = [f"{function}({FIELDS[field]}, {json.dumps(text.lower())})" for text in patterns]
            parts.append(joined(tests, "&&" if key == "dataContainsAll" else "||"))
        if parts:
            group = joined(parts, "&&" if key.startswith("all") or key == "dataContainsAll" else "||")
            groups.append(f"!({group})" if key.startswith("exclude") else group)
            active.append((key, value))
    if reasons:
        return "", reasons

    # 至少一个当前规范 API 能完整得到 True；只有 details 的未知模板不登记为已接入。
    definite = False  # 当前投影实际可触发，而非源码存在即可计数。
    for name in names:
        outcomes = []  # 保留不同条件组的完整 AND 关系。
        for key, fields in active:
            field_values = []  # 字典各键按原 any/all 关系求值。
            for field, patterns in fields.items():
                if field == "details":
                    field_values.append(None)
                    continue
                matches = [name.lower() == text.lower() if "Equals" in key else
                           text.lower() in name.lower() for text in patterns]
                field_values.append(truth(matches, key == "dataContainsAll"))
            result = truth(field_values, key.startswith("all") or key == "dataContainsAll")
            outcomes.append(not result if key.startswith("exclude") and result is not None else result)
        if truth(outcomes, True) is True:
            definite = True
            break
    if not definite:
        return "", ["no-definite-match-in-current-api-domain"]
    expression = joined(["sandbox.eligible", 'sandbox.source == "ksword-api-call-v1"',
                         'sandbox.eventType == "api.call"'] + groups, "&&")
    if len(expression.encode("utf-8")) > 8192:
        return "", ["target-expression-budget"]
    return expression, []


def convert(source: Path, repository: Path, base: dict) -> tuple[dict, dict]:
    """构造完整支持目录及合并正式自有预置的 profile；来源事件其它分支逐项保留。"""
    raw = read(source / RULE_PATH)  # 来源规则的固定实际字节。
    if digest(read(source / ENGINE_PATH)) != ENGINE_SHA256 or digest(read(source / MODEL_PATH)) != MODEL_SHA256:
        raise ValueError("source-interpreter-not-reviewed")
    origin = document(raw)
    rules = origin.get("rules")  # 保留源顺序和唯一 ID，不按标题去重。
    version = origin.get("version")
    if not isinstance(rules, list) or len(rules) > 4096 or not isinstance(version, str) or not version:
        raise ValueError("invalid-source-rules")
    names = re.findall(r'\{L"([A-Za-z_][A-Za-z_0-9]*)", "[a-z-]+", C::',
                       read(repository / "shared/evidence/ApiMonitorClue.h").decode("utf-8"))
    entries = []  # 每条源规则都有状态，包括系统 ETW 和预聚合规则。
    imported = []  # 新增的独立全命中表，不改自有规则顺序或条件。
    ids = set()
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict) or not isinstance(rule.get("id"), str):
            raise ValueError(f"invalid-rule:{index}")
        rule_id = rule["id"]
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,96}", rule_id) or rule_id in ids:
            raise ValueError("invalid-or-duplicate-rule-id")
        ids.add(rule_id)
        events = rule.get("eventTypes", [])
        if not isinstance(events, list) or any(not isinstance(event, str) for event in events):
            raise ValueError("invalid-event-types")
        accepts_api = not events or any(event.lower() == "api.call" or
                                       (event.endswith("*") and len(event) > 1 and
                                        "api.call".startswith(event[:-1].lower())) for event in events)
        predicate, reasons = compile_rule(rule, names) if accepts_api else ("", ["no-supported-event-source"])
        unsupported = list(events) if reasons else [event for event in events if event.lower() != "api.call"]
        entry = {"sourceRuleId": rule_id, "jsonPointer": f"/rules/{index}",
                 "status": "unsupported" if reasons else "api-branch-converted", "reasons": reasons,
                 "sourceEventTypes": events, "unsupportedEventTypes": unsupported,
                 "conditionKeys": [key for key in rule if key not in METADATA],
                 "conditions": {key: value for key, value in rule.items() if key not in METADATA},
                 "validated": False, "releasable": False}
        entries.append(entry)
        if reasons:
            continue
        if not isinstance(rule.get("summary"), str) or not isinstance(rule.get("summaryZh"), str):
            raise ValueError("missing-bilingual-source-summary")
        imported.append({"ruleId": f"ksword.sandbox.{rule_id}.api-call.v1", "predicate": predicate,
                          "summary": f"Sandbox rule {rule_id} matched the current API call.",
                          "summaryZh": f"沙箱规则 {rule_id} 命中当前 API 调用。",
                         "source": {"id": SOURCE_ID, "version": version, "ruleId": rule_id,
                                    "fileSha256": digest(raw), "scope": SCOPE,
                                    "jsonPointer": entry["jsonPointer"], "eventTypes": events,
                                    "unsupportedEventTypes": unsupported,
                                    "summary": rule["summary"], "summaryZh": rule["summaryZh"],
                                    "originalRule": rule}})
    if len(imported) > 128:
        raise ValueError("target-rule-count-budget")
    profile = dict(base)  # 显式生成新文件，主程序仍读取唯一正式 profile。
    profile["presetSet"] = "ksword.api.behavior-presets.v4"
    profile["sandboxRules"] = imported
    # 保留完整来源文档，条件/顺序/类型不翻译；运行时由原JSON引擎准备每条原规则。
    license_files = []  # 仅记录本地真实许可文本，不把仓库可读等同于授予许可。
    for name in ("LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING", "COPYING.txt"):
        path = source / name
        if path.is_file():
            license_raw = read(path)
            license_files.append({"path": name, "fileSha256": digest(license_raw),
                                  "text": license_raw.decode("utf-8-sig")})
    profile["sandboxOriginalRules"] = {
        "sourceId": SOURCE_ID, "version": version, "fileSha256": digest(raw),
        "baselineCommit": SOURCE_COMMIT, "rulePath": RULE_PATH,
        "license": {"status": "source-text-preserved" if license_files else "not-found-in-local-source",
                    "files": license_files},
        "document": origin,
    }
    # 再导入时仅保留仍属于当前源规则的双语显示覆盖，不写回来源文档或条件。
    previous_original = base.get("sandboxOriginalRules", {})  # 原 profile 的来源容器。
    previous_display = (previous_original.get("displayText", {})
                        if isinstance(previous_original, dict) else {})  # 已有显示覆盖。
    display_fields = ("title", "titleZh", "summary", "summaryZh")  # 显示覆盖的四个固定字段。
    if isinstance(previous_display, dict):
        display_text = {  # 仅保留合法原 ID 及四个非空字符串，移除失效或畸形覆盖。
            rule_id: {field: value[field] for field in display_fields}
            for rule_id, value in previous_display.items()
            if rule_id in ids and isinstance(value, dict)
            and all(isinstance(value.get(field), str) and value[field].strip()
                    for field in display_fields)
        }
        if display_text:
            profile["sandboxOriginalRules"]["displayText"] = display_text
    catalog = {"sourceId": SOURCE_ID, "sourceVersion": version, "sourceFileSha256": digest(raw),
               "baselineCommit": SOURCE_COMMIT, "scope": SCOPE, "matchMode": "all-known-true",
               "normalization": "business-Strong-return-only; no external metadata or process-name attribution",
               "systemEtwRules": "unsupported-agent-lifecycle-is-not-equivalent", "license": "pending",
               "convertedApiBranches": len(imported), "unsupportedRules": len(entries) - len(imported),
               "rules": entries}
    return catalog, profile


def main() -> int:
    """显式产品生成入口；替换正式profile须指定开关，目录报告仅在显式指定输出时生成。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-directory", type=Path, required=True)
    parser.add_argument("--output-catalog", type=Path)
    parser.add_argument("--output-profile", type=Path, required=True)
    parser.add_argument("--replace-profile", action="store_true")
    args = parser.parse_args()
    repository = Path(__file__).resolve().parents[2]  # 当前产品仓库，不使用机器专有路径。
    try:
        if args.output_catalog and (args.output_catalog.resolve() == args.output_profile.resolve() or
                                    args.output_catalog.exists()):
            raise ValueError("catalog-output-must-be-distinct-new-file")
        if args.output_profile.exists() and not args.replace_profile:
            raise ValueError("existing-profile-requires-replace-profile")
        base = document(read(repository / "Ksword5.1/Ksword5.1/profiles/behavior_analysis_api_rules.json"))
        catalog, profile = convert(args.source_directory.resolve(), repository, base)
        generated = [(args.output_profile, profile)]
        if args.output_catalog:
            generated.append((args.output_catalog, catalog))
        for path, value in generated:
            text = json.dumps(value, ensure_ascii=False, indent=2) + "\n"
            if len(text.encode("utf-8")) > MAX_BYTES:
                raise ValueError("generated-document-too-large")
            path.parent.mkdir(parents=True, exist_ok=True)
            mode = "w" if path == args.output_profile and args.replace_profile else "x"
            with path.open(mode, encoding="utf-8", newline="\n") as stream:
                stream.write(text)
        print(json.dumps({"convertedApiBranches": len(profile["sandboxRules"]),
                          "originalRules": len(profile["sandboxOriginalRules"]["document"]["rules"])}))
        return 0
    except (OSError, ValueError, TypeError, KeyError) as error:
        print(f"sandbox-rule-import:{error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
