#!/usr/bin/env python3
"""各读一次已有ETW和内存档，核正式默认规则隔离及原证据身份；不采样、不运行目标。"""
from __future__ import annotations

import json
import subprocess

from release_sources import ROOT, encode


RELEASE = ROOT / "Ksword5.1/x64/Release"  # 唯一正式CLI及资产所在位置。
LOG = ROOT / ".codex-build-logs/behavior-analysis-source-release/readback-first"
MEMORY = ROOT / ".codex-build-logs/behavior-analysis-source-rule-selection-delta/yara-material-first"
SIGMA = ROOT / ".codex-build-logs/behavior-analysis-unified-freeze-20261202/sigma-v3-identity-fix-first"


# 输入断言与具体失败名称；首错保留原双流，不采新样本或扩大原档扫描范围。
def require(condition, message):
    if not condition:
        raise ValueError(message)


# 输入已有JSON路径，返回资料；缺文件直接停止，不用宿主现场补素材。
def read(path):
    return json.loads(path.read_bytes())


# 输入正式CLI参数和可选REPL文本，返回本次原stdout；日志只新建，不覆盖旧结论。
def invoke(name, arguments, request=None):
    command = [str(RELEASE / "KswordCLI.exe"), *arguments]
    result = subprocess.run(command, input=None if request is None else request.encode("utf-8"),
                            capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    with (LOG / (name + ".json")).open("xb") as stream:
        stream.write(encode({"arguments": command, "stdin": request, "exitCode": result.returncode,
                             "stdout": result.stdout.decode("utf-8-sig"),
                             "stderr": result.stderr.decode("utf-8", "replace")}))
    require(result.returncode == 0 and not result.stderr, name + ":cli-exit-or-stderr")
    return result.stdout.decode("utf-8-sig")


# 只核正式发布统计，不把零启用或零命中称为事件/进程无害。
def check_release(summary):
    counts = summary["counts"]
    require(len(summary["manifestSha256"]) == 64, "release-manifest-identity")
    require(counts["converted"] == 2097 and counts["defaultEnabled"] == 6
            and counts["permissionQuarantined"] == 2091 and counts["syntaxUnsupported"] == 13540
            and counts["convertedWithFieldsWithoutReliableSource"] == 232,
            "release-independent-counts")


# 两份输入均来自已保存正式资料；不更改样本、归档、原查询器或测试规则。
def main():
    LOG.mkdir(parents=True, exist_ok=False)
    original = json.loads(read(MEMORY / "cli-included-read.json")["stdout"])["data"]
    inputs = read(MEMORY / "memory-selection-inputs.json")
    selected = inputs["ranges"]["included"]  # 仅原20字节正范围，不重复负范围/GUI旧PASS。
    response = json.loads(invoke("memory", ["analyze", "memory", "read", "--project", inputs["project"],
        "--sample", inputs["sample"], "--ordinal", str(inputs["ordinal"]), "--base", str(selected["base"]),
        "--bytes", str(selected["bytes"]), "--json"]))["data"]
    analysis = response["sourceRuleAnalysis"]
    check_release(analysis["sourceRelease"])
    require(analysis["archive"] == original["sourceRuleAnalysis"]["archive"], "memory-original-archive-identity")
    require(analysis["input"] == original["sourceRuleAnalysis"]["input"], "memory-original-selected-coordinates")
    require(analysis["error"] is None and int(analysis["candidateRules"]) == 2
            and int(analysis["evaluatedRules"]) == 2 and not analysis["matches"], "memory-reviewed-rules-only")
    for field in ("processConclusion", "completeFileConclusion", "executionConclusion"):
        require(analysis[field] == "unknown", "memory-no-harmless-inference:" + field)

    # 精确复用原候选时间/创建者/段号；宿主已有原项目副本，不打开来宾或启动任何服务。
    candidate = read(SIGMA / "formal-sigma-candidate-row.json")
    project = SIGMA / "guest-records/sigma-project"
    sample = candidate["processStartCorrelation"]["etw"]["sampleId"]
    ordinal = candidate["coordinates"]["segmentOrdinal"]
    event_time = candidate["timestamp100ns"]
    request = (f'project open "{project}" read-only\n'
               f'sample status {sample} capture {ordinal} 0 1 etw {candidate["pid"]} '
               '{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}#1 '
               '--api-ordinal 0 --network-ordinal 0 --order source --time-domain filetime-100ns '
               f'--time-from {event_time} --time-to {event_time}\nquit\n')
    stdout = invoke("etw", ["analyze", "session", "--backend", "offline"], request)
    documents = [json.loads(line) for line in stdout.splitlines() if line.lstrip().startswith("{")]
    pages = [item["captureArchive"] for item in documents if "captureArchive" in item]
    require(len(pages) == 1, "etw-one-original-page")
    rows = pages[0]["events"]["rows"]
    require(len(rows) == 1, "etw-one-original-row")
    row = rows[0]
    for field in ("coordinates", "sourceEpoch", "processStartIdentity", "processStartCorrelation", "observedFields"):
        require(row[field] == candidate[field], "etw-original-field:" + field)
    diagnostics = row["ruleDiagnostics"]["sourceRules"]
    check_release(diagnostics["release"])
    pointer = read(RELEASE / "profiles/behavior_analysis_source_rules.json")
    default = read((RELEASE / "profiles" / pointer["manifest"]["file"]).parent / "default.json")
    approved = {rule["ruleId"] for rule in default["rules"] if rule["kind"] == "sigma"}
    expected = {item["ruleId"] for item in candidate["behaviors"]
                if item.get("evidence") == "sigma-event-match" and item["ruleId"] in approved}
    actual = {item["ruleId"] for item in row["behaviors"] if item.get("evidence") == "sigma-event-match"}
    require(len(approved) == 4 and not diagnostics["loadError"]
            and int(diagnostics["trueRules"]) == len(expected) and actual == expected,
            "etw-reviewed-sigma-subset")
    with (LOG / "result.json").open("xb") as stream:
        stream.write(encode({"status": "PASS_SOURCE_RELEASE_EXISTING_READBACK", "targetStarted": False,
                             "memorySample": inputs["sample"], "etwSample": sample,
                             "release": analysis["sourceRelease"]}))
    print(str(LOG / "result.json"))


if __name__ == "__main__":
    main()
