#!/usr/bin/env python3
"""正式包契约、受审许可缺失及独立四Sigma差额；不转换、不生成正式包。"""
from __future__ import annotations

import argparse
import copy
import json
from pathlib import Path
import subprocess

import release_sources as release
from source_notices import reviewed_source


RELEASE = release.ROOT / "Ksword5.1/x64/Release"  # 只复用正式二进制，不复制运行时。
OUTPUT = RELEASE / "BehaviorAnalysisSourceReleaseValidation/contract-first"
REVIEWED_OUTPUT = RELEASE / "BehaviorAnalysisSourceReleaseValidation/reviewed-license-missing-first"  # 独立差额输出。
REVIEWED_RECOVERY_OUTPUT = RELEASE / "BehaviorAnalysisSourceReleaseValidation/reviewed-license-missing-long-path-fix-first"  # 保留首FAIL，独立恢复。
SIGMA_OUTPUT = RELEASE / "BehaviorAnalysisSourceReleaseValidation/sigma-reviewed-first"  # 新Sigma差额，不复用已验目录。
CREATED = {}  # 本轮独占新建文件及其最后字节SHA，用于成功后的精确清理。


# 输入断言与名称，失败保留本次固定测试资料；不删除历史结果或重试其它矩阵。
def require(condition, message):
    if not condition:
        raise ValueError(message)


# 输入本次新测试目录内的相对路径及原字节，只新建文件，不覆盖历史/生产资料。
def save(root, relative, raw):
    path = root / relative  # 由本工具构造的测试文件名。
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(raw)
    CREATED[path] = release.sha(raw)
    return path


# 输入正式包根，收集清单真正可分发的文件，隔离摘要不产生file访问。
def assets_for(profiles, descriptor):
    manifest_path = profiles / descriptor["manifest"]["file"]
    raw = manifest_path.read_bytes()  # 真实已发布manifest，不重新调用prepare或转换器。
    require(release.sha(raw) == descriptor["manifest"]["sha256"], "production-manifest-sha")
    manifest = json.loads(raw)
    files = {"manifest.json": raw, "default.json": (manifest_path.parent / "default.json").read_bytes()}
    files["permission-review.json"] = (manifest_path.parent / "permission-review.json").read_bytes()

    # 递归只收本地notice引用；默认正文/原上游licenseFile由各自明确路径处理。
    def visit(value):
        if isinstance(value, dict):
            if "file" in value and value["file"].startswith("licenses/sha256/"):
                relative = value["file"]
                data = (manifest_path.parent / relative).read_bytes()
                require(release.sha(data) == value["sha256"], "production-notice-sha")
                files[relative] = data
            for member in value.values():
                visit(member)
        elif isinstance(value, list):
            for member in value:
                visit(member)

    visit(manifest)
    return manifest, files


# 输入本次变体manifest/资产与可选缺失路径，返回隔离的描述符；不改正式目录。
def variant(root, name, manifest, files, missing=None, bad_sha=False):
    raw = release.encode(manifest)
    checksum = release.sha(raw)
    relative = "behavior_analysis_source_release/" + checksum
    for filename, data in files.items():
        if filename != missing:
            save(root / name, relative + "/" + filename, raw if filename == "manifest.json" else data)
    pointer = {"schemaVersion": 1, "profile": "ksword-source-release-v1",
               "manifest": {"file": relative + "/manifest.json", "sha256": checksum}}
    if bad_sha:
        # 同路径同格式但原字节改变，必须在读取任何库存之前拒绝。
        target = root / name / relative / "manifest.json"
        target.write_bytes(raw + b" ")
        CREATED[target] = release.sha(raw + b" ")
    return save(root / name, "behavior_analysis_source_rules.json", release.encode(pointer))


# 输入正式入口、待核入口和预期错误片段；执行唯一新Offline入口并保存原双流。
def probe(root, name, production, candidate, expected=None, exact_error=False, sigma_only=False):
    mode = "--sigma-source-release-only" if sigma_only else "--source-release-only"  # 显式选择独立引擎差额。
    arguments = [str(RELEASE / "BehaviorAnalysisOfflineDeltaFull.exe"), mode,
                 str(production), str(candidate)]
    result = subprocess.run(arguments, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    save(root, name + ".stdout.txt", result.stdout)
    save(root, name + ".stderr.txt", result.stderr)
    # 全部新探针先保存真实退出码，JSON解析或断言失败也不丢首错。
    save(root, name + ".exit.json", release.encode({
        "arguments": arguments, "workingDirectory": str(Path.cwd()),
        "exitCode": result.returncode, "expectedError": expected
    }))
    document = json.loads(result.stdout.decode("utf-8-sig"))  # 生产probe只有一份JSON结果。
    require(not result.stderr, name + ":stderr")
    if expected is None:
        require(result.returncode == 0 and not document["error"], name + ":load")
        counts = document["release"]["counts"]
        require(document["ruleCount"] == 6 and document["reused"] and document["reviewedEngineChecked"], name + ":default-and-cache")
        require(counts["converted"] == 2097 and counts["defaultEnabled"] == 6
                and counts["permissionQuarantined"] == 2091
                and counts["convertedWithFieldsWithoutReliableSource"] == 232, name + ":partition")
    else:
        require(result.returncode == 4 and expected in document["error"], name + ":specific-rejection")
        if exact_error:
            require(document["error"] == expected, name + ":exact-missing-reviewed-material")
        require(not document["reviewedEngineChecked"], name + ":no-engine-rerun")
        require(document["ruleCount"] == 0 and not document["reused"], name + ":no-old-success")
    return {"name": name, "exitCode": result.returncode, "result": document}


# 输入正式包的默认IR、受审清单和manifest，返回逐规则绑定的必需全文用例。
# 只消费现有full判定，不从许可名称、全局引用顺序或原规则片段推导新义务。
def reviewed_license_cases(manifest, files):
    review_ref = manifest["permissionReview"]  # 正式包引用的唯一受审判定副本。
    require(review_ref["file"] == "permission-review.json"
            and release.sha(files["permission-review.json"]) == review_ref["sha256"]
            and len(files["permission-review.json"]) == review_ref["byteLength"], "reviewed-license-review-reference")
    review = json.loads(files["permission-review.json"])  # 原受审记录，不重新研究来源许可。
    default = json.loads(files["default.json"])  # 实际默认规则决定本次用例集合。
    require(manifest["defaultProfile"]["file"] == "default.json"
            and release.sha(files["default.json"]) == manifest["defaultProfile"]["sha256"], "reviewed-license-default-sha")
    require(all(manifest["inputs"][key] == value for key, value in review["inputs"].items()),
            "reviewed-license-review-inputs")
    require(len(default["rules"]) == 6, "reviewed-license-default-count")
    cases = []  # 每项保留规则、受审决定、许可名及实际全文引用，物理路径稍后去重。
    identities = set()  # 每条默认规则必须具有不同的真实来源身份。
    for rule in default["rules"]:
        source = release.public_identity(rule["source"])  # 与manifest使用同一种公开来源身份。
        key = release.identity(source)  # 关联包含来源版本和上游路径，不能只借规则名。
        require(key not in identities, "reviewed-license-duplicate-default")
        identities.add(key)
        entries = [row for row in manifest["rules"] if row.get("defaultEnabled")
                   and row["source"] == source and row.get("ruleId") == rule["ruleId"]]
        notices = [row for row in manifest["notices"] if row["source"] == source]
        require(len(entries) == len(notices) == 1, "reviewed-license-rule-notice-binding:" + rule["ruleId"])
        entry, notice = entries[0], notices[0]  # 本条默认规则唯一的库存行及notice行。
        decisions = [row for row in review["decisions"] if row["ruleId"] == source["ruleId"]
                     and row["reviewId"] == entry["permissionReviewId"]]
        require(len(decisions) == 1, "reviewed-license-decision-binding:" + rule["ruleId"])
        decision = decisions[0]  # 只有本条已获准决定中的full材料可作为删除对象。
        sigma = source["id"] == "sigma"
        require(all(row["permissionStatus"] == "redistributable-with-notice"
                    for row in (entry, notice, decision))
                and all(source.get(key) == value for key, value in reviewed_source(review, decision).items())
                and (sigma or source["ruleSha256"] == decision["ruleSha256"])
                and source["url" if sigma else "source_url"] == decision["sourceUrl"]
                and source["author"] == decision["author"]
                and release.sha(release.encode(rule)) == decision["irSha256"],
                "reviewed-license-exact-rule-binding:" + rule["ruleId"])
        full = [item["sha256"] for item in decision["materials"] if item["distribution"] == "full"]
        expected = set(full) | {decision["upstreamRule"]["sha256"]}  # 原规则片段保留，但不当作许可全文。
        require(full and len(full) == len(set(full))
                and {item["sha256"] for item in notice["reviewMaterials"]} == expected,
                "reviewed-license-required-material-set:" + rule["ruleId"])
        for checksum in full:
            references = [item for item in notice["reviewMaterials"] if item["sha256"] == checksum]
            require(len(references) == 1, "reviewed-license-material-binding:" + rule["ruleId"])
            reference = references[0]  # 从本规则实际manifest关联取file，禁止全局首项回退。
            relative = "licenses/sha256/" + checksum + ".txt"
            require(reference["file"] == relative and relative in files
                    and release.sha(files[relative]) == checksum
                    and len(files[relative]) == reference["byteLength"], "reviewed-license-full-material:" + relative)
            cases.append({"ruleId": rule["ruleId"], "source": source,
                          "permissionReviewId": decision["reviewId"], "license": decision["license"],
                          "material": reference})
    enabled = {release.identity(row["source"]) for row in manifest["rules"] if row.get("defaultEnabled")}
    require(identities == enabled, "reviewed-license-default-manifest-set")
    return cases


# 输入本轮包目录、正式原字节和唯一允许缺失的路径；核对其余所有材料，返回无。
def verify_reviewed_fixture(directory, files, missing=None):
    require(missing is None or missing in files, "reviewed-license-unknown-missing-file")
    for relative, raw in files.items():
        path = directory / relative  # 仅指向本轮独占夹具，不操作正式profiles。
        if relative == missing:
            require(not path.exists() and not path.is_symlink(), "reviewed-license-not-absent:" + relative)
        else:
            require(not path.is_symlink() and path.read_bytes() == raw,
                    "reviewed-license-other-asset-changed:" + relative)


# 输入本轮输出、正式descriptor/manifest及原资产，返回按实际缺失文件去重的探针结果。
# 共用一份夹具；每次只省略当前全文，探针无论成功失败均先恢复该文件，失败保留证据。
def reviewed_license_checks(output, production, descriptor, original_pointer, manifest, files,
                            long_path_recovery=False, sigma_only=False):
    cases = reviewed_license_cases(manifest, files)  # 实际默认规则的真实受审全文关联。
    if sigma_only:
        cases = [case for case in cases if case["source"]["id"] == "sigma"]  # 本次不删YARA全文。
        require(len({case["ruleId"] for case in cases}) == 4, "sigma-four-material-bindings")
    groups = {}  # 同一物理全文可服务多个规则，复用一次缺失结果，不伪造独立生产分支。
    for case in cases:
        groups.setdefault(case["material"]["file"], []).append(case)
    if sigma_only:
        # 四份原YAML加共用根LICENSE/DRL各一次，不把共享材料伪装成四次独立条件。
        require(len(cases) == 12 and len(groups) == 6, "sigma-six-required-materials")
    relative = Path(descriptor["manifest"]["file"])  # 原descriptor指向的内容寻址包相对路径。
    require(len(relative.parts) == 3 and relative.parts[0] == "behavior_analysis_source_release"
            and relative.parts[1] == descriptor["manifest"]["sha256"]
            and relative.name == "manifest.json" and release.sha(files["manifest.json"]) == relative.parts[1],
            "reviewed-license-package-reference")
    fixture = output / "reviewed-license-fixture"  # 新固定目录内唯一共用的profiles夹具。
    directory = fixture / relative.parent  # 所有材料副本的根，不重写manifest或默认IR。
    if long_path_recovery:
        # 恢复必须覆盖原316字符材料路径所触及的实际限制，不可因目录缩短而冒通过。
        require(all(len(str(directory / name).encode("utf-16-le")) // 2 >= 260 for name in groups),
                "reviewed-license-recovery-must-exceed-max-path")
    for filename, raw in files.items():
        save(directory, filename, raw)
    candidate = save(fixture, "behavior_analysis_source_rules.json", original_pointer)
    results = []  # 每项对应一次真实探针；共享文件的全部规则关联随项保存。
    for index, (missing, bindings) in enumerate(groups.items(), 1):
        name = ("missing-sigma-material-" if sigma_only else "missing-reviewed-license-") + str(index)  # 稳定日志名。
        target = directory / missing  # 本次唯一省略的许可全文副本。
        verify_reviewed_fixture(directory, files)
        require(candidate.read_bytes() == original_pointer and target in CREATED
                and CREATED[target] == release.sha(files[missing]), name + ":fixture-ownership")
        evidence = {"bindings": bindings, "missingFile": missing,
                    "sharedPhysicalCondition": len(bindings) > 1,
                    "manifestSha256": descriptor["manifest"]["sha256"],
                    "descriptorPath": str(candidate), "manifestPath": str(directory / "manifest.json"),
                    "materialPath": str(target),
                    "materialPathUtf16LengthWithoutNul": len(str(target).encode("utf-16-le")) // 2,
                    "expectedError": "source-rules-load:row=0:release-file-unavailable:" + target.name}
        save(output, name + ".input.json", release.encode(evidence))
        target.unlink()  # 所有材料已核原字节后，才删除这一份独占测试副本。
        failure = None  # 保留本用例首错；恢复失败只能作为附注，不能替换原始拒绝异常。
        try:
            verify_reviewed_fixture(directory, files, missing)
            result = probe(output, name, production, candidate, evidence["expectedError"],
                           exact_error=True, sigma_only=sigma_only)
            results.append({**result, **evidence})
        except BaseException as error:
            failure = error
            raise
        finally:
            # 使用xb恢复原字节，若出现他人替换则拒绝覆盖，夹具留给原作者收口。
            try:
                save(directory, missing, files[missing])
                verify_reviewed_fixture(directory, files)
                require(candidate.read_bytes() == original_pointer, name + ":fixture-pointer-changed")
            except BaseException as recovery_error:
                if failure is None:
                    raise
                failure.add_note("reviewed-license-fixture-recovery-failed:" + repr(recovery_error))
    require(production.read_bytes() == original_pointer, "production-pointer-unchanged")
    return results


# 输入正式包及新Sigma探针结果，逐条对照唯一受审记录和冻结IR；返回无，不生成授权配置。
def check_sigma_metadata(manifest, files, document):
    review = json.loads(files["permission-review.json"])  # 正式包实际携带的受审源清单副本。
    require(review["schemaVersion"] == 2, "sigma-per-source-review-required")
    frozen, _ = release.read_json(release.PROFILE, release.FROZEN_SHA)  # 只读原输入，不重转或重发布。
    originals = {release.identity(rule["source"]): rule for rule in frozen["rules"]}  # 精确来源四元身份。
    approved = {(*[reviewed_source(review, row)[key] for key in ("id", "version", "path")], row["ruleId"]): row
                for row in review["decisions"] if row["permissionStatus"] == "redistributable-with-notice"}  # 唯一授权集合。
    default = json.loads(files["default.json"])["rules"]  # 包内原对象，尚未附加运行时署名。
    require(len(approved) == len(default) == 6
            and {release.identity(rule["source"]) for rule in default} == set(approved), "sigma-six-exact-defaults")
    sigma = {}  # 四条Sigma的冻结原对象，供原元数据和运行时署名比较。
    for rule in default:
        identity = release.identity(rule["source"])  # 不用单独ruleId借其它路径或版本批准。
        decision = approved[identity]  # 本条唯一许可决定。
        require(rule == originals[identity] and release.sha(release.encode(rule)) == decision["irSha256"],
                "sigma-unchanged-default-ir:" + rule["ruleId"])
        if rule["kind"] == "sigma":
            sigma[rule["ruleId"]] = rule
    require(len(sigma) == 4 and sum(rule["kind"] == "yara-bytes" for rule in default) == 2, "sigma-four-plus-two")
    metadata = document["sigmaRules"]  # 生产加载后实际保留的source、AST、字段及显示文本。
    require(len(metadata) == 4 and {row["ruleId"] for row in metadata} == set(sigma), "sigma-metadata-set")
    for row in metadata:
        original = sigma[row["ruleId"]]  # 同一冻结规则；不从变体或当前宿主补字段。
        for field in ("source", "ast", "fields"):
            require(row[field] == original[field], "sigma-original-" + field + ":" + row["ruleId"])
        for field in ("title", "titleZh", "summary", "summaryZh"):
            require(row[field] == original[field] + " [" + original["source"]["author"] + "]",
                    "sigma-attribution-" + field + ":" + row["ruleId"])
    checks = document["sigmaChecks"]  # 仅Sigma纯值求值；YARA引擎不进入此独立入口。
    for rule_id, original in sigma.items():
        rows = [row for row in checks if row["ruleId"] == rule_id]  # 本条规则全部新场景。
        require({row["name"] for row in rows} >= {"positive", "negative", "budget", "missing-command-line",
                "truncated-command-line", "ineligible", "api-request", "wrong-source",
                "missing-correlation-evidence", "correlated-positive", "unknown-eligibility"}, "sigma-required-checks:" + rule_id)
        for row in rows:
            require(row["source"] == original["source"]
                    and row["title"] == original["title"] + " [" + original["source"]["author"] + "]"
                    and row["titleZh"] == original["titleZh"] + " [" + original["source"]["author"] + "]",
                    "sigma-result-original-source-and-author:" + rule_id)
    counts = manifest["counts"]  # 原发布清单的独立统计，不用检查数冒充覆盖率。
    require(counts["syntaxUnsupported"] == 13540 and counts["inventoryTotal"] == 15637,
            "sigma-original-inventory-counts")


# 输入新独占输出及现有正式包，返回仅新增Sigma检查；失败留首错，不恢复旧测试矩阵。
def sigma_release_checks(output, production, descriptor, original_pointer, manifest, files):
    valid = probe(output, "sigma-valid", production, production, sigma_only=True)  # 一次成功加载/缓存/条件组。
    check_sigma_metadata(manifest, files, valid["result"])
    results = [valid]  # 每项保持原双流及真实退出码。
    results.extend(reviewed_license_checks(output, production, descriptor, original_pointer, manifest, files,
                                          sigma_only=True))
    # 代表性来源绑定负控只改同一已批准行的原文件SHA，重算包SHA也不能借旧批准。
    changed_source = copy.deepcopy(manifest)  # 唯一变化位于新副本，生产包原字节不动。
    entry = next(row for row in changed_source["rules"] if row.get("defaultEnabled") and row["source"]["id"] == "sigma")
    entry["source"]["fileSha256"] = "0" * 64
    bad_source = variant(output, "sigma-changed-source", changed_source, files)  # 新内容寻址测试包。
    results.append(probe(output, "sigma-changed-source", production, bad_source, "release-review-source-binding",
                         sigma_only=True))
    # 代表性AST负控保持原来源，包内default/manifest摘要均更新，必须落到逐规则IR绑定拒绝。
    changed_ir = json.loads(files["default.json"])  # 仅测试副本的原默认IR。
    rule = next(row for row in changed_ir["rules"] if row["kind"] == "sigma")  # 本条原AST用NOT包装形成变化。
    rule["ast"] = {"op": "not", "args": [rule["ast"]]}
    changed_files = {**files, "default.json": release.encode(changed_ir)}  # 其它材料原字节复用。
    changed_manifest = copy.deepcopy(manifest)  # 重算外层摘要，不能把外层SHA错误当逐条绑定通过。
    changed_manifest["defaultProfile"]["sha256"] = release.sha(changed_files["default.json"])
    bad_ir = variant(output, "sigma-changed-ir", changed_manifest, changed_files)  # 独立变体目录。
    results.append(probe(output, "sigma-changed-ir", production, bad_ir, "release-default-reviewed-ir-sha",
                         sigma_only=True))
    require(production.read_bytes() == original_pointer, "sigma-production-pointer-unchanged")
    return results


# 只删除本轮独占目录内、未跟踪且字节未变的配置副本；原双流及最终结果保留。
def cleanup_fixtures(output=OUTPUT):
    tracked = subprocess.run(["git", "ls-files", "--", output.relative_to(release.ROOT).as_posix()],
                             cwd=release.ROOT, capture_output=True)
    require(tracked.returncode == 0 and not tracked.stdout, "fixture-cleanup-tracked-path")
    paths = [path for path in CREATED if path.parent != output]  # 顶层双流、退出码及输入关联均保留。
    parents = set()  # 仅清理由本轮文件形成的空目录，不递归删除广泛路径。
    for path in paths:
        require(path.resolve().is_relative_to(output.resolve()) and not path.is_symlink()
                and release.sha(path.read_bytes()) == CREATED[path], "fixture-cleanup-identity:" + str(path))
    for path in paths:
        path.unlink()
        parent = path.parent
        while parent != output:
            parents.add(parent)
            parent = parent.parent
    for parent in sorted(parents, key=lambda value: len(value.parts), reverse=True):
        if not any(parent.iterdir()):
            parent.rmdir()
    return len(paths)


# 只在协调进入验证阶段运行；固定新目录存在即停，不自动换attempt或覆盖旧结果。
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profiles", type=Path, default=RELEASE / "profiles")
    parser.add_argument("--reviewed-license-missing-only", action="store_true",
                        help="只验证默认受审规则的必需许可全文缺失，不重复旧契约或档案读回")
    parser.add_argument("--reviewed-license-long-path-recovery", action="store_true",
                        help="配合缺全文入口，在独立固定长路径目录恢复首FAIL及未执行项")
    parser.add_argument("--sigma-only", action="store_true",
                        help="只验证新增四Sigma、六份必需材料及来源/IR绑定，不重跑YARA或长路径旧项")
    args = parser.parse_args()
    if args.reviewed_license_long_path_recovery and not args.reviewed_license_missing_only:
        parser.error("--reviewed-license-long-path-recovery requires --reviewed-license-missing-only")
    if args.sigma_only and (args.reviewed_license_missing_only or args.reviewed_license_long_path_recovery):
        parser.error("--sigma-only cannot be combined with reviewed-license recovery")
    production = args.profiles.resolve() / "behavior_analysis_source_rules.json"
    descriptor, original_pointer = release.read_json(production)
    manifest, files = assets_for(args.profiles, descriptor)
    if args.sigma_only:
        SIGMA_OUTPUT.mkdir(parents=True, exist_ok=False)
        results = sigma_release_checks(SIGMA_OUTPUT, production, descriptor, original_pointer, manifest, files)
        cleaned = cleanup_fixtures(SIGMA_OUTPUT)  # 全部新项成功后，精确清理本轮独占包副本。
        save(SIGMA_OUTPUT, "result.json", release.encode({
            "status": "PASS_SIGMA_SOURCE_RELEASE_DELTA", "checks": results,
            "sigmaRules": 4, "yaraEngineRun": False, "physicalMissingChecks": 6,
            "cleanedFixtureFiles": cleaned, "output": str(SIGMA_OUTPUT)
        }))
        print(str(SIGMA_OUTPUT / "result.json"))
        return
    if args.reviewed_license_missing_only:
        # 单独恢复尚未覆盖的缺全文路径；原contract-first及读回资料不再访问或覆盖。
        output = REVIEWED_RECOVERY_OUTPUT if args.reviewed_license_long_path_recovery else REVIEWED_OUTPUT  # 本轮唯一输出根。
        output.mkdir(parents=True, exist_ok=False)
        results = reviewed_license_checks(output, production, descriptor, original_pointer, manifest, files,
                                         long_path_recovery=args.reviewed_license_long_path_recovery)
        cleaned = cleanup_fixtures(output)  # 两例全部通过后才清理本轮独占副本。
        save(output, "result.json", release.encode({
            "status": "PASS_REVIEWED_LICENSE_MISSING", "checks": results,
            "ruleCount": len({binding["ruleId"] for item in results for binding in item["bindings"]}),
            "physicalMissingChecks": len(results), "cleanedFixtureFiles": cleaned,
            "longPathRecovery": args.reviewed_license_long_path_recovery, "output": str(output)
        }))
        print(str(output / "result.json"))
        return
    OUTPUT.mkdir(parents=True, exist_ok=False)
    results = [probe(OUTPUT, "valid", production, production)]
    bad = variant(OUTPUT, "bad-manifest", manifest, files, bad_sha=True)
    results.append(probe(OUTPUT, "bad-manifest", production, bad, "release-manifest-sha"))
    missing = manifest["notices"][0].get("repositoryLicense", manifest["notices"][0].get("repositoryNotice"))["file"]
    absent = variant(OUTPUT, "missing-notice", manifest, files, missing=missing)
    results.append(probe(OUTPUT, "missing-notice", production, absent, "release-file-unavailable"))
    enabled = copy.deepcopy(manifest)  # 变体保留真实输入身份，仅将一条未定项误设为启用。
    next(row for row in enabled["rules"] if row["status"] == "converted"
         and row["permissionStatus"] == "not-determined")["defaultEnabled"] = True
    unauthorized = variant(OUTPUT, "undetermined-enabled", enabled, files)
    results.append(probe(OUTPUT, "undetermined-enabled", production, unauthorized,
                         "release-undetermined-rule-enabled-or-invalid"))
    results.extend(reviewed_license_checks(OUTPUT, production, descriptor, original_pointer, manifest, files))
    changed_files = dict(files)
    changed_ir = json.loads(files["default.json"])
    next(rule for rule in changed_ir["rules"] if rule["kind"] == "yara-bytes")["strings"][0]["hex"] = "4142"
    changed_files["default.json"] = release.encode(changed_ir)
    changed_manifest = copy.deepcopy(manifest)
    changed_manifest["defaultProfile"]["sha256"] = release.sha(changed_files["default.json"])
    changed = variant(OUTPUT, "changed-reviewed-ir", changed_manifest, changed_files)
    results.append(probe(OUTPUT, "changed-reviewed-ir", production, changed, "release-default-reviewed-ir-sha"))
    raw_ir = save(OUTPUT / "raw-ir", "behavior_analysis_source_rules.json", files["default.json"])
    results.append(probe(OUTPUT, "raw-ir", production, raw_ir, "release-descriptor-required"))

    # 发布冲突只触及新测试目录，证明失败没有替换它之前的成功指针。
    conflict_root = OUTPUT / "publish-conflict"
    old = variant(OUTPUT, "publish-conflict", manifest, files)  # 先保留一份与已通过正式包同字节的完整旧包。
    old_pointer = old.read_bytes()
    attempted = copy.deepcopy(manifest)
    attempted["testPublicationAttempt"] = 1  # 仅测试副本的新manifest身份，不影响生产或原规则。
    attempted_raw = release.encode(attempted)
    checksum = release.sha(attempted_raw)
    conflict = "behavior_analysis_source_release/" + checksum + "/default.json"
    save(conflict_root, conflict, b"corrupt")
    rejected = False
    try:
        release.publish(conflict_root, {"default.json": files["default.json"], **files, "manifest.json": attempted_raw})
    except ValueError as error:
        rejected = str(error).startswith("release-content-conflict:")
    require(rejected and old.read_bytes() == old_pointer, "failed-publish-kept-pointer")
    old_directory = conflict_root / Path(descriptor["manifest"]["file"]).parent
    require(all((old_directory / name).read_bytes() == raw for name, raw in files.items()),
            "failed-publish-kept-complete-old-assets")
    require(production.read_bytes() == original_pointer, "production-pointer-unchanged")
    cleaned = cleanup_fixtures()  # 全部通过才清理副本，首错资料一律保留。
    save(OUTPUT, "result.json", release.encode({"status": "PASS_SOURCE_RELEASE_CONTRACT",
         "checks": results, "failedPublishKeptPointer": True, "cleanedFixtureFiles": cleaned,
         "output": str(OUTPUT)}))
    print(str(OUTPUT / "result.json"))


if __name__ == "__main__":
    main()
