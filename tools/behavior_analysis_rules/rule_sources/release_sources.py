#!/usr/bin/env python3
"""从冻结转换结果切分正式来源包；不转换、不联网、不推定再分发许可。"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path

from source_notices import reviewed_permissions


ROOT = Path(__file__).resolve().parents[3]  # 仓库根，用于固定默认输入和正式输出。
HERE = Path(__file__).resolve().parent  # 已有转换器、库存和来源锁所在目录。
PROFILE = ROOT / "Ksword5.1/Ksword5.1/profiles/behavior_analysis_source_rules.json"
NOTICES = HERE.parent / "license_review/sidecar_delta_20261204/manifest.json"
FROZEN_SHA = "b73df28bd3440fe2d3ca6c4d70518619566c230eb37e12fde01d48a30c3eee60"
NOTICE_SHA = "e4b95c258a08a29c02c4e0e866ca2fc74df365854243cf62676cd844abd0cd49"
IDENTITY_KEYS = ("id", "version", "path", "ruleId", "fileSha256", "ruleSha256",
                 "release", "url", "source_url", "license_url", "reference", "sourceOffsetCharacters",
                 "packageNoticeSha256", "license", "author")
AVAILABLE_FIELDS = {"Image", "CommandLine"}  # 当前可信启动投影可以提供，仍非每事件必有。


# 输入原字节，返回内容身份；不将该摘要视为签名或法律结论。
def sha(raw):
    return hashlib.sha256(raw).hexdigest()


# 输入可序列化资料，返回确定格式的UTF-8原字节；不改写任何输入JSON。
def encode(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


# 输入资料路径及可选冻结SHA，返回JSON与原字节；身份错直接停止发布。
def read_json(path, expected=None):
    raw = path.read_bytes()  # 本次读取的完整原字节。
    if expected is not None and sha(raw) != expected:
        raise ValueError("frozen-input-changed:" + str(path))
    return json.loads(raw), raw


# 输入原source，返回大小写敏感的关联身份；不同版本不得借同名规则资料。
def identity(source):
    return source["id"], source["version"], source["path"], source.get("ruleId", "")


# 输入原source，返回没有条件/模式/说明正文的可发布身份。
def public_identity(source):
    return {key: source[key] for key in IDENTITY_KEYS if key in source}


# 输入旁包根与引用，返回核验后的完整原文；只接受既有内容寻址路径。
def notice_bytes(root, reference):
    checksum = reference["sha256"]  # 原资料SHA，不以许可名称猜文本。
    relative = "licenses/sha256/" + checksum + ".txt"
    if len(checksum) != 64 or any(ch not in "0123456789abcdef" for ch in checksum):
        raise ValueError("invalid-notice-sha")
    if reference["file"] != relative:
        raise ValueError("invalid-notice-path")
    raw = (root / relative).read_bytes()  # 单个实际被引用的资料原文。
    if sha(raw) != checksum:
        raise ValueError("notice-sha-mismatch:" + relative)
    return raw


# 输入现有转换包/旁包/库存/来源锁，返回仅含许可确定正文的资产映射及发布清单。
# 本函数不写盘；所有关联与材料核验成功以后才允许publish操作。
def prepare(profile_path=PROFILE, notices_path=NOTICES):
    profile, profile_raw = read_json(profile_path, FROZEN_SHA)
    notices, notices_raw = read_json(notices_path, NOTICE_SHA)
    lock, lock_raw = read_json(HERE / "source-lock.json")
    inventory_raw = (HERE / "inventory.jsonl").read_bytes()
    inventory = [json.loads(line) for line in inventory_raw.decode("utf-8").splitlines() if line]
    if profile["sources"] != lock["sources"] or profile["counts"] != lock["counts"]:
        raise ValueError("source-lock-mismatch")
    if notices.get("profile") != {"sha256": sha(profile_raw), "ruleCount": len(profile["rules"])}:
        raise ValueError("notice-profile-mismatch")
    notice_rows = {identity(row["source"]): row for row in notices["rules"]}
    converted = {identity(row["source"]): row for row in inventory if row["status"] == "converted"}
    if (len(notice_rows) != len(notices["rules"]) or len(converted) != len(profile["rules"])
            or len(converted) != sum(row["status"] == "converted" for row in inventory)):
        raise ValueError("duplicate-or-missing-source-identity")
    actual_counts = {source: {status: sum(row["source"]["id"] == source and row["status"] == status
                                         for row in inventory) for status in ("converted", "unsupported")}
                     for source in lock["counts"]}  # 分来源核库存，不能用总数互相抵消。
    if actual_counts != lock["counts"] or any(row["source"]["id"] not in lock["counts"] for row in inventory):
        raise ValueError("inventory-source-counts-mismatch")
    assets = {}  # 正式版本目录内的相对路径到原字节；不含隔离规则正文。
    decisions, review, review_raw, reviewed_texts = reviewed_permissions(
        profile, profile_raw, notices, notices_raw, inventory, inventory_raw, notices_path.parent)
    defaults = []  # 只复用归属审核层签发的精确判定，不在发布器维护来源允许名单。
    entries = []  # 全库存身份及隔离原因，不携带AST或原条件。
    notice_links = []  # 单规则身份与已核原资料SHA关系，隔离原文没有本地file指针。
    retained = {}  # 同一聚合原文只实读/散列一次，不为每条关联规则重复读取整文件。
    assets["permission-review.json"] = review_raw  # 唯一源清单的原字节副本，不造另一份授权配置。
    for checksum, raw in reviewed_texts.items():
        assets["licenses/sha256/" + checksum + ".txt"] = raw

    # 输入原资料引用和是否允许携带全文，返回发布引用；缺文件或坏SHA一律失败。
    def retain(reference, distribute):
        relative = "licenses/sha256/" + reference["sha256"] + ".txt"
        if reference["file"] != relative:
            raise ValueError("invalid-notice-path")
        if relative not in retained:
            retained[relative] = notice_bytes(notices_path.parent, reference)
        raw = retained[relative]  # 相同SHA共享本轮已核原字节，不跨轮缓存。
        result = {"sha256": reference["sha256"], "byteLength": len(raw)}
        if distribute:
            assets[reference["file"]] = raw
            result["file"] = reference["file"]
        else:
            result["distribution"] = "quarantined-original"
        return result

    # 逐条复用既有转换结果；不调用import_sources或任何上游解析器。
    for rule in profile["rules"]:
        source = rule["source"]  # 当前规则原来源，完整正文仍留开发输入。
        key = identity(source)
        row = notice_rows.get(key)
        imported = converted.get(key)
        if row is None or imported is None or row["source"] != source or imported["source"] != source:
            raise ValueError("rule-notice-inventory-mismatch:" + rule["ruleId"])
        notice = row["notice"]  # 原占位保持不变；有效权限来自归属审核层的受审绑定。
        decision = decisions.get(key)
        permission = decision["permissionStatus"] if decision else review["unreviewedPermissionStatus"]
        enabled = permission == "redistributable-with-notice"
        if enabled:
            defaults.append(rule)  # 未改原source、AST、条件、模式或显示元数据。
        unavailable = sorted(set(rule.get("fields", [])) - AVAILABLE_FIELDS)
        entry = {"ruleId": rule["ruleId"], "source": public_identity(source),
                  "status": "converted", "kind": rule["kind"], "permissionStatus": permission,
                  "defaultEnabled": enabled, "reason": "reviewed-permission" if enabled else "permission-not-determined",
                  "permissionReviewId": decision["reviewId"] if decision else None,
                 "requiredFields": rule.get("fields", []), "fieldsWithoutReliableSource": unavailable,
                 "fieldPolicy": "missing-input-remains-unknown"}
        entries.append(entry)
        links = {"source": public_identity(source), "permissionStatus": permission}
        if enabled:
            needed = sorted({item["sha256"] for item in decision["materials"] if item["distribution"] == "full"}
                            | {decision["upstreamRule"]["sha256"]})
            links["reviewMaterials"] = [{"file": "licenses/sha256/" + checksum + ".txt",
                                         "sha256": checksum, "byteLength": len(reviewed_texts[checksum])}
                                        for checksum in needed]
        for name in ("originalSource", "repositoryLicense", "repositoryNotice"):
            if name in notice:
                # 仅受审Sigma整文件可携正文；Forge聚合仍含未定规则，保持隔离。
                links[name] = retain(notice[name], name != "originalSource" or (enabled and source["id"] == "sigma"))
        if "originalRule" in notice:
            links["originalRule"] = notice["originalRule"]
        for name in ("upstreamRepositoryName", "upstreamRepository", "upstreamCommit",
                     "legacyPackageNotice", "spanEncoding", "licenseScope", "licenseReviewStatus"):
            if name in notice:
                links[name] = notice[name]
        notice_links.append(links)

    # 未支持库存只保留原身份和具体拒绝原因；不误记为没有恶意或没有许可。
    for row in inventory:
        if row["status"] == "converted":
            continue
        if row["status"] != "unsupported":
            raise ValueError("unsupported-inventory-status")
        decision = decisions.get(identity(row["source"]))
        entries.append({"source": public_identity(row["source"]), "status": "unsupported",
                        "defaultEnabled": False,
                        "permissionStatus": decision["permissionStatus"] if decision else review["unreviewedPermissionStatus"],
                        "permissionReviewId": decision["reviewId"] if decision else None,
                        "reason": row["reason"]})

    # 沿用14项关联；规则文件只有受审清单明确允许全文时随包，否则只发摘要。
    materials = []  # 与原binding一一对应的正式资料目录。
    for material in notices["supplementalNotices"]:
        item = {key: value for key, value in material.items() if key != "notice"}
        upstream = material["upstream"]
        path = upstream["upstreamPath"]  # 固定上游原路径，用于分开许可资料和规则正文。
        raw = notice_bytes(notices_path.parent, material["notice"])
        if sha(raw) != upstream["sha256"] or len(raw) != upstream["byteLength"]:
            raise ValueError("material-identity-mismatch:" + path)
        if hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest() != upstream["githubBlobSha1"]:
            raise ValueError("material-blob-mismatch:" + path)
        approved_full = upstream["sha256"] in reviewed_texts
        item["notice"] = retain(material["notice"], approved_full or not path.lower().endswith((".yar", ".yara")))
        if approved_full:
            item["legalAssessment"] = "see-per-rule-reviewed-bindings"
            item["scope"] = "Retained under exact rule review; no permission promotion for unrelated rules"
        if upstream["repository"] == "SigmaHQ/Detection-Rule-License":
            # 旧研究清单保留原时点措辞，正式目录采用已保存的历史补证事实。
            item["scope"] = "DRL 1.1 historical text identity established; target Sigma commit does not explicitly pin an external DRL commit, tag or checksum"
        materials.append(item)

    # 两份归档根声明保留独立作用域；Forge工具GPL从不当作规则许可。
    archive_notices = []  # 原source-lock的licenseFile是上游输入路径，本地引用由此表给出。
    for source in profile["sources"]:
        raw = (HERE / source["licenseFile"]).read_bytes()  # 已有许可副本，不抓取或补造文本。
        checksum = source["licenseSha256"]
        if sha(raw) != checksum:
            raise ValueError("archive-license-sha:" + source["id"])
        relative = "licenses/sha256/" + checksum + ".txt"
        assets[relative] = raw
        archive_notices.append({"sourceId": source["id"], "sourceVersion": source["version"],
                                "scope": source["licenseScope"],
                                "notice": {"file": relative, "sha256": checksum, "byteLength": len(raw)}})

    # 默认IR保留已有v1 schema和原规则对象；许可审核与语法/字段能力分别处理。
    default = {key: profile[key] for key in ("schemaVersion", "profile", "sources")}
    default["rules"] = defaults
    default["counts"] = {source: {"converted": sum(rule["source"]["id"] == source for rule in defaults),
                                  "unsupported": count["unsupported"]}
                         for source, count in profile["counts"].items()}
    assets["default.json"] = encode(default)
    total = len(entries)  # 包含转换与语法不支持的上游库存，不等同默认启用条数。
    converted_count = len(profile["rules"])
    expected_total = sum(count["converted"] + count["unsupported"] for count in lock["counts"].values())
    if total != expected_total or len(notice_rows) != converted_count:
        raise ValueError("inventory-total-mismatch")
    if len({identity(row["source"]) for row in entries}) != total:
        raise ValueError("duplicate-inventory-identity")
    manifest = {"schemaVersion": 1, "kind": "ksword-source-release-v1",
                "permissionStatus": "reviewed-subset", "sourceArchives": profile["sources"],
                "permissionReview": {"file": "permission-review.json", "sha256": sha(review_raw), "byteLength": len(review_raw)},
                "inputs": {"profileSha256": sha(profile_raw), "noticeManifestSha256": sha(notices_raw),
                            "inventorySha256": sha(inventory_raw), "sourceLockSha256": sha(lock_raw)},
                "defaultProfile": {"file": "default.json", "sha256": sha(assets["default.json"])},
                "counts": {"inventoryTotal": total, "converted": converted_count,
                           "defaultEnabled": len(defaults), "permissionQuarantined": converted_count - len(defaults),
                           "syntaxUnsupported": total - converted_count,
                           "convertedWithFieldsWithoutReliableSource": sum(bool(row.get("fieldsWithoutReliableSource")) for row in entries)},
                "permissionReviewCounts": {
                    "reviewedRedistributable": sum(d["permissionStatus"] == "redistributable-with-notice" for d in decisions.values()),
                    "reviewedUndetermined": sum(d["permissionStatus"] == "not-determined" for d in decisions.values()),
                    "unreviewed": total - len(decisions)},
                "rules": entries, "notices": notice_links, "supplementalNotices": materials,
                "archiveNotices": archive_notices,
                "builtInRules": "independent-existing-api-and-stack-profiles",
                "policy": "exact-reviewed-bindings; permission-and-engine-support-independent; no-quarantined-rule-bodies"}
    assets["manifest.json"] = encode(manifest)
    return assets, manifest


# 输入正式profiles目录，返回已原子发布的描述符；失败不替换旧成功指针。
# 版本目录内容先写齐且只允许同字节复用，不删除既有目录或开发原始规则。
def publish(profiles, assets):
    profiles = profiles.resolve()
    checksum = sha(assets["manifest.json"])
    relative = "behavior_analysis_source_release/" + checksum
    directory = profiles / relative  # 固定正式profiles下的内容寻址资产目录。
    directory.mkdir(parents=True, exist_ok=True)
    for name, raw in assets.items():
        target = directory / name  # prepare已构造的固定路径，不来自任意输入路径。
        target.parent.mkdir(parents=True, exist_ok=True)
        if target.exists():
            if target.read_bytes() != raw:
                raise ValueError("release-content-conflict:" + str(target))
        else:
            # 半写入不占用正式内容寻址文件；失败只清理由本次创建的pending。
            pending_asset = target.with_name(target.name + ".pending")
            stream = pending_asset.open("xb")
            installed = False  # 成功rename后pending路径可能属于另一发布者，不再触碰。
            try:
                with stream:
                    stream.write(raw)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(pending_asset, target)
                installed = True
            finally:
                if not installed and pending_asset.exists():
                    pending_asset.unlink()
    descriptor = {"schemaVersion": 1, "profile": "ksword-source-release-v1",
                  "manifest": {"file": relative + "/manifest.json", "sha256": checksum}}
    pointer = profiles / "behavior_analysis_source_rules.json"  # 原应用唯一读取入口。
    pending = profiles / "behavior_analysis_source_rules.release-pending.json"
    raw = encode(descriptor)
    if pointer.exists() and pointer.read_bytes() == raw:
        return descriptor
    # 独占固定pending，异常时保留旧pointer；不删除其它发布者的在途文件。
    stream = pending.open("xb")  # 创建成功才拥有此pending；写入失败也清理自有半文件。
    installed = False  # 成功原子切换后不检查或删除可能被新调用占用的pending路径。
    try:
        with stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(pending, pointer)
        installed = True
    finally:
        if not installed and pending.exists():
            pending.unlink()
    return descriptor


# 输入正式profiles与已核研究manifest，移出历史整包notice；不删除独有原文。
# 只有旧清单的规则/归档/包关系逐项等于冻结资料且每个文件SHA有效才迁移。
def retire_legacy_notices(profiles):
    legacy = profiles / "behavior_analysis_source_notices"  # 旧发行目录可能仍含全部规则正文。
    if not legacy.exists():
        return None
    expected, _ = read_json(NOTICES, NOTICE_SHA)
    old, raw = read_json(legacy / "manifest.json")
    for name in ("schemaVersion", "kind", "permissionStatus", "sourceArchives", "packages", "rules"):
        if old.get(name) != expected.get(name):
            raise ValueError("legacy-notices-not-frozen:" + name)
    for path in legacy.rglob("*"):
        # 原路径重解析、未知内容或额外资料全部停留原位，不能把用户资料迁走。
        if path.is_symlink() or path.resolve() != path.absolute():
            raise ValueError("legacy-notices-reparse:" + str(path))
        if not path.is_file() or path == legacy / "manifest.json":
            continue
        checksum = path.stem
        if (path.relative_to(legacy).as_posix() != "licenses/sha256/" + checksum + ".txt"
                or len(checksum) != 64 or sha(path.read_bytes()) != checksum
                or not (NOTICES.parent / "licenses/sha256" / path.name).is_file()):
            raise ValueError("legacy-notices-unrecognized:" + str(path))
    # 保存在开发工具固定目录，正式Release全目录打包也不会误带旧规则正文。
    destination = HERE / "retired_release_notices" / sha(raw)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.exists():
        raise ValueError("legacy-notices-retention-conflict:" + str(destination))
    os.rename(legacy, destination)
    return str(destination)


# 命令行入口只接受正式目标profiles，不覆盖冻结输入；--check只核内存准备结果。
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profiles", type=Path, default=ROOT / "Ksword5.1/x64/Release/profiles")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    profiles = args.profiles.resolve()  # 既有构建TargetDir支持x64与Win32，不限制架构。
    if profiles == PROFILE.parent.resolve() or PROFILE.resolve().is_relative_to(profiles):
        raise ValueError("release-output-overlaps-frozen-input")
    assets, manifest = prepare()
    retired = None if args.check else retire_legacy_notices(profiles)
    try:
        descriptor = None if args.check else publish(profiles, assets)
    except BaseException:
        # 新指针尚未落位即失败时，将本轮迁走的旧旁包恢复原位，保留旧成功包。
        if retired is not None:
            legacy = profiles / "behavior_analysis_source_notices"
            if legacy.exists():
                raise RuntimeError("legacy-notices-rollback-path-occupied; retained-at:" + retired)
            os.rename(retired, legacy)
        raise
    print(json.dumps({"status": "checked" if args.check else "published", "profiles": str(profiles),
                      "counts": manifest["counts"], "descriptor": descriptor,
                      "retiredLegacyNotices": retired}, ensure_ascii=False))


if __name__ == "__main__":
    main()
