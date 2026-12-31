#!/usr/bin/env python3
"""Retain source notices and resolve explicit, hash-bound review decisions.

The command exports a sidecar for an existing profile without conversion, network
access, or changes to the profile/inventory. Only the explicit output root is written.
"""
from __future__ import annotations
import argparse
from bisect import bisect_right
import hashlib
import json
from pathlib import Path
import re
import zipfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


# v2逐决策/未决组携来源；v1只为已有正式包的验证消费者保留读取兼容。
def reviewed_source(review, decision):
    return decision["source"] if review["schemaVersion"] == 2 else review["source"]


# 旧旁包的not-determined只是未审核占位。正式生成消费唯一受审清单；不解释许可名推权限。
# 返回逐库存有效判定、原受审字节、允许携带的资料全文/规则切片；不写冻结输入或旁包。
def reviewed_permissions(profile, profile_raw, notices, notices_raw, inventory, inventory_raw, notice_root):
    path = Path(__file__).resolve().parent.parent / "license_review/reviewed-bindings.json"
    raw = path.read_bytes()
    review = json.loads(raw)
    expected = {"profileSha256": digest(profile_raw), "noticeManifestSha256": digest(notices_raw),
                "inventorySha256": digest(inventory_raw)}
    if (review["kind"] != "ksword-reviewed-rule-permissions-v2" or review["schemaVersion"] != 2
            or review["inputs"] != expected or review["unreviewedPermissionStatus"] != "not-determined"):
        raise ValueError("permission-review-input-binding")
    key = lambda s: (s["id"], s["version"], s["path"], s.get("ruleId", ""))
    rows = {key(row["source"]): row for row in inventory}
    rules = {key(row["source"]): row for row in profile["rules"]}
    links = {key(row["source"]): row["notice"] for row in notices["rules"]}
    materials = {row["notice"]["sha256"]: row for row in notices["supplementalNotices"]}
    decisions, texts, checked = {}, {}, {}

    def retained(reference):
        checksum = reference["sha256"]
        relative = "licenses/sha256/" + checksum + ".txt"
        if reference["file"] != relative or len(checksum) != 64 or any(ch not in "0123456789abcdef" for ch in checksum):
            raise ValueError("permission-review-material-path")
        data = (Path(notice_root) / relative).read_bytes()
        if digest(data) != checksum:
            raise ValueError("permission-review-material-hash")
        return data

    def material(checksum):
        if checksum not in checked:
            row = materials[checksum]
            data = retained(row["notice"])
            upstream = row["upstream"]
            blob = hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()
            if (upstream["sha256"] != checksum or len(data) != upstream["byteLength"]
                    or blob != upstream["githubBlobSha1"]):
                raise ValueError("permission-review-material-binding")
            checked[checksum] = data
        return checked[checksum]

    for decision in review["decisions"]:
        source = {**reviewed_source(review, decision), "ruleId": decision["ruleId"]}
        identity = key(source)
        row = rows[identity]
        sigma = source["id"] == "sigma"
        if (identity in decisions or any(row["source"].get(k) != v for k, v in source.items())
                or (not sigma and (source["id"] != "yara-forge"
                                   or row["source"].get("ruleSha256") != decision["ruleSha256"]))):
            raise ValueError("permission-review-rule-binding")
        status = decision["permissionStatus"]
        if status not in ("not-determined", "redistributable-with-notice"):
            raise ValueError("permission-review-status")
        notice = links.get(identity)
        sigma_refs = {notice[name]["sha256"]: notice[name] for name in ("originalSource", "repositoryLicense")} if sigma and notice else {}
        for item in decision["materials"]:
            data = retained(sigma_refs[item["sha256"]]) if item["sha256"] in sigma_refs else material(item["sha256"])
            if item["distribution"] == "full":
                texts[item["sha256"]] = data
            elif item["distribution"] != "reference-only":
                raise ValueError("permission-review-material-distribution")
        if status == "redistributable-with-notice":
            rule, notice = rules[identity], links[identity]
            ir = (json.dumps(rule, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            if (row["status"] != "converted" or digest(ir) != decision["irSha256"]
                    or rule["source"] != row["source"]
                    or rule["source"].get("url" if sigma else "source_url") != decision["sourceUrl"]
                    or rule["source"].get("author") != decision["author"]
                    or not decision["author"] or not decision["obligations"] or not decision["reason"]):
                raise ValueError("permission-review-converted-binding")
            span = decision["upstreamRule"]
            if sigma:
                archive = next(item for item in profile["sources"] if item["id"] == source["id"])
                full = {item["sha256"] for item in decision["materials"] if item["distribution"] == "full"}
                drl = materials[decision["licenseTextSha256"]]
                if (notice["originalSource"]["sha256"] != source["fileSha256"]
                        or span != {"materialSha256": source["fileSha256"], "sha256": source["fileSha256"]}
                        or archive["version"] != source["version"]
                        or notice["repositoryLicense"]["sha256"] != decision["repositoryLicenseSha256"]
                        or archive["licenseSha256"] != decision["repositoryLicenseSha256"]
                        or decision["sourceUrl"] != "https://github.com/SigmaHQ/sigma/blob/" + source["version"] + "/" + source["path"]
                        or drl["upstream"]["repository"] != "SigmaHQ/Detection-Rule-License"
                        or drl["binding"]["sourceId"] != source["id"] or drl["binding"]["sourceVersion"] != source["version"]
                        or not {source["fileSha256"], decision["repositoryLicenseSha256"], decision["licenseTextSha256"]} <= full):
                    raise ValueError("permission-review-sigma-whole-file-or-license")
                decisions[identity] = decision
                continue
            if (notice["repositoryNotice"]["sha256"] != decision["repositoryNoticeSha256"]
                    or notice["upstreamCommit"] != decision["upstreamCommit"]):
                raise ValueError("permission-review-converted-binding")
            upstream = materials[span["materialSha256"]]["upstream"]
            fixed_url = ("https://github.com/" + upstream["repository"] + "/blob/" + upstream["commit"]
                         + "/" + upstream["upstreamPath"] + "#L" + str(span["firstLine"]) + "-L" + str(span["lastLine"]))
            if (upstream["commit"] != decision["upstreamCommit"] or upstream["upstreamPath"] != decision["upstreamPath"]
                    or fixed_url != decision["sourceUrl"]):
                raise ValueError("permission-review-upstream-rule")
            original = material(span["materialSha256"]).decode("utf-8-sig").splitlines(keepends=True)
            fragment = "".join(original[span["firstLine"] - 1:span["lastLine"]]).encode("utf-8")
            if digest(fragment) != span["sha256"] or not decision["obligations"] or not decision["reason"]:
                raise ValueError("permission-review-scope-or-obligations")
            texts[span["sha256"]] = fragment  # 只携已审规则片段，不把Snake的MIT兄弟带入。
        decisions[identity] = decision

    for group in review["unresolvedGroups"]:
        material(group["materialSha256"])
        scope = reviewed_source(review, group)
        selected = [row for row in inventory if all(row["source"].get(k) == v for k, v in scope.items())
                    and row["source"].get("ruleId", "").startswith(group["rulePrefix"])]
        if (group["permissionStatus"] != "not-determined" or any(key(row["source"]) in decisions for row in selected)
                or any(sum(row["status"] == status for row in selected) != group[status]
                       for status in ("converted", "unsupported"))):
            raise ValueError("permission-review-unresolved-group")
        for row in selected:
            decisions[key(row["source"])] = group
    return decisions, review, raw, texts


class NoticeStore:
    def __init__(self, root):
        self.root = Path(root)
        self.packages = []
        self.rules = []

    def retain(self, raw):
        checksum = digest(raw)
        relative = "licenses/sha256/" + checksum + ".txt"
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists():
            if path.read_bytes() != raw:
                raise ValueError("notice-content-address-conflict:" + str(path))
        else:
            path.write_bytes(raw)
        return {"file": relative, "sha256": checksum}

    def finish(self, sources, profile=None):
        from supplemental_notices import retain_supplemental_notices
        supplemental = retain_supplemental_notices(self, sources)
        document = {"schemaVersion": 1, "kind": "ksword-source-notices-v1",
                    "permissionStatus": "not-determined", "sourceArchives": sources,
                    "packages": self.packages, "rules": self.rules,
                    "supplementalNotices": supplemental}
        if profile is not None:
            document["profile"] = profile
        raw = (json.dumps(document, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
        # Publish the index after all referenced original bytes have been retained.
        path = self.root / "manifest.json"
        path.write_bytes(raw)
        return {"file": "manifest.json", "sha256": digest(raw)}

    def sigma(self, source, raw, license_bytes):
        if digest(raw) != source["fileSha256"]:
            raise ValueError("sigma-notice-source-hash-mismatch")
        evidence = {"originalSource": self.retain(raw),
                    "repositoryLicense": self.retain(license_bytes),
                    "licenseScope": "Sigma repository declaration; retain per-rule overrides",
                    "licenseReviewStatus": "not-reviewed", "permissionStatus": "not-determined"}
        self.rules.append({"source": dict(source), "notice": evidence})
        return evidence


class ForgeNotices:
    def __init__(self, store, raw, member, archive_sha256, token_pattern):
        self.store = store
        self.text = raw.decode("utf-8-sig")
        self.member = member
        self.original = store.retain(raw)
        self.headers = []
        # Use the importer's lexical tokens: header-like text inside a quoted
        # string/regex must not become a repository declaration.
        for token in token_pattern.finditer(self.text):
            comment = token.group()
            if not re.match(r"/\*\s*\n \* (?:YARA Rule Set\b|YARA-Forge YARA Rule Package\b)", comment):
                continue
            is_repository = bool(re.match(r"/\*\s*\n \* YARA Rule Set\b", comment))
            fields = {}
            for label, key in (("Repository Name", "repositoryName"), ("Repository", "repository"),
                               ("Git Commit", "commit"), ("Retrieval Date", "retrievalDate")):
                values = re.findall(r"^ \* " + re.escape(label) + r": ([^\r\n]*)", comment, re.M)
                fields[key] = values[0] if len(values) == 1 else None
            package = {"kind": "repository-header" if is_repository else "aggregate-header",
                       "archiveSha256": archive_sha256, "member": member,
                       "sourceOffsetCharacters": token.start(), "endOffsetCharacters": token.end(),
                       "notice": store.retain(comment.encode("utf-8")), **fields,
                       "licenseReviewStatus": "unknown" if "NO LICENSE SET" in comment or not re.search(r"^ \* LICENSE\s*$", comment, re.M) else "not-reviewed",
                       "permissionStatus": "not-determined"}
            store.packages.append(package)
            if is_repository:
                self.headers.append((token.start(), token.end(), package))
        self.starts = [header[0] for header in self.headers]
        if not self.headers:
            raise ValueError("forge-repository-headers-missing:" + member)

    def rule(self, source, begin, end):
        if source["path"] != self.member or source["fileSha256"] != self.original["sha256"]:
            raise ValueError("forge-notice-member-mismatch")
        original = self.text[begin:end]
        if source["sourceOffsetCharacters"] != begin or digest(original.encode("utf-8")) != source["ruleSha256"]:
            raise ValueError("forge-notice-rule-hash-mismatch")
        index = bisect_right(self.starts, begin) - 1
        if index < 0 or self.headers[index][1] > begin:
            raise ValueError("forge-rule-repository-header-missing")
        package = self.headers[index][2]
        # Preserve the old importer's exact rfind slice, even if it includes
        # earlier rules or starts inside a string. It is NOT a license finding.
        legacy_start = self.text.rfind("/*", 0, begin)
        legacy = self.text[legacy_start:begin] if legacy_start >= 0 else ""
        checksum = digest(legacy.encode("utf-8"))
        if source.get("packageNoticeSha256", checksum) != checksum:
            raise ValueError("forge-legacy-notice-hash-mismatch")
        evidence = {"repositoryNotice": package["notice"],
                    "upstreamRepositoryName": package["repositoryName"],
                    "upstreamRepository": package["repository"], "upstreamCommit": package["commit"],
                    "originalSource": self.original,
                    "originalRule": {"startCharacters": begin, "endCharacters": end,
                                     "sha256": source["ruleSha256"]},
                    "legacyPackageNotice": {"startCharacters": legacy_start if legacy_start >= 0 else begin,
                                            "endCharacters": begin, "sha256": checksum},
                    "spanEncoding": "utf-8-sig decoded Unicode code points; slices re-encoded as UTF-8",
                    "licenseReviewStatus": package["licenseReviewStatus"],
                    "permissionStatus": "not-determined"}
        self.store.rules.append({"source": dict(source), "notice": evidence})
        return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path, required=True)
    parser.add_argument("--inventory", type=Path, default=Path(__file__).with_name("inventory.jsonl"))
    parser.add_argument("--cache", type=Path, default=Path(__file__).with_name("cache"))
    parser.add_argument("--output-root", type=Path, required=True)
    args = parser.parse_args()
    # Import definitions only; main/fetch and both converters are never invoked.
    import import_sources as importer
    profile_raw = args.profile.read_bytes()
    profile = json.loads(profile_raw)
    inventory = {}
    def identity(source):
        return source["id"], source["version"], source["path"], source.get("ruleId")
    for line in args.inventory.read_text(encoding="utf-8").splitlines():
        row = json.loads(line)
        if row["status"] == "converted":
            key = identity(row["source"])
            if key in inventory:
                raise ValueError("notice-inventory-duplicate-source")
            inventory[key] = row["source"]
    sources = {source["id"]: source for source in profile["sources"]}
    # An export may never write over its inputs or the frozen product profile.
    output = args.output_root.resolve()
    protected = [args.profile.resolve(), args.inventory.resolve(), Path(__file__).resolve()]
    cache = args.cache.resolve()
    if any(path == output or path.is_relative_to(output) for path in protected) or output == cache or output.is_relative_to(cache) or cache.is_relative_to(output):
        raise ValueError("notice-output-overlaps-inputs")
    store = NoticeStore(output)
    with zipfile.ZipFile(args.cache / "sigma.zip") as sigma, zipfile.ZipFile(args.cache / "yara-forge-full.zip") as forge:
        for source_id, filename in (("sigma", "sigma.zip"), ("yara-forge", "yara-forge-full.zip")):
            if digest((args.cache / filename).read_bytes()) != sources[source_id]["sha256"]:
                raise ValueError("notice-archive-hash-mismatch:" + source_id)
        sigma_prefix = "sigma-" + sources["sigma"]["version"] + "/"
        sigma_license = sigma.read(sigma_prefix + "LICENSE")
        if digest(sigma_license) != sources["sigma"]["licenseSha256"]:
            raise ValueError("notice-sigma-license-hash-mismatch")
        # Forge tool GPL text has its own scope; it never licenses aggregate rules.
        tool_license = Path(__file__).with_name("licenses") / "yara-forge.txt"
        tool_raw = tool_license.read_bytes()
        if digest(tool_raw) != sources["yara-forge"]["licenseSha256"]:
            raise ValueError("notice-forge-tool-license-hash-mismatch")
        store.packages.append({"kind": "forge-tool-only", "notice": store.retain(tool_raw),
                               "licenseScope": sources["yara-forge"]["licenseScope"]})
        members = {}
        for rule in profile["rules"]:
            source = rule["source"]
            if inventory.get(identity(source)) != source:
                raise ValueError("notice-profile-inventory-source-mismatch")
            if source["id"] == "sigma":
                store.sigma(source, sigma.read(sigma_prefix + source["path"]), sigma_license)
                continue
            if source["id"] != "yara-forge":
                raise ValueError("notice-unknown-source")
            member = source["path"]
            if member not in members:
                raw = forge.read(member)
                notices = ForgeNotices(store, raw, member, sources["yara-forge"]["sha256"], importer.YARA_TOKEN)
                tokens = importer.yara_tokens(notices.text)
                spans = {}
                pos = 0
                while pos < len(tokens):
                    if tokens[pos][0] != "rule":
                        pos += 1
                        continue
                    start = pos
                    while start and tokens[start - 1][0] in ("global", "private"):
                        start -= 1
                    name = tokens[pos + 1][0]
                    body = pos + 2
                    while body < len(tokens) and tokens[body][0] != "{":
                        body += 1
                    end, depth = body + 1, 1
                    while end < len(tokens) and depth:
                        depth += (tokens[end][0] == "{") - (tokens[end][0] == "}")
                        end += 1
                    if depth:
                        raise ValueError("notice-unclosed-source-rule:" + name)
                    spans[tokens[start][1]] = name, tokens[end - 1][2]
                    pos = end
                members[member] = notices, spans
            notices, spans = members[member]
            begin = source["sourceOffsetCharacters"]
            name, end = spans[begin]
            if name != source["ruleId"]:
                raise ValueError("notice-source-rule-id-mismatch")
            notices.rule(source, begin, end)
    reference = store.finish(profile["sources"], {"sha256": digest(profile_raw), "ruleCount": len(profile["rules"])})
    print(json.dumps({"outputRoot": str(output), "manifest": reference, "ruleCount": len(store.rules)}))


if __name__ == "__main__":
    main()
