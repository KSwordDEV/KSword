"""Copy retained fixed upstream texts into the offline notices sidecar.

Associations identify the source being documented, not a grant of permission.
Existing research indexes and bytes are read locally; this module never fetches.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path


REVIEW = Path(__file__).resolve().parent.parent / "license_review"
SIGMA = "635f1c3ae68b35600caa2868b03edf44345e2ffb"
DRL_SHA256 = "d5f4c36a0528e01cfdd9e4fc60879201d3af49b41c520200643d321fe53da5f9"
# Fixed Forge header identities already recorded in license_review/followup.md.
HEADERS = {
    "kevoreilly/CAPEv2": "dcecef8242092dd4be95d644e2420bc1af055892468936690ff5f18f550a264c",
    "craiu/yararules": "8feed7857f5d5c8bb4e9862c76efb3fe85517ec3a7a36f4dc702dd3b1ff09c51",
    "Neo23x0/signature-base": "7530ac6488035c90a09c4d33c61d8336fa7881dbf85b00366d8378fb4bea0a35",
    "embee-research/Yara-detection-rules": "a7995471743a1ada80d675560b1639987d3c71b9aef1c6ab24f20f9d225f594a",
    "avast/ioc": "ddeb02811220021a1b0a7822b767ee709ad3ffae57572039b34c5f8d63388b3d",
}


def retain_supplemental_notices(store, sources):
    source_versions = {source["id"]: source["version"] for source in sources}
    headers = {package["notice"]["sha256"]: package for package in store.packages
               if package["kind"] == "repository-header"}
    materials = []
    for directory in ("upstream_20261202", "readme_texts_20261204"):
        root = REVIEW / directory
        index = json.loads((root / "sources.json").read_bytes())
        for fact in index["sources"]:
            repository = fact["repository"]
            if repository in ("SigmaHQ/sigma", "SigmaHQ/Detection-Rule-License"):
                if source_versions.get("sigma") != SIGMA:
                    continue
                binding = {"sourceId": "sigma", "sourceVersion": SIGMA,
                           "sourceFactId": "sigma"}
            else:
                header_sha = HEADERS.get(repository)
                package = headers.get(header_sha)
                if (package is None or package["commit"] != fact["commit"]
                        or "yara-forge" not in source_versions):
                    continue
                binding = {"sourceId": "yara-forge",
                           "sourceVersion": source_versions["yara-forge"],
                           "sourceFactId": "forge-header:" + header_sha,
                           "repositoryNoticeSha256": header_sha,
                           "upstreamCommit": package["commit"]}
            raw = (root / fact["localFile"]).read_bytes()
            if (len(raw) != fact["byteLength"]
                    or hashlib.sha256(raw).hexdigest() != fact["sha256"]
                    or hashlib.sha1(b"blob " + str(len(raw)).encode("ascii")
                                    + b"\0" + raw).hexdigest() != fact["githubBlobSha1"]):
                raise ValueError("supplemental-notice-source-mismatch:" + fact["localFile"])
            material = {"binding": binding, "notice": store.retain(raw),
                        "upstream": {key: value for key, value in fact.items() if key != "localFile"},
                        "legalAssessment": "not-performed"}
            if repository == "SigmaHQ/Detection-Rule-License":
                # 历史全文同对象关系已证；目标 Sigma 提交仍未指定外仓版本，不据此授予许可。
                material["scope"] = "DRL 1.1 historical text identity established (blob 6475b1511fb96c2d3ac9fd9c1d8340032cc30488, 1896 bytes); target Sigma commit does not explicitly pin an external DRL commit, tag or checksum"
            else:
                material["scope"] = "Fixed upstream original; per-rule applicability and rights chain remain unresolved"
            if repository == "avast/ioc":
                material["referenceTextSha256"] = DRL_SHA256
                material["referenceScope"] = "DRL 1.1 reference text supplied separately; README link does not pin its historical commit"
            materials.append(material)
    return materials
