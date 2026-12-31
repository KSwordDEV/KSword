"""Compare an offline IR candidate against the immutable source inventory."""

from collections import Counter
import hashlib
import json
import re


def candidate_destination(cache, name):
    # A component, never a path. Refuse aliasing through a junction or symlink.
    if not re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", name):
        raise ValueError("invalid-candidate-name")
    if name in {"con", "prn", "aux", "nul"} or re.fullmatch(r"(?:com|lpt)[0-9]", name):
        raise ValueError("invalid-candidate-name")
    if not cache.is_dir() or cache.resolve() != cache.absolute():
        raise ValueError("candidate-cache-unavailable")
    target = cache / name
    if target.exists() or target.is_symlink() or target.resolve() != target.absolute():
        raise ValueError("candidate-already-exists")
    return target


def read_pins(path, sigma, forge, release, forge_sha):
    lock = json.loads(path.read_bytes())
    sources = lock["sources"]
    pins = {item["id"]: item for item in sources}
    if (lock.get("schemaVersion") != 1 or len(sources) != 2 or set(pins) != {"sigma", "yara-forge"}
            or pins["sigma"]["version"] != sigma or pins["yara-forge"]["version"] != forge
            or pins["yara-forge"]["release"] != release or pins["yara-forge"]["sha256"] != forge_sha):
        raise ValueError("candidate-source-lock-mismatch")
    for item in sources:
        for field in ("sha256", "licenseSha256"):
            if not re.fullmatch("[0-9a-f]{64}", item[field]):
                raise ValueError("candidate-source-digest-invalid")
    return pins


def _coordinate(source):
    # A Sigma file can acquire its ruleId only after it becomes convertible.
    # The Forge inventory instead describes many declarations in a single file.
    key = (source["id"], source["version"], source["path"], source["fileSha256"])
    if source["id"] == "sigma":
        return key
    if source["id"] == "yara-forge":
        return key + (source["ruleId"], source["ruleSha256"], source["sourceOffsetCharacters"])
    raise ValueError("candidate-unknown-source")


def inventory_delta(path, inventory):
    raw = path.read_bytes()
    baseline = {}
    for line in raw.splitlines():
        old = json.loads(line)
        key = _coordinate(old["source"])
        if key in baseline:
            raise ValueError("candidate-duplicate-baseline-row")
        baseline[key] = old
    stats = {name: {"retained": 0, "added": 0, "stillUnsupported": 0, "lost": 0,
                    "addedByPriorReason": Counter()} for name in ("sigma", "yara-forge")}
    lost = []
    for row in inventory:
        source = row["source"]
        prior = baseline.pop(_coordinate(source), None)
        if prior is None:
            raise ValueError("candidate-new-or-duplicate-coordinate")
        if {prior["status"], row["status"]} - {"converted", "unsupported"}:
            raise ValueError("candidate-unknown-conversion-state")
        result = stats[source["id"]]
        if prior["status"] == "converted":
            if row["status"] == "converted" and prior["source"]["ruleId"] == source.get("ruleId"):
                result["retained"] += 1
            else:
                result["lost"] += 1
                lost.append({"source": source["id"], "path": source["path"],
                             "ruleId": prior["source"]["ruleId"], "reason": row.get("reason", "identity-changed")})
        elif row["status"] == "converted":
            result["added"] += 1
            result["addedByPriorReason"][prior["reason"].partition(":")[0]] += 1
        else:
            result["stillUnsupported"] += 1
    if baseline:
        raise ValueError("candidate-missing-coordinate")
    return {"schemaVersion": 1, "scope": "research-only", "baselineInventorySha256": hashlib.sha256(raw).hexdigest(),
            "counts": stats, "lostConversions": lost}
