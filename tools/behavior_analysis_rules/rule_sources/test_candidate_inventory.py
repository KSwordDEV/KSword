"""In-memory checks for offline candidate provenance and output boundaries."""

import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    from candidate_inventory import candidate_destination, inventory_delta, read_pins
finally:
    sys.path.pop(0)


def row(kind="sigma", converted=False, identifier="id", offset=0):
    source = dict(id=kind, version="1", path="input", fileSha256="1" * 64)
    if converted or kind == "yara-forge":
        source.update(ruleId=identifier)
    if kind == "yara-forge":
        source.update(ruleSha256="2" * 64, sourceOffsetCharacters=offset)
    return dict(source=source, status="converted" if converted else "unsupported", reason="before:detail")


def memory_file(*rows):
    result = Mock()
    result.read_bytes.return_value = b"\n".join(json.dumps(item).encode() for item in rows)
    return result


class CandidateInventoryTests(unittest.TestCase):
    def test_destination_is_new_child_only(self):
        for invalid in ("", ".", "..", "a/../b", "a\\b", "x:y", "con", "lpt1", "a.", "x" * 49):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "invalid-candidate-name"):
                candidate_destination(HERE, invalid)
        with self.assertRaisesRegex(ValueError, "already-exists"):
            candidate_destination(HERE, "licenses")
        self.assertEqual(candidate_destination(HERE, "unit-test-unwritten"), HERE / "unit-test-unwritten")

    def test_offline_pins(self):
        sources = [dict(id=key, version="commit", release="tag", sha256="1" * 64, licenseSha256="2" * 64)
                   for key in ("sigma", "yara-forge")]
        lock = dict(schemaVersion=1, sources=sources)
        self.assertEqual(read_pins(memory_file(lock), "commit", "commit", "tag", "1" * 64)["sigma"], sources[0])
        with self.assertRaisesRegex(ValueError, "source-lock-mismatch"):
            read_pins(memory_file(lock), "other", "commit", "tag", "1" * 64)
        sources[0]["licenseSha256"] = ""
        with self.assertRaisesRegex(ValueError, "digest-invalid"):
            read_pins(memory_file(lock), "commit", "commit", "tag", "1" * 64)

    def test_add_retention_and_unconverted(self):
        baseline = memory_file(row(), row("yara-forge", True), row("yara-forge", offset=1))
        result = inventory_delta(baseline, [row("yara-forge", offset=1), row(converted=True), row("yara-forge", True)])
        self.assertEqual(result["counts"]["sigma"]["addedByPriorReason"], {"before": 1})
        self.assertEqual(result["counts"]["yara-forge"]["retained"], 1)
        self.assertEqual(result["counts"]["yara-forge"]["stillUnsupported"], 1)
        self.assertFalse(result["lostConversions"])

    def test_loss_is_never_a_new_rule(self):
        initial = memory_file(row(converted=True))
        for replacement in [row(), row(converted=True, identifier="renamed")]:
            result = inventory_delta(initial, [replacement])
            self.assertEqual(result["lostConversions"][0]["ruleId"], "id")
            self.assertEqual(result["counts"]["sigma"]["added"], 0)

    def test_source_coordinate_requires_exactly_one_row(self):
        for initial, current in [([row(), row()], [row()]), ([row()], []), ([row()], [row(), row()]),
                                 ([row("yara-forge")], [row("yara-forge", offset=3)])]:
            with self.assertRaises(ValueError):
                inventory_delta(memory_file(*initial), current)


if __name__ == "__main__":
    unittest.main()
