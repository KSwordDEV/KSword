"""Compare neutral Sigma YAML to the exact data consumed by the native fixture."""

import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
try:
    import import_sources as converter
finally:
    sys.path.pop(0)

MODULE = "  module:\n    ImageLoaded|endswith: '\\Palette.dll'\n"
HOST = "  host:\n    Image|endswith: '\\Editor.exe'\n"


def convert(selection, condition, category="image_load", product="windows", extra=""):
    return converter.sigma_rule(
        f"title: Owned\nlogsource:\n  product: {product}\n  category: {category}\n{extra}"
        f"detection:\n{selection}  condition: {condition}\n")


class SigmaImageLoadTests(unittest.TestCase):
    def test_loader_fixture_preserves_all_operands_and_source_categories(self):
        path = HERE.parents[1] / "behavior_analysis_validation/rules/OwnedSigmaImageLoad.json"
        rows = json.loads(path.read_text(encoding="utf-8"))["rules"]
        cases = (convert(MODULE, "module"), convert(MODULE + HOST, "module and not host"),
                 convert(HOST, "host", category="process_creation"))
        self.assertEqual(len(rows), len(cases))
        for expected, (rule, ast) in zip(rows, cases):
            with self.subTest(id=expected["ruleId"]):
                self.assertEqual(rule["logsource"], expected["source"]["logsource"])
                self.assertEqual(ast, expected["ast"])
                self.assertEqual(sorted(set(converter.sigma_fields(ast))), expected["fields"])

    def test_unused_module_selection_cannot_authorize_unrelated_fields(self):
        for selection in (HOST, MODULE + HOST):
            with self.assertRaisesRegex(ValueError, "sigma-image-load-without-loaded-path"):
                convert(selection, "host")

    def test_other_log_sources_and_unsupported_modifiers_still_rejected(self):
        for options in ({"product": "linux"}, {"category": "driver_load"},
                        {"category": "file_access"}, {"extra": "  service: other\n"}):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, "sigma-logsource-not-mapped"):
                convert(MODULE, "module", **options)
        with self.assertRaisesRegex(ValueError, "sigma-file-event-without-target-filename"):
            convert(MODULE, "module", category="file_event")
        with self.assertRaisesRegex(ValueError, "sigma-modifier"):
            convert(MODULE.replace("|endswith", "|re"), "module")


if __name__ == "__main__":
    unittest.main()
