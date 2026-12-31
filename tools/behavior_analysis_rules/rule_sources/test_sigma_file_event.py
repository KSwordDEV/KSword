"""Neutral Windows file creation conditions for the production Sigma importer."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import import_sources as converter
finally:
    sys.path.pop(0)


TARGET = "  file:\n    TargetFilename|endswith: '\\Palette.txt'\n"
ACTOR = "  actor:\n    Image|endswith: '\\Editor.exe'\n"


def convert(selection=TARGET, condition="file", category="file_event", product="windows", extra=""):
    return converter.sigma_rule(
        f"title: Owned\nlogsource:\n  product: {product}\n  category: {category}\n{extra}"
        f"detection:\n{selection}  condition: {condition}\n")


class SigmaFileEventTests(unittest.TestCase):
    def test_only_file_creation_target(self):
        rule, ast = convert()
        self.assertEqual(rule["logsource"], {"product": "windows", "category": "file_event"})
        self.assertEqual(ast, {"op": "field", "field": "TargetFilename", "mode": "endswith",
                               "all": False, "cased": False, "values": [r"\Palette.txt"]})

    def test_unavailable_actor_is_not_discarded_under_negation(self):
        _, ast = convert(TARGET + ACTOR, "file and not actor")
        self.assertEqual(ast, {"op": "and", "args": [convert()[1], {
            "op": "not", "args": [{"op": "field", "field": "Image", "mode": "endswith",
                                    "all": False, "cased": False, "values": [r"\Editor.exe"]}]}]})

    def test_unreferenced_target_and_display_alias_do_not_qualify(self):
        for selection, condition in ((ACTOR, "actor"), (TARGET + ACTOR, "actor"),
                                     (TARGET.replace("TargetFilename", "FileName"), "file")):
            with self.subTest(selection=selection), self.assertRaisesRegex(
                    ValueError, "sigma-file-event-without-target-filename"):
                convert(selection, condition)

    def test_other_sources_and_unsupported_modifiers_are_rejected(self):
        for options in ({"product": "linux"}, {"category": "file_access"}, {"category": "file_delete"},
                        {"extra": "  service: other\n"}):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, "sigma-logsource-not-mapped"):
                convert(**options)
        with self.assertRaisesRegex(ValueError, "sigma-modifier"):
            convert(TARGET.replace("|endswith", "|re"))


if __name__ == "__main__":
    unittest.main()
