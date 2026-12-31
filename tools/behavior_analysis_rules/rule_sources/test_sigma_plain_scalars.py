"""Neutral Sigma YAML values through the real converter. No inventory or publication."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import import_sources as converter
finally:
    sys.path.pop(0)


RULE = """title: Arts & Crafts
description: Files *.txt # outside
logsource:
  category: process_creation
  product: windows
detection:
  first:
    Image: label & value
  second:
    CommandLine|contains|all:
      - files *.txt
      - note !important
"""


class SigmaPlainScalarTests(unittest.TestCase):
    def test_indicators_inside_plain_text_preserve_metadata_and_values(self):
        rule, ast = converter.sigma_rule(RULE + """  condition: first and second
falsepositives:
  - Colors & shapes
""")
        self.assertEqual(rule["title"], "Arts & Crafts")
        self.assertEqual(rule["description"], "Files *.txt")
        self.assertEqual(rule["falsepositives"], ["Colors & shapes"])
        self.assertEqual(ast, {"op": "and", "args": [
            {"op": "field", "field": "Image", "mode": "equals", "all": False,
             "cased": False, "values": ["label & value"]},
            {"op": "field", "field": "CommandLine", "mode": "contains", "all": True,
             "cased": False, "values": ["files *.txt", "note !important"]},
        ]})

    def test_condition_below_key_uses_existing_expression_parser(self):
        rule, ast = converter.sigma_rule(RULE + """  condition:
    # the first line starts below the key
    first and
    (
      1 of sec*
      or
      not first
    ) # outside
level: low
""")
        folded = "first and ( 1 of sec* or not first )"
        self.assertEqual(rule["detection"]["condition"], folded)
        self.assertEqual(rule["level"], "low")
        self.assertEqual(ast, converter.sigma_rule(RULE + "  condition: " + folded)[1])
        with self.assertRaisesRegex(ValueError, "condition-unsupported-token:missing"):
            converter.sigma_rule(RULE + "  condition:\n    first and\n    missing\n")

    def test_below_key_and_dash_keep_folding_types_and_siblings(self):
        self.assertEqual(converter.yaml_subset("""items:
  -
    Arts
    & crafts

    notes # outside
  -
    42
  -
    '*literal'
  -
  - final
flag:
  true
empty:
other: kept
"""), {"items": ["Arts & crafts\nnotes", 42, "*literal", None, "final"],
       "flag": True, "empty": None, "other": "kept"})

    def test_node_properties_and_aliases_still_rejected_at_node_start(self):
        for token in ("&name value", "*name", "!tag value"):
            for prefix in ("key: ", "key:\n  ", "items:\n  - ", "items:\n  -\n    "):
                with self.subTest(prefix=prefix, token=token), self.assertRaisesRegex(
                        ValueError, "yaml-anchor-tag-alias"):
                    converter.yaml_subset(prefix + token + "\n")

    def test_indented_scalar_does_not_consume_an_invalid_child_or_unknown_syntax(self):
        for child in ("first\n  second: value", "first\n  - second",
                      "first # ended\n  second", "[one, two]", "0x20", "'unclosed"):
            with self.subTest(child=child), self.assertRaises(ValueError):
                converter.yaml_subset("key:\n  " + child + "\n")
        with self.assertRaisesRegex(ValueError, "yaml-unsupported-scalar"):
            converter.sigma_rule(RULE + "  condition:\n    |\n      first\n")


if __name__ == "__main__":
    unittest.main()
