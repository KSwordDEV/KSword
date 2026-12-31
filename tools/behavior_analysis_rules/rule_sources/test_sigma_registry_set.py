"""Neutral registry value names only. No registry access or data collection."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import import_sources as converter
finally:
    sys.path.pop(0)


TARGET = "  selection:\n    TargetObject|endswith: '\\Owned\\Palette'\n"
DATA = "  content:\n    Details: Blue\n"
ACTOR = "  actor:\n    Image|endswith: '\\Editor.exe'\n"


def convert(fields=TARGET, condition="selection", category="registry_set", product="windows", extra=""):
    return converter.sigma_rule(
        f"title: Owned\nlogsource:\n  product: {product}\n  category: {category}\n{extra}"
        f"detection:\n{fields}  condition: {condition}\n")


class SigmaRegistrySetTests(unittest.TestCase):
    def test_target_value_path_and_category(self):
        rule, ast = convert()
        self.assertEqual(rule["logsource"], {"product": "windows", "category": "registry_set"})
        self.assertEqual(ast, {"op": "field", "field": "TargetObject", "mode": "endswith",
                               "all": False, "cased": False, "values": [r"\Owned\Palette"]})
        _, negated = convert(condition="not selection")
        self.assertEqual(negated, {"op": "not", "args": [ast]})

    def test_keep_unavailable_content_and_actor_under_not(self):
        _, ast = convert(TARGET + DATA + ACTOR, "selection and not (content or actor)")
        self.assertEqual(ast, {"op": "and", "args": [convert()[1],
            {"op": "not", "args": [{"op": "or", "args": [
                {"op": "field", "field": "Details", "mode": "equals", "all": False,
                 "cased": False, "values": ["Blue"]},
                {"op": "field", "field": "Image", "mode": "endswith", "all": False,
                 "cased": False, "values": [r"\Editor.exe"]}]}]}]})

    def test_no_field_alias_and_no_unused_target(self):
        for fields, condition in ((DATA, "content"), (TARGET + DATA, "not content"),
                                  (TARGET.replace("TargetObject", "KeyName"), "selection"),
                                  (TARGET.replace("TargetObject", "ValueName"), "selection")):
            with self.subTest(fields=fields), self.assertRaisesRegex(
                    ValueError, "sigma-registry-set-without-target-object"):
                convert(fields, condition)

    def test_no_implicit_other_operations_or_unsupported_modifiers(self):
        for options in ({"product": "linux"}, {"category": "registry_event"},
                        {"category": "registry_delete"}, {"extra": "  service: other\n"}):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, "sigma-logsource-not-mapped"):
                convert(**options)
        with self.assertRaisesRegex(ValueError, "sigma-modifier"):
            convert(TARGET.replace("|endswith", "|re"))


if __name__ == "__main__":
    unittest.main()
