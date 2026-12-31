"""Sigma YAML mapping-sequence delta: real importer, pure values, no import main/publication."""

from pathlib import Path
import sys
import textwrap
import unittest
import zipfile

_DIRECTORY = Path(__file__).resolve().parent
sys.path.insert(0, str(_DIRECTORY))
try:
    import import_sources as converter
finally:
    sys.path.pop(0)


def field(name, *values, mode="equals", all=False, cased=False):
    return {"op": "field", "field": name, "mode": mode, "all": all,
            "cased": cased, "values": list(values)}


def group(op, *args):
    return {"op": op, "args": list(args)}


def source(detection, metadata=""):
    return ("title: Owned sequence\nid: owned-sequence\n" + textwrap.dedent(metadata).lstrip("\n") +
            "logsource:\n  product: windows\n  category: process_creation\ndetection:\n" +
            textwrap.indent(textwrap.dedent(detection).lstrip("\n"), "  "))


class SigmaMappingSequenceTests(unittest.TestCase):
    def test_fields_within_item_are_and_items_are_or(self):
        _, ast = converter.sigma_rule(source("""
            selection:
              - Image|endswith: '\\tool.exe'
                CommandLine|contains|all:
                  - alpha
                  - beta
              - OriginalFileName: 'other.exe'
            condition: selection
        """))
        self.assertEqual(ast, group("or", group("and",
            field("Image", "\\tool.exe", mode="endswith"),
            field("CommandLine", "alpha", "beta", mode="contains", all=True)),
            field("OriginalFileName", "other.exe")))

    def test_related_metadata_continuation_does_not_disable_detection(self):
        rule, ast = converter.sigma_rule(source("""
            selection:
              - Image: alpha
              - CommandLine: beta
            condition: selection
        """, """
            related:
              - id: owned-a
                type: similar
              - id: owned-b
                type: derived
        """))
        self.assertEqual(rule["related"], [{"id": "owned-a", "type": "similar"},
                                           {"id": "owned-b", "type": "derived"}])
        self.assertEqual(ast, group("or", field("Image", "alpha"), field("CommandLine", "beta")))

    def test_nested_lists_and_explicit_map_items(self):
        _, ast = converter.sigma_rule(source("""
            selection:
              -
                - Image: alpha
                  CommandLine: beta
                - Image: gamma
              -
                Image: delta
            condition: selection
        """))
        self.assertEqual(ast, group("or", group("or", group("and", field("Image", "alpha"),
            field("CommandLine", "beta")), field("Image", "gamma")), field("Image", "delta")))

    def test_compact_nested_sequence_and_empty_item_identity(self):
        self.assertEqual(converter.yaml_subset("values:\n  - - alpha\n    - beta\n  -\n  - gamma\n"),
                         {"values": [["alpha", "beta"], None, "gamma"]})

    def test_indentless_value_sequence_and_next_map_field(self):
        self.assertEqual(converter.yaml_subset("items:\n- id: a\n  type: similar\nother: kept\n"),
                         {"items": [{"id": "a", "type": "similar"}], "other": "kept"})
        _, ast = converter.sigma_rule(source("""
            selection:
              Image:
              - alpha
              - beta
              CommandLine: gamma
            condition: selection
        """))
        self.assertEqual(ast, group("and", field("Image", "alpha", "beta"), field("CommandLine", "gamma")))

    def test_scalar_list_items_do_not_become_maps_from_quoted_colons(self):
        data = converter.yaml_subset("items:\n  - 'key: value'\n  - https://example.invalid/a:b#c\n  - C:\\Owned\\file\n")
        self.assertEqual(data["items"], ["key: value", "https://example.invalid/a:b#c", "C:\\Owned\\file"])

    def test_quoted_keys_colons_comments_and_single_quote_escapes(self):
        _, ast = converter.sigma_rule(source("""
            selection:
              - 'Field:Name': 'a: b # literal' # outside
                "CommandLine|contains": 'it''s # a string'
              - Image: don't # plain apostrophe does not open a quote
            condition: selection
        """))
        self.assertEqual(ast, group("or", group("and", field("Field:Name", "a: b # literal"),
            field("CommandLine", "it's # a string", mode="contains")), field("Image", "don't")))

    def test_plain_and_quoted_continuations_keep_yaml_folding(self):
        data = converter.yaml_subset("""description: first
  second

  third
items:
  - field: 'first
      second

      third'
    other: "first
      second"
""")
        self.assertEqual(data, {"description": "first second\nthird", "items": [
            {"field": "first second\nthird", "other": "first second"}]})

    def test_plain_continued_condition_goes_to_original_condition_parser(self):
        _, ast = converter.sigma_rule(source("""
            first:
              - Image: alpha
              - Image: beta
            second:
              CommandLine: gamma
            condition: first and
              second
        """))
        self.assertEqual(ast, group("and", group("or", field("Image", "alpha"), field("Image", "beta")),
                                    field("CommandLine", "gamma")))

    def test_detection_scalar_continuation_keeps_one_value(self):
        _, ast = converter.sigma_rule(source("""
            selection:
              - CommandLine|contains: alpha
                  beta
                Image: kept
            condition: selection
        """))
        self.assertEqual(ast, group("and", field("CommandLine", "alpha beta", mode="contains"),
                                    field("Image", "kept")))

    def test_unicode_separator_is_data_not_a_physical_line_break(self):
        self.assertEqual(converter.yaml_subset("value: alpha\u2028beta\n"), {"value": "alpha\u2028beta"})
        with self.assertRaisesRegex(ValueError, "yaml-nonprintable-character"):
            converter.yaml_subset("value: alpha\x00beta\n")

    def test_existing_single_map_scalars_and_quoted_keywords_are_unchanged(self):
        _, ast = converter.sigma_rule(source("""
            selection:
              Image|endswith|cased: alpha
              CommandLine:
                - 'true'
                - true
                - false
                - null
                - 'null'
                - 42
            condition: selection
        """))
        self.assertEqual(ast, group("and", field("Image", "alpha", mode="endswith", cased=True),
            field("CommandLine", "true", "true", "false", None, "null", 42)))

    def test_metadata_blocks_stay_marked_and_never_become_detection_literals(self):
        for marker in ("|", "|-", "|+", ">", ">-", ">+"):
            with self.subTest(marker=marker):
                metadata = "related:\n  - id: owned\n    note: " + marker + "\n      display\n      only\n"
                rule, ast = converter.sigma_rule(source("selection:\n  Image: alpha\ncondition: selection\n", metadata))
                self.assertIsInstance(rule["related"][0]["note"], converter.MetadataBlockScalar)
                self.assertEqual(ast, field("Image", "alpha"))
                with self.assertRaisesRegex(ValueError, "sigma-block-scalar-value"):
                    converter.sigma_rule(source("selection:\n  - Image: " + marker + "\n      alpha\ncondition: selection\n"))
        with self.assertRaisesRegex(ValueError, "sigma-block-scalar-condition"):
            converter.sigma_rule(source("selection:\n  Image: alpha\ncondition: >\n  selection\n"))

    def test_duplicate_keys_rejected_at_each_mapping_level(self):
        cases = (
            "items:\n  - id: a\n    id: b\n",
            "items:\n  - id: a\n    'id': b\n",
            "items:\n  - nested:\n      Image: a\n      Image: b\n",
            "Image: a\nImage: b\n",
        )
        for text in cases:
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "yaml-duplicate-key"):
                converter.yaml_subset(text)

    def test_invalid_indentation_unclosed_quotes_and_unsupported_yaml_rejected(self):
        cases = (
            "items:\n  - id: a\n     type: b\n",
            "value: a\n  child: b\n",
            "value: a # ended\n  continuation\n",
            "value: 'unclosed\nnext: item\n",
            "value: 'closed' trailing\n",
            'value: "bad\\q"\n',
            'value: "first\\\n  second"\n',
            "value: [a, b]\n",
            "value: {id: a}\n",
            "value: *alias\n",
            "value: &anchor x\n",
            "value: !tag x\n",
            "<<:\n  id: a\n",
            "value: |2\n  unsupported\n",
            "value: >+2\n  unsupported\n",
            "value:\n\t- bad\n",
            "value: x\n---\nother: y\n",
            "  root: indented\n",
            "value: True\n",
            "value: 0x20\n",
            "value: 1.25\n",
            "value: 1.25e2\n",
        )
        for text in cases:
            with self.subTest(text=text), self.assertRaises(ValueError):
                converter.yaml_subset(text)

    def test_keywords_mixed_selection_and_nested_field_values_stay_unsupported(self):
        for selection in (
            "selection:\n  - 'keyword: literal'\n",
            "selection:\n  - Image: alpha\n  - keyword\n",
            "selection:\n  Image:\n    nested: value\n",
            "selection:\n  Image:\n    - - nested\n",
        ):
            with self.subTest(selection=selection), self.assertRaisesRegex(ValueError, "sigma-(keyword-search|value-type)"):
                converter.sigma_rule(source(selection + "condition: selection\n"))

    def test_runtime_expected_value_boundaries_rejected_before_package_loading(self):
        for modifier in ("contains", "startswith", "endswith"):
            with self.subTest(modifier=modifier), self.assertRaisesRegex(ValueError, "sigma-null-mode"):
                converter.sigma_rule(source("selection:\n  - Image|" + modifier + ": null\ncondition: selection\n"))
        for key in ("|contains", "", "   "):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "sigma-empty-field"):
                converter.sigma_selection({key: "alpha"})
        for integer in (-(1 << 63) - 1, 1 << 64):
            with self.subTest(integer=integer):
                with self.assertRaisesRegex(ValueError, "yaml-integer-range"):
                    converter.sigma_rule(source("selection:\n  - CommandLine: " + str(integer) + "\ncondition: selection\n"))
                with self.assertRaisesRegex(ValueError, "sigma-integer-range"):
                    converter.sigma_selection({"CommandLine": integer})
        self.assertEqual(converter.sigma_selection({"CommandLine": [-(1 << 63), (1 << 64) - 1]}),
                         field("CommandLine", -(1 << 63), (1 << 64) - 1))
        with self.assertRaisesRegex(ValueError, "yaml-invalid-unicode"):
            converter.sigma_rule(source('selection:\n  - CommandLine: "\\uD800"\ncondition: selection\n'))
        with self.assertRaisesRegex(ValueError, "sigma-value-unicode"):
            converter.sigma_selection({"CommandLine": "\ud800"})
        with self.assertRaisesRegex(ValueError, "sigma-field-unicode"):
            converter.sigma_selection({"\ud800": "alpha"})
        self.assertEqual(converter.yaml_subset('value: "\\uD83D\\uDE00"\n'), {"value": "😀"})

    def test_pinned_local_mapping_sequences_without_import_main(self):
        cached = _DIRECTORY / "cache" / "sigma.zip"
        if not cached.exists():
            self.skipTest("local pinned archive unavailable; no network fallback")
        prefix = "sigma-" + converter.SIGMA + "/"
        paths = (
            "rules-threat-hunting/windows/process_creation/proc_creation_win_attrib_system.yml",
            "rules-threat-hunting/windows/process_creation/proc_creation_win_7zip_password_extraction.yml",
        )
        with zipfile.ZipFile(cached) as archive:
            for path in paths:
                with self.subTest(path=path):
                    rule, ast = converter.sigma_rule(archive.read(prefix + path).decode("utf-8-sig"))
                    self.assertIsInstance(rule["detection"]["selection_img"], list)
                    self.assertEqual(ast["op"], "atleast")
                    self.assertEqual(ast["count"], 2)
                    if "attrib_system" in path:
                        self.assertEqual(rule["related"], [{"id": "efec536f-72e8-4656-8960-5e85d091345b",
                                                            "type": "similar"}])


if __name__ == "__main__":
    unittest.main()
