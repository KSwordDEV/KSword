"""Neutral declarations only. Check the production converter's actual IR."""

from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    import import_sources as converter
finally:
    sys.path.pop(0)


def convert(declarations, condition="all of them"):
    text = "rule Owned { strings: " + declarations + " condition: " + condition + " }"
    return converter.yara_rule(converter.yara_tokens(text))


def leaf(identifier):
    return {"op": "string", "id": identifier}


def variants(*ids):
    return {"op": "or", "args": [leaf(name) for name in ids]}


class HexJumpTests(unittest.TestCase):
    def test_fixed_and_equal_distances_keep_original_identity(self):
        for jump in ("[2]", "[2-2]", "[ 2 /* gap */ - 2 ]"):
            with self.subTest(jump=jump):
                strings, original, ast = convert(f"$word = {{ 4? {jump} ?a 42 }}", "$word")
                self.assertEqual(strings, [{"id": "$word", "hex": "4?" "????" "?a42",
                                            "ascii": True, "wide": False, "nocase": False, "fullword": False}])
                self.assertEqual(original, "$word")
                self.assertEqual(ast, leaf("$word"))

    def test_closed_jumps_include_both_endpoints_and_all_combinations(self):
        strings, _, ast = convert("$pair = { 41 [0-1] 42 [1-2] 43 }", "not $pair")
        self.assertEqual([item["hex"] for item in strings], [
            "4142??43", "4142????43", "41??42??43", "41??42????43"])
        ids = ["$pair", "$__ksword_jump_1_2", "$__ksword_jump_1_3", "$__ksword_jump_1_4"]
        self.assertEqual([item["id"] for item in strings], ids)
        self.assertEqual(ast, {"op": "not", "args": [variants(*ids)]})

    def test_each_declaration_contributes_one_vote_even_if_multiple_lengths_match(self):
        declarations = '$a = { 41 [1-3] 42 } $b = "Paper"'
        first = variants("$a", "$__ksword_jump_1_2", "$__ksword_jump_1_3")
        for condition, count in (("all of them", 2), ("2 of ($*)", 2), ("any of them", 1),
                                 ("2 of ($a*, $b, $a)", 2), ("0 of them", 0)):
            with self.subTest(condition=condition):
                _, _, ast = convert(declarations, condition)
                expected = {"op": "atleast", "count": count or 1, "args": [first, leaf("$b")]}
                if count == 0:
                    expected = {"op": "not", "args": [expected]}
                self.assertEqual(ast, expected)

    def test_anonymous_globs_and_later_source_name_collisions(self):
        declarations = '$ = { 41 [0-1] 42 } $__ksword_jump_1_2 = "Text" $ = { 43 [1] 44 }'
        strings, _, ast = convert(declarations, "all of them and any of ($__ksword_jump_*)")
        ids = ["$__ksword_anonymous_1", "$__ksword_jump_1_2_", "$__ksword_jump_1_2", "$__ksword_anonymous_3"]
        self.assertEqual([item["id"] for item in strings], ids)
        self.assertEqual(ast, {"op": "and", "args": [
            {"op": "atleast", "count": 3, "args": [variants(*ids[:2]), leaf(ids[2]), leaf(ids[3])]},
            {"op": "atleast", "count": 1, "args": [leaf(ids[2])]}]})

    def test_repeated_source_references_preserve_the_same_disjunction(self):
        _, _, ast = convert("$pair = { 41 [1-2] 42 }", "$pair or not $pair")
        pair = variants("$pair", "$__ksword_jump_1_2")
        self.assertEqual(ast, {"op": "or", "args": [pair, {"op": "not", "args": [pair]}]})

    def test_file_size_read_and_negation_stay_in_place(self):
        _, _, ast = convert('$ = { 41 [1-2] 42 }', 'uint8(0) == 65 and (filesize < 1KB or not any of them)')
        self.assertEqual(ast["op"], "and")
        self.assertEqual(ast["args"][0], {"op": "read-uint", "format": "uint8", "offset": 0,
                                          "comparison": "==", "value": 65})
        self.assertEqual(ast["args"][1], {"op": "or", "args": [
            {"op": "file-size", "comparison": "<", "value": 1024},
            {"op": "not", "args": [{"op": "atleast", "count": 1,
                "args": [variants("$__ksword_anonymous_1", "$__ksword_jump_1_2")]}]}]})

    def test_unsupported_or_malformed_forms_never_drop_a_constraint(self):
        for body in ("[1] 41", "41 [2]", "41 [1] [2] 42", "41 [1-] 42", "41 [-] 42", "41 [0] 42",
                     "41 [2-1] 42", "41 [1 2] 42", "41 [1-2 42", "4 [1] 1", "4 ? [2] 43",
                     "41 [1] (42 | )", "41 [1] ~42", "41 [0x01] 42"):
            with self.subTest(body=body), self.assertRaises(ValueError):
                convert("$a = { " + body + " }")
        with self.assertRaisesRegex(ValueError, "yara-string-modifier"):
            convert("$a = { 41 [1] 42 } wide")
        for condition in ("any of ($a, $__ksword_jump_1_2)", "any of ($a, $missing*)", "$a at 0",
                          "all of ($a,)", "any of ($a, 2)", "any of ($a, OtherRule)",
                          "#a > 1", "@a[1] == 0", "$a or OtherRule", "for any of them : ($)"):
            with self.subTest(condition=condition), self.assertRaises(ValueError):
                convert("$a = { 41 [1-2] 42 }", condition)
        with self.assertRaisesRegex(ValueError, "yara-sections"):
            converter.yara_rule(converter.yara_tokens("rule Owned { condition: OtherRule }"))

    def test_declaration_and_rule_costs_are_checked_before_enumeration(self):
        cases = [
            ("$a = { 41 [1-17] 42 [1-17] 43 }", "all of them", "declaration"),
            ("$a = { 41 [65535] 42 }", "all of them", "declaration"),
            ("$a = { 41 [" + "9" * 5000 + "] 42 }", "all of them", "declaration"),
            ("$ = { 41 [1-8] 42 } " * 65, "all of them", "rule"),
            ("$ = { 41 [53000] 42 } " * 5, "all of them", "rule"),
            ("$a = { 41 [1-8] 42 }", " or ".join(["$a"] * 513), "rule"),
        ]
        with patch.object(converter.HexJumps, "patterns", side_effect=AssertionError("premature expansion")):
            for declarations, condition, scope in cases:
                with self.subTest(scope=scope), self.assertRaisesRegex(ValueError, f"yara-hex-jump-{scope}-limit"):
                    convert(declarations, condition)


if __name__ == "__main__":
    unittest.main()
