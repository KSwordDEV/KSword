"""Anonymous YARA declarations: pure converter inputs, no import main or engine."""

from pathlib import Path
import sys
import unittest


_SOURCE_DIRECTORY = str(Path(__file__).resolve().parent)
sys.path.insert(0, _SOURCE_DIRECTORY)
try:
    import import_sources as converter
finally:
    sys.path.pop(0)


def leaf(identifier):
    return {"op": "string", "id": identifier}


def threshold(count, *identifiers):
    return {"op": "atleast", "count": count,
            "args": [leaf(identifier) for identifier in identifiers]}


def pattern(identifier, hex_text, **flags):
    return {"id": identifier, "hex": hex_text, "ascii": flags.get("ascii", True),
            "wide": flags.get("wide", False), "nocase": flags.get("nocase", False),
            "fullword": flags.get("fullword", False)}


class YaraAnonymousTests(unittest.TestCase):
    def convert(self, declarations, condition):
        source = ("rule Owned { strings: " + declarations
                  + " condition: " + condition + " }")
        return converter.yara_rule(converter.yara_tokens(source))

    def test_each_anonymous_declaration_keeps_its_own_leaf_and_order(self):
        strings, condition, ast = self.convert(
            '$ = "Alpha" $named = "Beta" $ = "Alpha"', "2 of them"
        )
        first, last = "$__ksword_anonymous_1", "$__ksword_anonymous_3"
        self.assertEqual(strings, [pattern(first, "416c706861"),
                                   pattern("$named", "42657461"),
                                   pattern(last, "416c706861")])
        self.assertEqual(condition, "2 of them")
        self.assertEqual(ast, threshold(2, first, "$named", last))

    def test_any_all_positive_and_zero_them_keep_all_declarations(self):
        identifiers = ("$__ksword_anonymous_1", "$__ksword_anonymous_2")
        for expression, expected in (
            ("any of them", threshold(1, *identifiers)),
            ("all of them", threshold(2, *identifiers)),
            ("2 of them", threshold(2, *identifiers)),
            ("3 of them", threshold(3, *identifiers)),
            ("0 of them", {"op": "not", "args": [threshold(1, *identifiers)]}),
        ):
            with self.subTest(expression=expression):
                self.assertEqual(self.convert('$ = "Alpha" $ = "Beta"', expression)[2],
                                 expected)

    def test_boolean_structure_and_repeated_them_are_preserved(self):
        identifiers = ("$__ksword_anonymous_1", "$named")
        expression = "(all of them or $named) and not any of them"
        _, original, ast = self.convert('$ = "Alpha" $named = "Beta"', expression)
        self.assertEqual(original, "( all of them or $named ) and not any of them")
        self.assertEqual(ast, {
            "op": "and", "args": [
                {"op": "or", "args": [threshold(2, *identifiers), leaf("$named")]},
                {"op": "not", "args": [threshold(1, *identifiers)]},
            ],
        })

    def test_generated_ids_reserve_later_source_names_and_remain_legal(self):
        declarations = ('$ = "Alpha" $__ksword_anonymous_1 = "Beta" '
                        '$__ksword_anonymous_1_ = "Gamma" $ = "Delta"')
        strings, _, ast = self.convert(declarations, "all of them")
        identifiers = [item["id"] for item in strings]
        self.assertEqual(identifiers, ["$__ksword_anonymous_1__", "$__ksword_anonymous_1",
                                       "$__ksword_anonymous_1_", "$__ksword_anonymous_4"])
        self.assertEqual(len(identifiers), len(set(identifiers)))
        for identifier in identifiers:
            self.assertRegex(identifier, r"^\$[A-Za-z_][A-Za-z0-9_]*$")
        self.assertEqual(ast, threshold(4, *identifiers))

    def test_all_wildcard_includes_anonymous_but_prefix_wildcards_do_not(self):
        declarations = ('$ = "Alpha" $a1 = "Beta" $a2 = "Gamma" '
                        '$__ksword_anonymous_1 = "Delta"')
        for expression, count, identifiers in (
            ("all of ($*)", 4, ("$__ksword_anonymous_1_", "$a1", "$a2",
                                  "$__ksword_anonymous_1")),
            ("2 of ($a*)", 2, ("$a1", "$a2")),
            ("all of ($__ksword_anonymous_*)", 1, ("$__ksword_anonymous_1",)),
            ("any of ($a*, $a1)", 1, ("$a1", "$a2")),
            ("all of ($a*, $*, $a1, $*)", 4,
             ("$__ksword_anonymous_1_", "$a1", "$a2", "$__ksword_anonymous_1")),
        ):
            with self.subTest(expression=expression):
                self.assertEqual(self.convert(declarations, expression)[2],
                                 threshold(count, *identifiers))

    def test_named_reference_cannot_resolve_a_synthetic_id(self):
        for expression in (
            "$__ksword_anonymous_1", "any of ($__ksword_anonymous_1)",
            "any of ($named, $__ksword_anonymous_1)",
            "any of ($__ksword_anonymous_*)", "any of ($named, $missing)",
            "any of ($named, $missing*)",
        ):
            with self.subTest(expression=expression):
                with self.assertRaisesRegex(ValueError, "yara-anonymous-source-reference"):
                    self.convert('$ = "Alpha" $named = "Beta"', expression)

    def test_declared_source_name_can_equal_another_anonymous_base_id(self):
        declarations = '$ = "Alpha" $__ksword_anonymous_1 = "Beta"'
        self.assertEqual(self.convert(declarations, "$__ksword_anonymous_1")[2],
                         leaf("$__ksword_anonymous_1"))

    def test_all_wildcard_equals_them_for_anonymous_only_declarations(self):
        declarations = '$ = "Alpha" $ = "Beta"'
        identifiers = ("$__ksword_anonymous_1", "$__ksword_anonymous_2")
        for quantity, count in (("any", 1), ("all", 2), ("2", 2), ("0", 0)):
            with self.subTest(quantity=quantity):
                expected = (threshold(count, *identifiers) if count else
                            {"op": "not", "args": [threshold(1, *identifiers)]})
                wildcard = self.convert(declarations, quantity + " of ($*)")[2]
                self.assertEqual(wildcard, expected)
                self.assertEqual(wildcard,
                                 self.convert(declarations, quantity + " of them")[2])

    def test_zero_mixed_all_wildcard_uses_ordered_union_once(self):
        declarations = '$named = "Alpha" $ = "Beta" $ = "Gamma"'
        _, condition, ast = self.convert(declarations, "0 of ($named, $*, $named)")
        self.assertEqual(condition, "0 of ( $named , $* , $named )")
        self.assertEqual(ast, {"op": "not", "args": [
            threshold(1, "$named", "$__ksword_anonymous_2", "$__ksword_anonymous_3")
        ]})

    def test_bare_dollar_globs_and_non_string_conditions_stay_unsupported(self):
        for expression in (
            "$", "any of ($)", "any of (*)", "any of (@anonymous:1)",
            "any of ($@anonymous:1)",
            "OtherRule", "any of them and OtherRule", "true", "filesize < uint8(0)",
            "$named at 0", "#named > 0", "@named[1] == 0", "!named == 5",
            "for any of them : ( $ )", "any of them in (0..10)",
            "any of (them)", "any of (them, $named)", "any of $named",
            "any of ($named.*)",
        ):
            with self.subTest(expression=expression):
                with self.assertRaises(ValueError):
                    self.convert('$ = "Alpha" $named = "Beta"', expression)

    def test_fixed_filesize_comparison_accepts_anonymous_declarations(self):
        strings, original, ast = self.convert('$ = "Alpha" $named = "Beta"', "filesize < 100")
        self.assertEqual(strings, [pattern("$__ksword_anonymous_1", "416c706861"),
                                   pattern("$named", "42657461")])
        self.assertEqual(original, "filesize < 100")
        self.assertEqual(ast, {"op": "file-size", "comparison": "<", "value": 100})

    def test_supported_modifiers_and_hex_masks_keep_original_ir_fields(self):
        strings, _, ast = self.convert(
            '$ = "Alpha" ascii wide nocase fullword $ = { 42 ?? 4? ?3 }',
            "all of them",
        )
        self.assertEqual(strings, [
            pattern("$__ksword_anonymous_1", "416c706861", wide=True,
                    nocase=True, fullword=True),
            pattern("$__ksword_anonymous_2", "42??4??3"),
        ])
        self.assertEqual(ast, threshold(2, "$__ksword_anonymous_1",
                                       "$__ksword_anonymous_2"))

    def test_unsupported_string_features_and_duplicate_names_stay_rejected(self):
        for declarations in (
            '$ = /Alpha+/', '$ = "Alpha" xor', '$ = "Alpha" base64',
            '$ = { 41 [1-] 42 }', '$ = { 41 | 42 }', '$ = { ?? } wide',
            '$named = "Alpha" $ = "Beta" $named = "Gamma"',
            '$1 = "Alpha" $ = "Beta"',
        ):
            with self.subTest(declarations=declarations):
                with self.assertRaises(ValueError):
                    self.convert(declarations, "all of them")

    def test_private_and_global_rules_keep_dependency_rejection(self):
        for modifier in ("private", "global", "global private"):
            with self.subTest(modifier=modifier):
                source = modifier + ' rule Owned { strings: $ = "Alpha" condition: any of them }'
                with self.assertRaisesRegex(ValueError, "yara-private-global-dependency"):
                    converter.yara_rule(converter.yara_tokens(source))

    def test_named_only_rule_keeps_exact_existing_output(self):
        strings, condition, ast = self.convert(
            '$a = "Alpha" wide $b = "Beta" nocase', "all of ($a, $b) or not $a"
        )
        self.assertEqual(strings, [pattern("$a", "416c706861", ascii=False, wide=True),
                                   pattern("$b", "42657461", nocase=True)])
        self.assertEqual(condition, "all of ( $a , $b ) or not $a")
        self.assertEqual(ast, {"op": "or", "args": [threshold(2, "$a", "$b"),
                                                      {"op": "not", "args": [leaf("$a")]}]})


if __name__ == "__main__":
    unittest.main()
