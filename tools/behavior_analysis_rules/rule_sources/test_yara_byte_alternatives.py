"""Finite byte choices, using only neutral data and the real import entry."""

import unittest
from unittest.mock import patch

if __package__:
    from .test_yara_hex_jumps import convert, converter, leaf, variants
else:
    from test_yara_hex_jumps import convert, converter, leaf, variants


class ByteAlternativeTests(unittest.TestCase):
    def test_hex_order_masks_nested_groups_and_closed_jump(self):
        strings, _, ast = convert("$a = { 41 [1-2] (42 | (43 | 4?) 44) }", "$a")
        self.assertEqual([s["hex"] for s in strings], [
            "41??42", "41??4344", "41??4?44", "41????42", "41????4344", "41????4?44"])
        self.assertEqual(ast, variants("$a", *[f"$__ksword_jump_1_{n}" for n in range(2, 7)]))
        strings, _, _ = convert("$a = { (41|42) (43|44) }")
        self.assertEqual([s["hex"] for s in strings], ["4143", "4144", "4243", "4244"])

    def test_regex_concatenation_escape_and_modifiers(self):
        strings, _, _ = convert(r"$a = /Br(av|in)o|A\.B|C\/D|\x41\|\(E\)/i wide ascii fullword")
        self.assertEqual([bytes.fromhex(s["hex"]) for s in strings],
                         [b"Bravo", b"Brino", b"A.B", b"C/D", b"A|(E)"])
        for s in strings:
            self.assertTrue(all(s[key] for key in ("wide", "ascii", "fullword", "nocase")))
        strings, _, ast = convert(r"$ = /Alpha/ $ = /A(B|C)\x00/s wide", "any of them")
        self.assertEqual([s["hex"] for s in strings], ["416c706861", "414200", "414300"])
        self.assertTrue(all(s["wide"] and not s["ascii"] for s in strings[1:]))
        self.assertEqual(ast, {"op": "atleast", "count": 1, "args": [
            leaf("$__ksword_anonymous_1"), variants("$__ksword_anonymous_2", "$__ksword_jump_2_2")]})

    def test_declaration_quantifiers_and_negation(self):
        text = "$pair = /Alpha|Bravo/ $pick = { (43 | 44) }"
        pair = variants("$pair", "$__ksword_jump_1_2")
        pick = variants("$pick", "$__ksword_jump_2_2")
        for condition, count in (("2 of them", 2), ("all of ($p*)", 2), ("any of them", 1)):
            _, original, ast = convert(text, condition)
            self.assertIn("of", original)
            self.assertEqual(ast, {"op": "atleast", "count": count, "args": [pair, pick]})
        _, _, ast = convert(text, "0 of them or not $pair")
        self.assertEqual(ast, {"op": "or", "args": [
            {"op": "not", "args": [{"op": "atleast", "count": 1, "args": [pair, pick]}]},
            {"op": "not", "args": [pair]}]})

    def test_internal_ids_never_join_source_selector(self):
        strings, _, ast = convert('$a = /A|B/ $__ksword_jump_1_2 = "C"', "all of ($__ksword_jump_*)")
        self.assertEqual([s["id"] for s in strings], ["$a", "$__ksword_jump_1_2_", "$__ksword_jump_1_2"])
        self.assertEqual(ast, {"op": "atleast", "count": 1, "args": [leaf("$__ksword_jump_1_2")]})

    def test_never_approximate_branch_sensitive_operations(self):
        for value in ("/A|/", "/|A/", "/A(B||C)/", "/A(B|C/", "/A|B)/", "/A[]|B/", "/[AB]/",
                      "/A.+|B/", "/^A|B$/", "/A{2}|B/", "/A?|B/", "/A|B*/", "/A|B/ii",
                      r"/A|\d/", r"/A|\b/", r"/A|\x4/", r"/A|\1/", "/A|B/ xor", "/A|B/i nocase",
                      "/A|AB/ fullword", "/ab|A/i wide fullword", "{ (41|42) } wide", "{ (41|42) [2] }",
                      "{ 41|42 }", "{ (41|) }", "{ (4|42) }", "{ (41|42 [1] 43) }", "{ (41|~42) }"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                convert("$a = " + value)
        for condition in ("$a at 0", "$a in (0..4)", "#a > 1", "@a[1] == 0", "!a[1] == 2",
                          "any of ($a, $missing*)", "all of ($a,)", "not $a and OtherRule"):
            with self.subTest(condition=condition), self.assertRaises(ValueError):
                convert("$a = /A|B/", condition)

    def test_reject_before_cartesian_expansion(self):
        cases = [
            ("$a = /" + "(A|B)" * 9 + "/", "all of them", "declaration"),
            ("$a = { (41|42) [1-129] 43 }", "$a", "declaration"),
            ("$a = /" + "A" * 32769 + "|B/", "$a", "declaration"),
            ("$ = /" + "(A|B)" * 8 + "/ ", " or ".join(["any of them"] * 17), "rule"),
            (("$ = /" + "(A|B)" * 8 + "/ ") * 2 + "$a = { 41 [1] 42 }", "all of them", "rule"),
        ]
        with patch.object(converter.ByteAlternatives, "patterns", side_effect=AssertionError("early expansion")):
            for declarations, condition, scope in cases:
                with self.subTest(scope=scope), self.assertRaisesRegex(ValueError, f"yara-hex-jump-{scope}-limit"):
                    convert(declarations, condition)


if __name__ == "__main__":
    unittest.main()
