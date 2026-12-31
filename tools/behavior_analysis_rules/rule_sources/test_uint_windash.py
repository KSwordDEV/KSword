"""Unsigned-read and windash conversion: owned constants, no import main or engine."""

from pathlib import Path
import sys
import unittest


_SOURCE_DIRECTORY = str(Path(__file__).resolve().parent)
sys.path.insert(0, _SOURCE_DIRECTORY)
try:
    import import_sources as converter
finally:
    sys.path.pop(0)


def read_uint(form, offset, comparison, value):
    return {"op": "read-uint", "format": form, "offset": offset,
            "comparison": comparison, "value": value}


def field(name, values, mode="equals", all=False, cased=False):
    return {"op": "field", "field": name, "mode": mode, "all": all,
            "cased": cased, "values": values}


def string(identifier):
    return {"op": "string", "id": identifier}


def threshold(count, *identifiers):
    return {"op": "atleast", "count": count,
            "args": [string(identifier) for identifier in identifiers]}


class SigmaWindashTests(unittest.TestCase):
    def test_plain_fields_keep_the_exact_old_shape(self):
        for value in ("/alpha", "–alpha", "―Alpha 中文", 7, True, None):
            with self.subTest(value=value):
                expected_value = "true" if value is True else value
                self.assertEqual(converter.sigma_selection({"CommandLine": value}),
                                 field("CommandLine", [expected_value]))

    def test_only_mark_the_original_strings_without_expansion(self):
        # U+002D, U+002F, U+2013, U+2014, U+2015 remain original UTF-8 values.
        values = [mark + "alpha" for mark in ("-", "/", "–", "—", "―")]
        expected = field("CommandLine", values)
        expected["windash"] = True
        actual = converter.sigma_selection({"CommandLine|windash": values})
        self.assertEqual(actual, expected)
        self.assertEqual(len(actual["values"]), len(values))

    def test_supported_modifiers_keep_their_modes_and_order(self):
        for mode in ("contains", "startswith", "endswith"):
            with self.subTest(mode=mode):
                values = ["-Alpha", "/Beta"]
                expected = field("CommandLine", values, mode=mode, all=True, cased=True)
                expected["windash"] = True
                self.assertEqual(converter.sigma_selection({
                    "CommandLine|" + mode + "|windash|all|cased": values,
                }), expected)

    def test_non_ascii_values_are_preserved_without_normalization(self):
        value = "－Ａlpha 中文 —Beta"  # Fullwidth data is not a sixth supported dash.
        expected = field("CommandLine", [value], cased=True)
        expected["windash"] = True
        self.assertEqual(converter.sigma_selection({"CommandLine|windash|cased": value}),
                         expected)

    def test_non_string_values_and_invalid_modifier_combinations_stay_rejected(self):
        for value in (None, False, True, 0, 42, ["-Alpha", 1], ["/Alpha", None],
                      ["–Alpha", False], [], {}, 1.5):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    converter.sigma_selection({"CommandLine|windash": value})
        for key in ("CommandLine|windash|windash", "CommandLine|windash|contains|endswith",
                    "CommandLine|windash|re", "CommandLine|Windash", "CommandLine|windash|"):
            with self.subTest(key=key):
                with self.assertRaises(ValueError):
                    converter.sigma_selection({key: "-Alpha"})
        with self.assertRaisesRegex(ValueError, "sigma-block-scalar-value"):
            converter.sigma_selection({"CommandLine|windash": converter.MetadataBlockScalar("-Alpha")})

    def test_sigma_condition_keeps_reference_and_zero_quantifier_semantics(self):
        leaf = field("CommandLine", ["-Alpha"])
        self.assertEqual(converter.Condition("uint16", {"uint16": leaf}).parse(), leaf)
        self.assertEqual(converter.Condition("0 of them", {"selection": leaf}).parse(),
                         {"op": "atleast", "count": 0, "args": [leaf]})
        source = (
            "title: Owned windash\nid: owned-windash\nlogsource:\n"
            "  product: windows\n  category: process_creation\ndetection:\n"
            "  uint16:\n    CommandLine|contains|windash: '/Alpha'\n"
            "  ordinary:\n    Image: 'Owned.exe'\n"
            "  condition: uint16 and not ordinary\n"
        )
        original, actual = converter.sigma_rule(source)
        marked = field("CommandLine", ["/Alpha"], mode="contains")
        marked["windash"] = True
        self.assertEqual(original["detection"]["uint16"]["CommandLine|contains|windash"], "/Alpha")
        self.assertEqual(actual, {"op": "and", "args": [marked,
            {"op": "not", "args": [field("Image", ["Owned.exe"])]}]})
        with self.assertRaises(ValueError):
            converter.Condition("uint16(0) == 1", {"uint16": leaf}).parse()


class YaraUnsignedReadTests(unittest.TestCase):
    def convert(self, condition, declarations='$a = "Alpha" $b = "Beta"'):
        source = "rule Owned { strings: " + declarations + " condition: " + condition + " }"
        return converter.yara_rule(converter.yara_tokens(source))

    def test_each_format_and_comparison_has_the_exact_read_ast(self):
        for form, width in (("uint8", 8), ("uint8be", 8), ("uint16", 16),
                            ("uint16be", 16), ("uint32", 32), ("uint32be", 32)):
            for comparison in ("==", "!=", "<", "<=", ">", ">="):
                for offset in ("0", "7", "0x10", "0x1A"):
                    with self.subTest(form=form, comparison=comparison, offset=offset):
                        value = (1 << width) - 1
                        offset_value = int(offset, 16 if offset.lower().startswith("0x") else 10)
                        strings, _, actual = self.convert(
                            form + "(" + offset + ")" + comparison + hex(value))
                        self.assertEqual([item["id"] for item in strings], ["$a", "$b"])
                        self.assertEqual(actual, read_uint(form, offset_value, comparison, value))

    def test_offset_and_value_limits_are_unsigned_exact_integers(self):
        maximum = (1 << 63) - 1
        for offset in (str(maximum), hex(maximum), "0000000000000000000007"):
            with self.subTest(offset=offset):
                expected_offset = 7 if offset.endswith("0007") else maximum
                self.assertEqual(self.convert("uint32be(" + offset + ") >= 4294967295")[2],
                                 read_uint("uint32be", expected_offset, ">=", 4294967295))
        self.assertEqual(self.convert("uint8(0) == 0")[2], read_uint("uint8", 0, "==", 0))
        self.assertEqual(self.convert("uint16(0003) != 00010")[2], read_uint("uint16", 3, "!=", 10))

    def test_boolean_precedence_and_original_quantifiers_are_preserved(self):
        atom = read_uint("uint16", 0, "==", 513)
        expected = {"op": "or", "args": [
            {"op": "and", "args": [atom, threshold(2, "$a", "$b")]},
            {"op": "not", "args": [threshold(1, "$a")]},
        ]}
        self.assertEqual(self.convert("uint16(0) == 513 and all of them or 0 of ($a)")[2],
                         expected)
        self.assertEqual(self.convert("not (uint16(0) == 513 or $b)")[2],
                         {"op": "not", "args": [{"op": "or", "args": [atom, string("$b")]}]})
        self.assertEqual(self.convert("any of ($a*) and uint16(0) == 513")[2],
                         {"op": "and", "args": [threshold(1, "$a"), atom]})

    def test_anonymous_strings_keep_their_namespace_and_quantifier_scope(self):
        declarations = '$ = "Alpha" $a = "Beta" $ = "Gamma"'
        anonymous_ids = ("$__ksword_anonymous_1", "$a", "$__ksword_anonymous_3")
        atom = read_uint("uint8be", 0, "<=", 127)
        strings, _, actual = self.convert("all of them and uint8be(0) <= 127", declarations)
        self.assertEqual([item["id"] for item in strings], list(anonymous_ids))
        self.assertEqual(actual, {"op": "and", "args": [threshold(3, *anonymous_ids), atom]})
        self.assertEqual(self.convert("uint8be(0) <= 127 or 0 of ($a*)", declarations)[2],
                         {"op": "or", "args": [atom,
                            {"op": "not", "args": [threshold(1, "$a")]}]})
        self.assertEqual(self.convert("any of ($*) and not uint8be(0) <= 127", declarations)[2],
                         {"op": "and", "args": [threshold(1, *anonymous_ids),
                            {"op": "not", "args": [atom]}]})

    def test_declared_names_are_not_synthetic_numeric_references(self):
        declarations = '$__ksword_uint_1 = "Alpha" $ = "Beta"'
        self.assertEqual(self.convert(
            "uint8(0) == 1 and all of ($__ksword_uint_*)", declarations)[2],
            {"op": "and", "args": [read_uint("uint8", 0, "==", 1),
                threshold(1, "$__ksword_uint_1")]})

    def test_comments_separate_real_tokens_without_changing_constants(self):
        source = ('rule Owned { strings: $a = "Alpha" condition: '
                  'uint16/*gap*/(0x00)/*gap*/==/*gap*/0x0201/*gap*/and $a }')
        self.assertEqual(converter.yara_rule(converter.yara_tokens(source))[2],
                         {"op": "and", "args": [read_uint("uint16", 0, "==", 513), string("$a")]})

    def test_required_strings_section_is_not_relaxed_by_numeric_atoms(self):
        for sections in ("", "strings:"):
            with self.subTest(sections=sections):
                source = "rule Owned { " + sections + " condition: uint8(0) == 1 }"
                with self.assertRaises(ValueError):
                    converter.yara_rule(converter.yara_tokens(source))

    def test_nonliteral_signed_dynamic_and_overflow_cases_stay_unsupported(self):
        cases = (
            "uint8(-1) == 1", "uint8(+0) == 1", "uint16(1 + 2) == 1",
            "uint16(uint8(0)) == 1", "uint16(filesize) == 1", "uint8(1.0) == 1",
            "uint8(0) == -1", "uint8(0) == +1", "uint8(0) == 256",
            "uint8be(0) == 0x100", "uint16(0) == 65536", "uint16be(0) == 0x10000",
            "uint32(0) == 4294967296", "uint32be(0) == 0x100000000",
            "uint8(9223372036854775808) == 1", "uint8(0x8000000000000000) == 1",
            "uint8(0) == 1 + 1", "1 == uint8(0)", "uint64(0) == 1", "int8(0) == 1",
            "uint8(0) = 1", "uint8(0) === 1", "uint8(0) <> 1",
            "uint8(0) == true", "uint8(0) == 0b1", "uint8(0) == 0x",
            "uint8(0X00) == 1", "uint8(0) == 0X01", "uint8(1KB) == 1", "uint8(0) == 1KB",
            "uint8(0) == 1e0", "uint8(0) == 1.0", "uint8(0) == 1_0",
        )
        for declarations in ('$a = "Alpha"', '$ = "Alpha" $a = "Beta"'):
            for expression in cases:
                with self.subTest(declarations=declarations, expression=expression):
                    with self.assertRaises(ValueError):
                        self.convert(expression, declarations)

    def test_adjacent_numeric_fragments_are_not_retokenized_into_valid_logic(self):
        for expression in (
            "uint8(0)==1and $a", "uint8(0)==1or $a", "uint8(0)==0x01or $a",
            "uint8(0)==0X01and $a", "uint8(0x00word)==1", "uint8(0offset)==1",
            "uint8(0)==1suffix", "uint8(0)==1.and $a", "uint8(0)==1. or $a",
        ):
            for declarations in ('$a = "Alpha"', '$ = "Alpha" $a = "Beta"'):
                with self.subTest(expression=expression, declarations=declarations):
                    with self.assertRaises(ValueError):
                        self.convert(expression, declarations)

    def test_anonymous_reference_guards_and_invalid_sets_remain_in_effect(self):
        declarations = '$ = "Alpha" $a = "Beta"'
        for expression in (
            "uint8(0) == 1 and OtherRule", "uint8(0) == 1 and $",
            "uint8(0) == 1 and any of (*)", "uint8(0) == 1 and any of (them)",
            "uint8(0) == 1 and any of ($__ksword_anonymous_*)",
            "any of (uint8, $a)", "all of (uint8(0) == 1, $a)",
            "uint8(0) == 1 and $a at 0", "uint8(0) == 1 and #a > 0",
        ):
            with self.subTest(expression=expression):
                with self.assertRaises(ValueError):
                    self.convert(expression, declarations)

    def test_existing_named_and_anonymous_only_conditions_keep_their_ast(self):
        self.assertEqual(self.convert("all of ($a, $b) or not $a")[2],
                         {"op": "or", "args": [threshold(2, "$a", "$b"),
                            {"op": "not", "args": [string("$a")]}]})
        self.assertEqual(self.convert("0 of them", '$ = "Alpha" $ = "Beta"')[2],
                         {"op": "not", "args": [threshold(1, "$__ksword_anonymous_1",
                            "$__ksword_anonymous_2")]})


if __name__ == "__main__":
    unittest.main()
