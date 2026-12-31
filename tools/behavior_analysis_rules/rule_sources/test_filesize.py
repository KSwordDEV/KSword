"""Fixed YARA filesize conversion, with owned strings and no files or rule engine.

Only decimal literals accept the attached KB/MB postfix (1024/1048576).
Source constants and their scaled values must fit 0..INT64_MAX.
"""

from pathlib import Path
import sys
import unittest


_SOURCE_DIRECTORY = str(Path(__file__).resolve().parent)
sys.path.insert(0, _SOURCE_DIRECTORY)
try:
    import import_sources as converter
finally:
    sys.path.pop(0)


MAXIMUM = (1 << 63) - 1


def file_size(comparison, value):
    return {"op": "file-size", "comparison": comparison, "value": value}


def string(identifier):
    return {"op": "string", "id": identifier}


def threshold(count, *identifiers):
    return {"op": "atleast", "count": count,
            "args": [string(identifier) for identifier in identifiers]}


class YaraFileSizeTests(unittest.TestCase):
    def convert(self, condition, declarations='$a = "Alpha" $b = "Beta"'):
        source = "rule Owned { strings: " + declarations + " condition: " + condition + " }"
        return converter.yara_rule(converter.yara_tokens(source))

    def test_all_comparisons_emit_only_the_exact_file_size_ast(self):
        for comparison in ("<", "<=", ">", ">=", "==", "!="):
            for literal, value in (("0", 0), ("128", 128), ("0x100", 256),
                                   ("200KB", 204800), ("3MB", 3145728)):
                with self.subTest(comparison=comparison, literal=literal):
                    strings, condition, ast = self.convert("filesize" + comparison + literal)
                    self.assertEqual([item["id"] for item in strings], ["$a", "$b"])
                    self.assertTrue(condition)
                    self.assertEqual(ast, file_size(comparison, value))

    def test_zero_leading_zeros_and_exact_large_values(self):
        for literal, value in (("0KB", 0), ("0000MB", 0), ("0002KB", 2048),
                               ("0003MB", 3145728), ("000010", 10),
                               ("0x00000A", 10), ("9007199254740993", 9007199254740993),
                               (str(MAXIMUM), MAXIMUM), (hex(MAXIMUM), MAXIMUM)):
            with self.subTest(literal=literal):
                self.assertEqual(self.convert("filesize == " + literal)[2], file_size("==", value))

    def test_unit_overflow_is_rejected_before_scaling(self):
        for unit, scale in (("KB", 1024), ("MB", 1048576)):
            floor = MAXIMUM // scale
            with self.subTest(unit=unit, boundary="last fitting"):
                self.assertEqual(self.convert("filesize <= " + str(floor) + unit)[2],
                                 file_size("<=", floor * scale))
            for count in (floor + 1, MAXIMUM, MAXIMUM + 1):
                with self.subTest(unit=unit, count=count):
                    with self.assertRaises(ValueError):
                        self.convert("filesize <= " + str(count) + unit)

    def test_boolean_precedence_and_string_quantifiers_remain_separate(self):
        size = file_size("<", 1024)
        zero_a = {"op": "not", "args": [threshold(1, "$a")]}
        self.assertEqual(self.convert("filesize < 1KB and all of them or 0 of ($a)")[2],
                         {"op": "or", "args": [
                             {"op": "and", "args": [size, threshold(2, "$a", "$b")]}, zero_a]})
        self.assertEqual(self.convert("not (filesize < 1KB or $b)")[2],
                         {"op": "not", "args": [{"op": "or", "args": [size, string("$b")]}]})
        self.assertEqual(self.convert("filesize < 1KB and not filesize >= 2MB")[2],
                         {"op": "and", "args": [size,
                             {"op": "not", "args": [file_size(">=", 2097152)]}]})

    def test_anonymous_declarations_keep_their_original_scope(self):
        declarations = '$ = "Alpha" $named = "Beta" $ = "Gamma"'
        ids = ("$__ksword_anonymous_1", "$named", "$__ksword_anonymous_3")
        strings, _, ast = self.convert("all of them and filesize <= 2KB", declarations)
        self.assertEqual([item["id"] for item in strings], list(ids))
        self.assertEqual(ast, {"op": "and", "args": [threshold(3, *ids), file_size("<=", 2048)]})
        self.assertEqual(self.convert("filesize != 0 or 0 of ($named*)", declarations)[2],
                         {"op": "or", "args": [file_size("!=", 0),
                             {"op": "not", "args": [threshold(1, "$named")]}]})

    def test_filesize_does_not_create_a_string_reference(self):
        declarations = '$filesize = "Alpha" $ = "Beta"'
        self.assertEqual(self.convert("filesize < 1KB and all of them", declarations)[2],
                         {"op": "and", "args": [file_size("<", 1024),
                             threshold(2, "$filesize", "$__ksword_anonymous_2")]})
        self.assertEqual(self.convert("filesize < 1KB and $filesize", declarations)[2],
                         {"op": "and", "args": [file_size("<", 1024), string("$filesize")]})

    def test_uint_and_sigma_condition_paths_keep_their_existing_semantics(self):
        read = {"op": "read-uint", "format": "uint16be", "offset": 2,
                "comparison": "==", "value": 258}
        self.assertEqual(self.convert("uint16be(2) == 0x102 and filesize > 0")[2],
                         {"op": "and", "args": [read, file_size(">", 0)]})
        for expression in ("uint16(1KB) == 0", "uint16(0) == 1KB"):
            with self.subTest(expression=expression):
                with self.assertRaises(ValueError):
                    self.convert(expression)
        leaf = {"op": "field", "field": "Image", "mode": "equals", "all": False,
                "cased": False, "values": ["Owned.exe"]}
        self.assertEqual(converter.Condition("filesize", {"filesize": leaf}).parse(), leaf)
        self.assertEqual(converter.Condition("0 of them", {"selection": leaf}).parse(),
                         {"op": "atleast", "count": 0, "args": [leaf]})
        with self.assertRaises(ValueError):
            converter.Condition("filesize < 100", {"filesize": leaf}).parse()

    def test_units_must_attach_to_decimal_digits_with_correct_case(self):
        for literal in ("0x1KB", "0x1MB", "0x1 KB", "1 KB", "1 MB", "1\nKB",
                        "1/*gap*/KB", "1kb", "1mb", "1Kb", "1kB", "1KiB", "1GB",
                        "1K", "1M", "1KBMB", "1KB0", "1KB_MB", "1K/*gap*/B"):
            with self.subTest(literal=literal):
                with self.assertRaises(ValueError):
                    self.convert("filesize < " + literal)

    def test_source_adjacent_fragments_are_not_split_into_valid_logic(self):
        for expression in ("filesize < 1and $a", "filesize < 0x1or $a",
                           "filesize < 1KBor $a", "filesize < 1MBand $a",
                           "filesize < 1_suffix", "filesize < 1. or $a"):
            for declarations in ('$a = "Alpha"', '$ = "Alpha" $a = "Beta"'):
                with self.subTest(expression=expression, declarations=declarations):
                    with self.assertRaises(ValueError):
                        self.convert(expression, declarations)

    def test_unsupported_numeric_forms_dynamic_values_and_arithmetic_stay_rejected(self):
        for expression in (
            "filesize < -1", "filesize < +1", "filesize < -0KB", "filesize < 1.5KB",
            "filesize < 1e3", "filesize < 1_000", "filesize < 0b10", "filesize < 0X10",
            "filesize < 9223372036854775808", "filesize < 0x8000000000000000",
            "filesize < 1 + 2", "filesize < 2 * 1024", "filesize + 1 < 10",
            "filesize < (100)", "filesize < (1KB)", "filesize < filesize",
            "filesize < uint8(0)", "filesize < OtherSize", "filesize < true",
            "100 > filesize", "filesize", "filesize() < 100", "filesize = 100",
            "filesize <> 100", "filesize === 100", "filesize < 1 < 2",
        ):
            for declarations in ('$a = "Alpha"', '$ = "Alpha" $a = "Beta"'):
                with self.subTest(expression=expression, declarations=declarations):
                    with self.assertRaises(ValueError):
                        self.convert(expression, declarations)

    def test_comments_between_actual_tokens_are_preserved_as_boundaries(self):
        expression = "filesize/*gap*/<=/*gap*/2KB/*gap*/and $a"
        self.assertEqual(self.convert(expression)[2],
                         {"op": "and", "args": [file_size("<=", 2048), string("$a")]})

    def test_existing_declaration_and_anonymous_reference_rejections_remain(self):
        for section in ("", "strings:"):
            with self.subTest(section=section):
                source = "rule Owned { " + section + " condition: filesize < 100 }"
                with self.assertRaises(ValueError):
                    converter.yara_rule(converter.yara_tokens(source))
        for expression in ("filesize < 100 and OtherRule", "filesize < 100 and $",
                           "filesize < 100 and any of (*)",
                           "filesize < 100 and any of ($__ksword_anonymous_*)",
                           "all of (filesize < 100, $named)"):
            with self.subTest(expression=expression):
                with self.assertRaises(ValueError):
                    self.convert(expression, '$ = "Alpha" $named = "Beta"')


if __name__ == "__main__":
    unittest.main()
