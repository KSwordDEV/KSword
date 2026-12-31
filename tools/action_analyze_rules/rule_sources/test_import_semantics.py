"""来源转换差额：只检查实际转换器的纯值输出，不调用导入主流程。"""

import ast
import inspect
from pathlib import Path
import sys
import unittest


# 允许独立执行或unittest发现；仅临时提供实际转换器及其同目录模块的导入路径。
_SOURCE_DIRECTORY = str(Path(__file__).resolve().parent)
sys.path.insert(0, _SOURCE_DIRECTORY)
try:
    import import_sources as converter
finally:
    sys.path.pop(0)


def reference(identifier):
    """输入字符串ID，返回期望的叶节点；不解析或求值来源表达式。"""
    return {"op": "string", "id": identifier}


def threshold(count, *children):
    """输入期望阈值与原顺序子节点，构造断言用IR字典。"""
    return {"op": "atleast", "count": count, "args": list(children)}


def boolean(operation, *children):
    """输入布尔操作与期望子节点，构造断言值，不实现第二个转换器。"""
    return {"op": operation, "args": list(children)}


class YaraZeroQuantifierTests(unittest.TestCase):
    """经实际yara_tokens和yara_rule检查零量词及原布尔结构。"""

    def convert_condition(self, condition):
        """将条件嵌入自有三字符串规则，返回生产转换器生成的AST。"""
        source = (
            'rule Owned { strings: $a1 = "A" $a2 = "B" $b = "C" '
            'condition: ' + condition + ' }'
        )
        strings, original_condition, converted = converter.yara_rule(
            converter.yara_tokens(source)
        )
        # 验证真实声明和原条件仍在，避免测试只命中直接Condition的旁路。
        self.assertEqual([item["id"] for item in strings], ["$a1", "$a2", "$b"])
        self.assertTrue(original_condition)
        return converted

    def test_zero_sets_preserve_referenced_leaves(self):
        """零量词必须包含not和至少一项判断，不能输出atleast(0)。"""
        first = reference("$a1")
        second = reference("$a2")
        other = reference("$b")
        cases = (
            ("0 of them", (first, second, other)),
            ("0 of ($a1)", (first,)),
            ("0 of ($a*)", (first, second)),
            ("0 of ($a*, $b)", (first, second, other)),
            ("(0 of ($a1))", (first,)),
        )
        for expression, children in cases:
            with self.subTest(expression=expression):
                self.assertEqual(
                    self.convert_condition(expression),
                    boolean("not", threshold(1, *children)),
                )

    def test_zero_with_and_or_not_and_parentheses(self):
        """精确核对优先级和括号；不在Python重写原生三值求值器。"""
        first = reference("$a1")
        second = reference("$a2")
        other = reference("$b")
        zero = boolean("not", threshold(1, first))
        cases = (
            ("0 of ($a1) and $b", boolean("and", zero, other)),
            ("$b or 0 of ($a1)", boolean("or", other, zero)),
            ("not 0 of ($a1)", boolean("not", zero)),
            (
                "0 of ($a1) or $a2 and not $b",
                boolean("or", zero, boolean("and", second, boolean("not", other))),
            ),
            (
                "(0 of ($a1) or $a2) and $b",
                boolean("and", boolean("or", zero, second), other),
            ),
            (
                "not (0 of ($a1) and $b)",
                boolean("not", boolean("and", zero, other)),
            ),
        )
        for expression, expected in cases:
            with self.subTest(expression=expression):
                self.assertEqual(self.convert_condition(expression), expected)

    def test_existing_any_all_and_positive_counts_are_unchanged(self):
        """正常any/all及正数量词仍按实际展开集合生成阈值节点。"""
        first = reference("$a1")
        second = reference("$a2")
        other = reference("$b")
        cases = (
            ("any of them", threshold(1, first, second, other)),
            ("all of them", threshold(3, first, second, other)),
            ("any of ($a*)", threshold(1, first, second)),
            ("all of ($a*)", threshold(2, first, second)),
            ("2 of ($a1, $b)", threshold(2, first, other)),
        )
        for expression, expected in cases:
            with self.subTest(expression=expression):
                self.assertEqual(self.convert_condition(expression), expected)

    def test_default_condition_keeps_owned_zero_threshold(self):
        """直接调用默认Condition时，自有atleast(0)不受YARA语义影响。"""
        leaf = reference("$a")
        converted = converter.Condition("0 of them", {"$a": leaf}).parse()
        self.assertEqual(converted, threshold(0, leaf))

    def test_sigma_entry_keeps_default_zero_semantics(self):
        """经真实Sigma入口确认没有意外启用YARA零命中开关。"""
        source = """title: Owned
id: owned-zero
logsource:
  product: windows
  category: process_creation
detection:
  selection:
    CommandLine: A
  condition: 0 of them
"""
        original, converted = converter.sigma_rule(source)
        leaf = converter.sigma_selection(original["detection"]["selection"])
        self.assertEqual(converted, threshold(0, leaf))


class SigmaBlockScalarTests(unittest.TestCase):
    """多行检测值不能借元数据的近似展示解析进入可执行IR。"""

    def source(self, marker, field="CommandLine|contains"):
        return (
            "title: Owned\nid: owned-block\nlogsource:\n"
            "  product: windows\n  category: process_creation\n"
            "detection:\n  selection:\n    " + field + ": " + marker + "\n"
            "      Alpha\n\n      Beta\n  condition: selection\n"
        )

    def test_detection_block_scalars_are_explicitly_unsupported(self):
        for marker in ("|", "|-", "|+", ">", ">-", ">+"):
            for field in ("CommandLine", "CommandLine|contains", "Image|endswith"):
                with self.subTest(marker=marker, field=field):
                    with self.assertRaisesRegex(ValueError, "sigma-block-scalar-value"):
                        converter.sigma_rule(self.source(marker, field))

    def test_metadata_blocks_do_not_disable_an_ordinary_detection(self):
        source = self.source("'Alpha'").replace(
            "      Alpha\n\n      Beta\n", ""
        )
        source = "description: >-\n  Owned description\n  second line\n" + source
        original, converted = converter.sigma_rule(source)
        self.assertIsInstance(original["description"], str)
        self.assertEqual(converted["values"], ["Alpha"])

    def test_quoted_newline_and_block_marker_are_ordinary_values(self):
        for value in ('"Alpha\\nBeta"', "'|-'", "'>+'"):
            source = self.source(value).replace("      Alpha\n\n      Beta\n", "")
            _, converted = converter.sigma_rule(source)
            self.assertEqual(converted["values"], [converter.scalar(value)])


class YaraFileGlobalGateTests(unittest.TestCase):
    """直接检查完整文件gate；不模拟main的逐规则导入或写包流程。"""

    def test_global_gate_is_independent_of_declaration_order(self):
        """前置、后置和private/global修饰符组合均须识别完整作用域。"""
        ordinary = 'rule Candidate { strings: $a = "A" condition: $a }'
        gate = 'global rule Gate { strings: $g = "G" condition: $g }'
        cases = (
            gate + ordinary,
            ordinary + gate,
            ordinary + "private " + gate,
            ordinary + gate.replace("global rule", "global private rule"),
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertTrue(
                    converter.yara_file_has_global_gate(converter.yara_tokens(source))
                )

    def test_quoted_comments_and_hex_content_do_not_gate(self):
        """文本、转义引号、注释及嵌套hex大括号不能伪造顶层声明。"""
        cases = (
            'rule Owned { strings: $a = "global rule Gate { }" condition: $a }',
            r'rule Owned { strings: $a = "\"global\" { }" condition: $a }',
            '// global rule Gate { condition: false }\nrule Owned { condition: true }',
            '/* global rule Gate { } */ rule Owned { condition: true }',
            (
                'rule Owned { strings: $a = { 67 6C 6F 62 61 6C } '
                '/* global { } */ condition: $a }'
            ),
            'rule Owned { strings: $a = /global/ condition: $a }',
            'private rule Owned { strings: $a = "A" condition: $a }',
        )
        for source in cases:
            with self.subTest(source=source):
                self.assertFalse(
                    converter.yara_file_has_global_gate(converter.yara_tokens(source))
                )

    def test_hex_depth_does_not_hide_a_later_global(self):
        """先关闭hex及规则两层正文，随后真实global仍须命中。"""
        source = (
            'rule Owned { strings: $a = { 67 6C 6F 62 61 6C } condition: $a } '
            'global rule Gate { condition: false }'
        )
        self.assertTrue(
            converter.yara_file_has_global_gate(converter.yara_tokens(source))
        )

    def test_main_reuses_full_file_gate_before_rule_conversion(self):
        """只读main的Python AST，确认实际入口复用gate并先拒绝再转换。"""
        tree = ast.parse(inspect.getsource(converter.main))
        assignments = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Assign)
            and any(isinstance(target, ast.Name) and target.id == "global_gate"
                    for target in node.targets)
        ]
        self.assertEqual(len(assignments), 1)
        gate_assignment = assignments[0]
        self.assertEqual(
            ast.dump(gate_assignment.value, include_attributes=False),
            ast.dump(ast.parse("yara_file_has_global_gate(tokens)", mode="eval").body,
                     include_attributes=False),
        )
        # 在同一个实际try正文中，guard必须位于yara_rule调用之前并抛出原原因。
        guarded_blocks = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Try) and node.body
            and isinstance(node.body[0], ast.If)
            and isinstance(node.body[0].test, ast.Name)
            and node.body[0].test.id == "global_gate"
        ]
        self.assertEqual(len(guarded_blocks), 1)
        guarded_body = guarded_blocks[0].body
        guard = guarded_body[0]
        self.assertEqual(
            ast.dump(guard.body[0], include_attributes=False),
            ast.dump(ast.parse('raise ValueError("yara-global-gate")').body[0],
                     include_attributes=False),
        )
        calls = [
            node for statement in guarded_body[1:] for node in ast.walk(statement)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
            and node.func.id == "yara_rule"
        ]
        self.assertEqual(len(calls), 1)
        self.assertLess(gate_assignment.lineno, guard.lineno)
        self.assertLess(guard.lineno, calls[0].lineno)


# 独立入口仅运行本文件unittest；转换器main、fetch及write_json始终不调用。
if __name__ == "__main__":
    unittest.main()
