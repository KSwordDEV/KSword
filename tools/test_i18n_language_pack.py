import itertools
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import i18n_copy_lint as copy_lint
import i18n_language_pack as i18n


def empty_pack() -> dict:
    """返回一个三段都为空的语言包，供文案检查用例使用。"""
    return {"translations": {}, "context_translations": {}, "source_translations": {}}


def copy_items_from_source(source: str, en_source: dict | None = None,
                           zh_pack: dict | None = None, en_pack: dict | None = None) -> list:
    """在内存里模拟 extract_source_strings 的单文件流程，返回参与文案检查的条目。

    调用方式：copy_items_from_source(C++ 源码文本[, 英文 source_translations])。
    不落盘：直接复用真实的字面量抽取与出现位置上下文计算。
    """
    extracted: dict[str, i18n.ExtractedString] = {}
    context: dict[tuple[str, int], copy_lint.OccurrenceContext] = {}
    lines = source.splitlines()
    tokens = list(i18n.scan_cpp_string_tokens(source))
    for text, line in itertools.chain(
        i18n.extract_cpp_literals(source, tokens),
        i18n.extract_cpp_concatenated_literals(source, tokens),
    ):
        entry = extracted.setdefault(text, i18n.ExtractedString(text=text))
        entry.occurrences.append(i18n.Occurrence("Page.cpp", line))
        context[("Page.cpp", line)] = copy_lint.copy_occurrence_context(lines, line)
    zh = zh_pack if zh_pack is not None else empty_pack()
    en = en_pack if en_pack is not None else empty_pack()
    if en_source is not None:
        en["source_translations"] = en_source
    return copy_lint.collect_copy_items(extracted, context, zh, en)


def violation_names(items: list) -> set[tuple[str, str]]:
    """把违反结果压成 (规则名, 语言) 集合，便于断言。"""
    return {(violation.rule.name, violation.language) for violation in copy_lint.find_copy_violations(items)}


class I18nLanguagePackTests(unittest.TestCase):
    def test_digit_separators_do_not_swallow_later_comments_and_ui(self) -> None:
        for number in ("10'000", "1'000'000", "0xDEAD'BEEF", "0b1010'1111", "1.5'001", ".5'001"):
            with self.subTest(number=number):
                source = (f"auto timeout = {number};\n"
                          "// QLayout's delayed show is unrelated to string tokens.\n"
                          'label.setText(QStringLiteral("分隔符后的说明"));\n'
                          "auto digit = QChar('0');\n"
                          'label.setText("另一个字段");\n')
                self.assertEqual(
                    [("分隔符后的说明", 3), ("另一个字段", 5)],
                    list(i18n.extract_cpp_literals(source)),
                )

    def test_character_literals_after_numeric_values_still_skip_quotes(self) -> None:
        source = ("auto a = 1 + '8'; auto b = u'0'; auto c = L'1'; auto d = u8'a';\n"
                  'label.setText("保留原文字段");\n')
        self.assertEqual([("保留原文字段", 2)], list(i18n.extract_cpp_literals(source)))

    def test_include_header_names_are_not_ui_literals(self) -> None:
        source = ('#include "FieldTreeModel.h"\n'
                  '  # include /* header */ "TableRowFilterSupport.h"\n'
                  '#include <TableRowFilterIdentityState.h>\n'
                  '#include \\\n "中文头文件.h"\n'
                  '/* leading comment */ #include "SameName.h"\n'
                  'label.setText("SameName.h");\n')
        self.assertEqual([("SameName.h", 7)], list(i18n.extract_cpp_literals(source)))
        self.assertEqual([], list(i18n.extract_cpp_concatenated_literals(source)))

    def test_include_looking_ui_text_and_other_directives_still_audit(self) -> None:
        source = ('#define UI_LABEL "FieldTreeModel.h"\n'
                  'label.setText("TableRowFilterSupport.h");\n'
                  'label.setText("TableRowFilterIdentityState.h");\n'
                  'label.setText(R"(#include "中文正文.h")");\n')
        values = dict(i18n.extract_cpp_literals(source))
        for text in ("FieldTreeModel.h", "TableRowFilterSupport.h",
                     "TableRowFilterIdentityState.h", '#include "中文正文.h"'):
            self.assertIn(text, values)
        missing = i18n.audit(
            {text: i18n.ExtractedString(text) for text in values},
            {"translations": {}, "context_translations": {}, "source_translations": {}},
            {"translations": {}, "context_translations": {}, "source_translations": {}},
        )
        for text in ("FieldTreeModel.h", "TableRowFilterSupport.h", "TableRowFilterIdentityState.h"):
            for language in ("zh-CN", "en-US"):
                self.assertIn(f"missing {language} source translation: {text!r}", missing)

    def test_hash_after_code_is_not_an_include_directive(self) -> None:
        source = 'int value; #include "BodyText.h"\n'
        self.assertEqual([("BodyText.h", 1)], list(i18n.extract_cpp_literals(source)))

    def test_extracts_compiler_concatenated_literal(self) -> None:
        source = '''
QString value = QStringLiteral(
    "第一段：%1"
    /* C++ still concatenates across comments. */
    "；第二段：%2");
'''
        self.assertIn(
            ("第一段：%1；第二段：%2", 3),
            list(i18n.extract_cpp_concatenated_literals(source)),
        )

    def test_does_not_join_literals_across_punctuation(self) -> None:
        source = 'QStringList values{QStringLiteral("甲"), QStringLiteral("乙")};'
        self.assertEqual([], list(i18n.extract_cpp_concatenated_literals(source)))

    def test_extracts_referenced_semantic_keys(self) -> None:
        source = '''
language.bindText(label,
    QStringLiteral("settings.feature.label"),
    QStringLiteral("功能"));
translated("dialog.action.accept", "确定");
'''
        self.assertEqual(
            [("settings.feature.label", 3), ("dialog.action.accept", 5)],
            list(i18n.extract_semantic_key_references(source)),
        )

    def test_audit_rejects_missing_referenced_key(self) -> None:
        occurrence = i18n.Occurrence("Page.cpp", 42)
        errors = i18n.audit(
            {},
            {"translations": {}, "context_translations": {}, "source_translations": {}},
            {"translations": {}, "context_translations": {}, "source_translations": {}},
            {"page.action.run": [occurrence]},
        )
        self.assertIn(
            "missing zh-CN referenced semantic translation: 'page.action.run' (Page.cpp:42)",
            errors,
        )
        self.assertIn(
            "missing en-US referenced semantic translation: 'page.action.run' (Page.cpp:42)",
            errors,
        )


class CopyLintTests(unittest.TestCase):
    """界面文案规范检查（AGENTS.md「界面文案规范（强制）」）的规则用例。"""

    def test_source_location_flags_code_files_and_line_numbers(self) -> None:
        items = copy_items_from_source(
            'a->setToolTip(QStringLiteral("驱动会拒绝（hvm_ept_view.c:687-695）。"));\n'
            'b->setText(QStringLiteral("详见 HvmControl.cpp 的说明"));\n'
            'c->setText(QStringLiteral("脚本 tools/x.py:12 报错"));\n'
        )
        flagged = {
            violation.text
            for violation in copy_lint.find_copy_violations(items)
            if violation.rule.name == "source-location"
        }
        self.assertEqual(
            {"驱动会拒绝（hvm_ept_view.c:687-695）。", "详见 HvmControl.cpp 的说明", "脚本 tools/x.py:12 报错"},
            flagged,
        )

    def test_deployable_file_names_are_not_source_locations(self) -> None:
        items = copy_items_from_source(
            'a->setText(QStringLiteral("缺少随主程序部署的取证插件 kswordobjects.py。"));\n'
            'b->setText(QStringLiteral("选择 tools/ksword_mcp/server.py"));\n'
            'c->setText(QStringLiteral("已保存到 Ksword5.1.exe 同目录"));\n'
        )
        self.assertEqual(set(), violation_names(items))

    def test_markdown_flags_bold_headings_and_fences_but_not_comment_lines(self) -> None:
        items = copy_items_from_source(
            'a->setText(QStringLiteral("这是**加粗**文字"));\n'
            'b->setText(QStringLiteral("## 小标题\\n正文"));\n'
            'c->setText(QStringLiteral("```text\\n代码\\n```"));\n'
            'd->setText(QStringLiteral("# hosts 文件读取失败。\\n"));\n'
            'e->setText(QStringLiteral("乘方写作 2^32"));\n'
        )
        flagged = {
            violation.text
            for violation in copy_lint.find_copy_violations(items)
            if violation.rule.name == "markdown"
        }
        self.assertEqual({"这是**加粗**文字", "## 小标题\n正文", "```text\n代码\n```"}, flagged)

    def test_markdown_marker_exempts_only_marked_call_sites(self) -> None:
        marked = copy_items_from_source(
            '// copy-lint: markdown\n'
            'view->setMarkdown(QStringLiteral("## 对象关系\\n**重点**内容"));\n'
        )
        self.assertNotIn(("markdown", "zh-CN"), violation_names(marked))
        # 同一文本在另一处未标注时仍然报错：豁免必须每个界面出现位置都声明。
        mixed = copy_items_from_source(
            'view->setMarkdown(QStringLiteral("**重点**内容")); // copy-lint: markdown\n'
            'label->setText(QStringLiteral("**重点**内容"));\n'
        )
        self.assertIn(("markdown", "zh-CN"), violation_names(mixed))

    def test_self_reference_is_hard_rule(self) -> None:
        items = copy_items_from_source(
            'a->setText(QStringLiteral("我们不提供默认值"));\n'
            'b->setText(QStringLiteral("本工具复制的表格行"));\n'
            'c->setText(QStringLiteral("KSword 不提供默认值"));\n'
        )
        flagged = [
            violation for violation in copy_lint.find_copy_violations(items)
            if violation.rule.name == "self-reference"
        ]
        self.assertEqual(2, len(flagged))
        self.assertTrue(all(violation.rule.hard for violation in flagged))

    def test_log_stream_and_module_prefixed_logs_are_not_copy(self) -> None:
        items = copy_items_from_source(
            'info << tmpEvent << "我们在这里记录 file.cpp:12 的细节" << eol;\n'
            'err << tmpEvent\n'
            '    << "所以这一条跨行日志也不算界面文案"\n'
            '    << eol;\n'
            'label->setText(QStringLiteral("[进程] 我们写的模块日志"));\n'
        )
        self.assertEqual([], items)

    def test_english_translation_checked_for_location_and_markdown(self) -> None:
        source = 'a->setText(QStringLiteral("驱动会拒绝这次请求。"));\n'
        items = copy_items_from_source(
            source,
            {"驱动会拒绝这次请求。": "The driver rejects this (**see** hvm_ept_view.c:12)."},
        )
        self.assertEqual({("markdown", "en-US"), ("source-location", "en-US")}, violation_names(items))

    def test_soft_rules_cover_length_reasoning_disclaimer_and_jargon(self) -> None:
        long_text = "说明" * 70
        items = copy_items_from_source(
            f'a->setToolTip(QStringLiteral("{long_text}"));\n'
            'b->setText(QStringLiteral("读不到数据，所以无法判断。"));\n'
            'c->setText(QStringLiteral("这不是失败而是无读数。"));\n'
            'd->setText(QStringLiteral("通过不代表已生效。"));\n'
            'e->setText(QStringLiteral("驱动会回读确认，出错即 fail-closed。"));\n'
        )
        names = {name for name, _ in violation_names(items)}
        self.assertEqual({"length", "reasoning", "disclaimer", "jargon"}, names)

    def test_length_ignores_html_tags_and_honours_long_form_marker(self) -> None:
        tags = "<p><b></b></p>" * 20
        short_html = copy_items_from_source(f'a->setText(QStringLiteral("{tags}简短说明"));\n')
        self.assertNotIn(("length", "zh-CN"), violation_names(short_html))
        long_text = "折叠说明" * 40
        marked = copy_items_from_source(
            f'help->setText(QStringLiteral("{long_text}")); // copy-lint: long-form\n'
        )
        self.assertNotIn(("length", "zh-CN"), violation_names(marked))

    def test_knowledge_center_semantic_values_are_markdown_long_form(self) -> None:
        body = "### 对象关系图\n\n```text\nA -> B\n```\n" + "正文" * 80
        zh = empty_pack()
        en = empty_pack()
        zh["context_translations"] = {"kernel.knowledge.topic.demo.body": body, "page.other.tip": "**提示**"}
        en["context_translations"] = {"kernel.knowledge.topic.demo.body": "### Diagram", "page.other.tip": "**Tip**"}
        items = copy_items_from_source("", zh_pack=zh, en_pack=en)
        violations = copy_lint.find_copy_violations(items)
        # 知识中心正文的 Markdown 与长度都豁免；普通键的 **提示** 中英文各报一次。
        self.assertEqual(
            {
                ("markdown", "zh-CN", "context_translations['page.other.tip']"),
                ("markdown", "en-US", "context_translations['page.other.tip']"),
            },
            {(violation.rule.name, violation.language, violation.location) for violation in violations},
        )

    def test_pack_value_inherits_marker_of_identical_source_fallback(self) -> None:
        long_text = "数据模板字段" * 25
        zh = empty_pack()
        en = empty_pack()
        zh["translations"] = {"page.detail.template": long_text, "page.detail.other": long_text + "。"}
        en["translations"] = {"page.detail.template": "Template", "page.detail.other": "Other"}
        items = copy_items_from_source(
            '// copy-lint: long-form\n'
            f'text("page.detail.template", QStringLiteral("{long_text}"));\n',
            zh_pack=zh,
            en_pack=en,
        )
        flagged = {
            violation.location
            for violation in copy_lint.find_copy_violations(items)
            if violation.rule.name == "length"
        }
        # 逐字相同的语言包值继承豁免；文本不同的值仍按长度报错。
        self.assertEqual({"translations['page.detail.other']"}, flagged)

    def test_baseline_blocks_new_soft_violations_and_reports_stale_entries(self) -> None:
        items = copy_items_from_source(
            'a->setText(QStringLiteral("读不到数据，所以无法判断。"));\n'
            'b->setText(QStringLiteral("驱动会回读确认。"));\n'
        )
        # 两条都登记在基线：通过。
        baseline = [("reasoning", "读不到数据，所以无法判断。"), ("jargon", "驱动会回读确认。")]
        self.assertEqual([], copy_lint.audit_copy(items, baseline))
        # 只登记一条：另一条作为新增违规报错。
        errors = copy_lint.audit_copy(items, baseline[:1])
        self.assertEqual(1, len(errors))
        self.assertIn("new copy violates soft rule jargon", errors[0])
        # 基线里有已修好的条目：报过期。
        errors = copy_lint.audit_copy(items, baseline + [("length", "早已改掉的长文案")])
        self.assertEqual(1, len(errors))
        self.assertIn("stale copy baseline entry length", errors[0])

    def test_hard_rules_ignore_baseline(self) -> None:
        items = copy_items_from_source('a->setText(QStringLiteral("我们不提供默认值"));\n')
        errors = copy_lint.audit_copy(items, [("self-reference", "我们不提供默认值")])
        self.assertTrue(any(error.startswith("copy rule self-reference") for error in errors))

    def test_prune_only_removes_fixed_entries(self) -> None:
        items = copy_items_from_source('a->setText(QStringLiteral("驱动会回读确认。"));\n')
        baseline_path = Path(__file__).resolve().parent / "tests" / "_copy_baseline_prune_case.txt"
        baseline_path.parent.mkdir(exist_ok=True)
        try:
            copy_lint.write_copy_baseline(
                baseline_path,
                [("jargon", "驱动会回读确认。"), ("reasoning", "已经改掉的论证句，所以删除")],
            )
            removed = copy_lint.prune_copy_baseline(items, baseline_path)
            self.assertEqual(1, removed)
            self.assertEqual([("jargon", "驱动会回读确认。")], copy_lint.load_copy_baseline(baseline_path))
            # 再次修剪不会新增任何条目，即使当前还有未登记的违规。
            more = copy_items_from_source(
                'a->setText(QStringLiteral("驱动会回读确认。"));\n'
                'b->setText(QStringLiteral("新写的论证句，因此不该进基线"));\n'
            )
            self.assertEqual(0, copy_lint.prune_copy_baseline(more, baseline_path))
            self.assertEqual([("jargon", "驱动会回读确认。")], copy_lint.load_copy_baseline(baseline_path))
        finally:
            baseline_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
