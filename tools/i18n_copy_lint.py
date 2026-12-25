#!/usr/bin/env python3
"""KSword 界面文案规范检查（仓库根 AGENTS.md「界面文案规范（强制）」）。

由 i18n_language_pack.py 的 audit / copy-report / copy-baseline-prune 命令调用：
- 硬规则（源码位置、Markdown 标记、自称）对所有文案生效，违反即失败；
- 软规则（过长、论证句、免责句、开发术语）只拦新增文案，存量登记在
  tools/i18n_copy_baseline.txt，基线只减不增。
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


# HAN_RE：判断文本是否含汉字；只有中文文案参与规范检查。
HAN_RE = re.compile(r"[\u3400-\u4dbf\u4e00-\u9fff]")


@dataclass(frozen=True)
class OccurrenceContext:
    """文案出现位置的上下文：是否写入框架日志流，以及该处声明的 copy-lint 豁免标记。"""

    # is_log：该字面量所在语句是否为 dbg/info/warn/err/fatal 日志流输出。
    is_log: bool
    # markers：调用行或上一行注释中声明的豁免标记，如 {"markdown", "long-form"}。
    markers: frozenset[str]



# COPY_BASELINE_DEFAULT：软规则基线文件的默认位置（与本脚本同目录）。
COPY_BASELINE_DEFAULT = Path(__file__).resolve().parent / "i18n_copy_baseline.txt"
# COPY_LENGTH_LIMIT：去掉 HTML 标签后达到该字数即视为过长。
COPY_LENGTH_LIMIT = 120
# COPY_LOG_PREFIX_RE：以 [模块] 开头的日志串，不属于界面文案。
COPY_LOG_PREFIX_RE = re.compile(r"^\s*\[[^\]\r\n]{1,40}\]")
# COPY_LOG_STREAM_RE：Framework.h 日志流写法 info << … << eol。
COPY_LOG_STREAM_RE = re.compile(r"\b(?:dbg|info|warn|err|fatal)\s*<<")
# COPY_MARKER_RE：调用行或上一行里的豁免注释，如 // copy-lint: markdown。
COPY_MARKER_RE = re.compile(r"copy-lint:\s*([a-z-]+(?:\s*,\s*[a-z-]+)*)")
# COPY_HTML_TAG_RE：计算长度前去掉富文本标签。
COPY_HTML_TAG_RE = re.compile(r"<[^<>\r\n]+>")
# COPY_KEY_PREFIX_MARKERS：按语义键前缀登记的豁免。知识中心正文经 setMarkdown
# 渲染、本身就是帮助文档，因此同时豁免 Markdown 与长度规则。
COPY_KEY_PREFIX_MARKERS: dict[str, frozenset[str]] = {
    "kernel.knowledge.": frozenset({"markdown", "long-form"}),
}
# COPY_STATEMENT_WINDOW：判断日志语句时向前、向后最多查看的行数。
COPY_STATEMENT_WINDOW = 8
# COPY_BASELINE_HEADER：基线文件固定的说明头，prune 重写文件时原样保留。
COPY_BASELINE_HEADER = (
    "# KSword 界面文案软规则基线（见仓库根 AGENTS.md「界面文案规范（强制）」）。\n"
    "# 只减不增：改写后不再违反的条目用 copy-baseline-prune 删除；不要为通过检查而新增条目。\n"
    "# 格式：规则名<TAB>JSON 字符串。\n"
)


@dataclass(frozen=True)
class CopyRule:
    """一条文案规则。

    name：规则名（也是基线文件第一列）；hard：True 为硬规则；
    description：报错时的中文说明；pattern：匹配违规的正则，None 表示按长度判断；
    marker：可豁免该规则的 copy-lint 标记名，None 表示不可豁免；
    english：是否同时检查英文译文。
    """

    name: str
    hard: bool
    description: str
    pattern: re.Pattern[str] | None
    marker: str | None
    english: bool = False


COPY_RULES: tuple[CopyRule, ...] = (
    CopyRule(
        "source-location",
        True,
        "界面里出现源码文件名或行号",
        re.compile(
            r"(?<![\w.])[A-Za-z_][\w\-]*(?:/[\w\-]+)*\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx|inl)\b"
            r"|(?<![\w.])[\w\-]+\.(?:c|cc|cpp|cxx|h|hh|hpp|hxx|inl|py|ps1|cs|js|ts|rs|go):\d+"
        ),
        None,
        True,
    ),
    CopyRule(
        "markdown",
        True,
        "非 Markdown 控件里出现 Markdown 标记",
        re.compile(
            r"\*\*(?=\S)[^*\r\n]+?(?<=\S)\*\*|^[ \t]{0,3}#{2,6}[ \t]+\S|^[ \t]{0,3}```",
            re.MULTILINE,
        ),
        "markdown",
        True,
    ),
    CopyRule(
        "self-reference",
        True,
        "文案自称（我们/本项目/本客户端/本工具）",
        re.compile(r"我们|本项目|本客户端|本工具"),
        None,
    ),
    CopyRule(
        "length",
        False,
        f"文案过长（去掉 HTML 标签后达到 {COPY_LENGTH_LIMIT} 字）",
        None,
        "long-form",
    ),
    CopyRule(
        "reasoning",
        False,
        "论证句（所以/因此/不是…而是/而不是）",
        re.compile(r"所以|因此|而不是|不是[^。；！？\r\n]{0,40}?而是"),
        None,
    ),
    CopyRule(
        "disclaimer",
        False,
        "免责句（不代表/不等于/并非）",
        re.compile(r"不代表|不等于|并非"),
        None,
    ),
    CopyRule(
        "jargon",
        False,
        "开发术语或英文黑话",
        re.compile(
            r"兜底|回读|显式|判据|语义|在途|投影|门禁|账目|口径|收敛|链路"
            r"|fail-closed|fail-open|best-effort|no-op|fallback",
            re.IGNORECASE,
        ),
        None,
    ),
)


@dataclass
class CopyItem:
    """一条参与文案检查的用户可见文本。

    text：中文原文；location：首个出现位置（path:line 或语义键）；
    markers：每个界面出现位置都声明了的豁免标记；english：对应英文译文。
    """

    text: str
    location: str
    markers: frozenset[str]
    english: str | None


@dataclass(frozen=True)
class CopyViolation:
    """一次规则违反：rule 为规则，text 为原文，location 为位置，language 为 zh-CN/en-US。"""

    rule: CopyRule
    text: str
    location: str
    language: str


def copy_occurrence_context(source_lines: list[str], line: int) -> OccurrenceContext:
    """计算第 line 行（从 1 起）字面量的上下文。

    调用方式：copy_occurrence_context(源码行列表, 行号)。
    返回 OccurrenceContext：所在语句是否为框架日志流，以及本行和上一行声明的标记。
    """
    index = line - 1
    if index < 0 or index >= len(source_lines):
        return OccurrenceContext(False, frozenset())

    # 向前收集同一语句的续行：上一行以 ; { } 结尾说明语句在此之前已结束。
    start = index
    while start > 0 and index - start < COPY_STATEMENT_WINDOW:
        previous = source_lines[start - 1].split("//", 1)[0].rstrip()
        if not previous or previous.endswith((";", "{", "}")):
            break
        start -= 1
    # 向后收集到语句结束的分号为止。
    end = index
    while end + 1 < len(source_lines) and end - index < COPY_STATEMENT_WINDOW:
        current = source_lines[end].split("//", 1)[0].rstrip()
        if current.endswith(";"):
            break
        end += 1
    statement = "\n".join(source_lines[start : end + 1])
    is_log = COPY_LOG_STREAM_RE.search(statement) is not None

    # 豁免标记只认本行，以及紧邻上一行的纯注释行；上一行行尾的注释属于那一行自己的代码，
    # 不能顺带豁免下一行，避免一条注释影响一片代码。
    marker_lines = [source_lines[index]]
    if index > 0 and source_lines[index - 1].lstrip().startswith(("//", "/*", "*")):
        marker_lines.append(source_lines[index - 1])
    markers: set[str] = set()
    for marker_line in marker_lines:
        for match in COPY_MARKER_RE.finditer(marker_line):
            markers.update(part.strip() for part in match.group(1).split(","))
    return OccurrenceContext(is_log, frozenset(markers))


def is_copy_log_text(text: str) -> bool:
    """以 [模块] 开头的日志串不受文案规范约束。"""
    return COPY_LOG_PREFIX_RE.match(text) is not None


def copy_visible_length(text: str) -> int:
    """去掉富文本标签和首尾空白后的可见字数。"""
    return len(COPY_HTML_TAG_RE.sub("", text).strip())


def collect_copy_items(
    extracted: dict[str, ExtractedString],
    occurrence_context: dict[tuple[str, int], OccurrenceContext],
    zh_pack: dict,
    en_pack: dict,
    semantic_references: dict[str, list[Occurrence]] | None = None,
) -> list[CopyItem]:
    """汇总参与检查的文案：源码中的中文文本 + 语言包语义词条的中文值。

    调用方式：先用 extract_source_strings(..., occurrence_context_out=ctx) 抽取，
    再把结果和两个语言包传入。日志流文本、[模块] 日志串会被排除。
    """
    items: list[CopyItem] = []
    # source_markers：源码文本 → 它在源码处声明的豁免标记，供同文本的语言包值继承。
    source_markers: dict[str, frozenset[str]] = {}
    en_source = en_pack.get("source_translations", {})
    for text, entry in extracted.items():
        if not HAN_RE.search(text) or is_copy_log_text(text):
            continue
        # 只要有一处是界面用法就参与检查；全部出现都是日志流才跳过。
        ui_contexts = [
            occurrence_context.get((occurrence.path, occurrence.line), OccurrenceContext(False, frozenset()))
            for occurrence in entry.occurrences
        ]
        ui_contexts = [context for context in ui_contexts if not context.is_log]
        if not ui_contexts:
            continue
        # 豁免标记必须每个界面出现位置都声明，避免一处标注豁免另一处的同文本。
        markers = frozenset.intersection(*(context.markers for context in ui_contexts))
        source_markers[text] = markers
        first = entry.occurrences[0]
        english = en_source.get(text) if isinstance(en_source, dict) else None
        items.append(
            CopyItem(
                text,
                f"{first.path}:{first.line}",
                markers,
                english if isinstance(english, str) else None,
            )
        )

    # 语义词条：translations 与 context_translations 的中文值同样显示在界面上。
    for section in ("translations", "context_translations"):
        zh_section = zh_pack.get(section, {})
        en_section = en_pack.get(section, {})
        if not isinstance(zh_section, dict):
            continue
        for key, value in zh_section.items():
            if not isinstance(value, str) or not HAN_RE.search(value) or is_copy_log_text(value):
                continue
            # 语言包值与源码兜底文本逐字相同时，继承源码处声明的豁免标记；
            # 再按键前缀补充豁免（如知识中心正文的 markdown、long-form）。
            markers: set[str] = set(source_markers.get(value, frozenset()))
            for prefix, prefix_markers in COPY_KEY_PREFIX_MARKERS.items():
                if key.startswith(prefix):
                    markers.update(prefix_markers)
            english = en_section.get(key) if isinstance(en_section, dict) else None
            items.append(
                CopyItem(
                    value,
                    f"{section}[{key!r}]",
                    frozenset(markers),
                    english if isinstance(english, str) else None,
                )
            )
    return items


def copy_rule_matches(rule: CopyRule, text: str) -> bool:
    """判断一条文本是否违反规则。"""
    if rule.pattern is None:
        return copy_visible_length(text) >= COPY_LENGTH_LIMIT
    return rule.pattern.search(text) is not None


def find_copy_violations(items: Iterable[CopyItem]) -> list[CopyViolation]:
    """逐条文案、逐条规则检查，返回全部违反（含英文译文的硬规则违反）。"""
    violations: list[CopyViolation] = []
    for item in items:
        for rule in COPY_RULES:
            if rule.marker is not None and rule.marker in item.markers:
                continue
            if copy_rule_matches(rule, item.text):
                violations.append(CopyViolation(rule, item.text, item.location, "zh-CN"))
            if rule.english and item.english and copy_rule_matches(rule, item.english):
                violations.append(CopyViolation(rule, item.english, item.location, "en-US"))
    return violations


def load_copy_baseline(path: Path) -> list[tuple[str, str]]:
    """读取软规则基线：每行“规则名<TAB>JSON 字符串”，# 开头为注释。文件不存在视为空。"""
    if not path.exists():
        return []
    entries: list[tuple[str, str]] = []
    for line_number, raw_line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
        if not raw_line.strip() or raw_line.startswith("#"):
            continue
        rule_name, separator, payload = raw_line.partition("\t")
        if not separator:
            raise ValueError(f"{path}:{line_number}: copy baseline line must be 'rule<TAB>json-string'")
        text = json.loads(payload)
        if not isinstance(text, str):
            raise ValueError(f"{path}:{line_number}: copy baseline payload must be a JSON string")
        entries.append((rule_name, text))
    return entries


def write_copy_baseline(path: Path, entries: Iterable[tuple[str, str]]) -> None:
    """按规则顺序和原文排序写出基线（UTF-8 无 BOM、LF 换行），保证 diff 稳定。"""
    rule_order = {rule.name: index for index, rule in enumerate(COPY_RULES)}
    unique_entries = sorted(set(entries), key=lambda entry: (rule_order.get(entry[0], len(rule_order)), entry[1]))
    lines = [COPY_BASELINE_HEADER]
    for rule_name, text in unique_entries:
        lines.append(f"{rule_name}\t{json.dumps(text, ensure_ascii=False)}\n")
    path.write_bytes("".join(lines).encode("utf-8"))


def copy_preview(text: str, limit: int = 60) -> str:
    """报错用的单行预览。"""
    flat = text.replace("\n", "\\n")
    return flat if len(flat) <= limit else flat[:limit] + "…"


def audit_copy(items: list[CopyItem], baseline: list[tuple[str, str]]) -> list[str]:
    """执行文案规范检查，返回错误列表。

    硬规则：每次违反都是错误。软规则：未登记在基线的违反是错误；
    登记了但已不再违反的基线条目也是错误（提示用 copy-baseline-prune 删除）。
    """
    errors: list[str] = []
    soft_current: set[tuple[str, str]] = set()
    for violation in find_copy_violations(items):
        if violation.rule.hard:
            errors.append(
                f"copy rule {violation.rule.name} ({violation.rule.description}, {violation.language}) "
                f"at {violation.location}: {copy_preview(violation.text)!r}"
            )
            continue
        soft_current.add((violation.rule.name, violation.text))

    baseline_set = set(baseline)
    for rule_name, text in sorted(soft_current - baseline_set):
        location = next((item.location for item in items if item.text == text), "?")
        rule = next(rule for rule in COPY_RULES if rule.name == rule_name)
        errors.append(
            f"new copy violates soft rule {rule_name} ({rule.description}) at {location}: "
            f"{copy_preview(text)!r}; rewrite it per AGENTS.md, do not add it to the copy baseline"
        )
    stale = sorted(baseline_set - soft_current)
    for rule_name, text in stale[:20]:
        errors.append(
            f"stale copy baseline entry {rule_name}: {copy_preview(text)!r}; "
            "run copy-baseline-prune to remove fixed entries"
        )
    if len(stale) > 20:
        errors.append(f"... {len(stale) - 20} more stale copy baseline entries; run copy-baseline-prune")
    return errors


def prune_copy_baseline(items: list[CopyItem], baseline_path: Path) -> int:
    """只删除已不再违反的基线条目，从不新增；返回删除条数。"""
    baseline = load_copy_baseline(baseline_path)
    soft_current = {
        (violation.rule.name, violation.text)
        for violation in find_copy_violations(items)
        if not violation.rule.hard
    }
    kept = [entry for entry in baseline if entry in soft_current]
    write_copy_baseline(baseline_path, kept)
    return len(set(baseline)) - len(set(kept))


def copy_report_lines(items: list[CopyItem], baseline: list[tuple[str, str]]) -> list[str]:
    """按规则统计当前违反条数（按不同原文去重）及基线条目数。"""
    violations = find_copy_violations(items)
    lines = [f"copy items: {len(items)}"]
    for rule in COPY_RULES:
        texts = {violation.text for violation in violations if violation.rule is rule and violation.language == "zh-CN"}
        english = {violation.text for violation in violations if violation.rule is rule and violation.language == "en-US"}
        kind = "hard" if rule.hard else "soft"
        suffix = f", en-US {len(english)}" if rule.english else ""
        lines.append(f"{kind} {rule.name}: {len(texts)}{suffix}")
    lines.append(f"baseline entries: {len(set(baseline))}")
    return lines

