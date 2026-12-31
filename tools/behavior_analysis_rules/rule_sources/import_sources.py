#!/usr/bin/env python3
"""Fetch pinned rule DATA and convert a conservative, explicit subset to KSword IR.

Python standard library only. No upstream executable code or rule engine is used.
Unsupported source files/rules retain their original bytes and a reason in inventory.
"""
from __future__ import annotations
import argparse
import fnmatch
import hashlib
import io
import itertools
import json
from pathlib import Path
import re
import urllib.request
import zipfile
from source_notices import ForgeNotices, NoticeStore

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
SIGMA = "635f1c3ae68b35600caa2868b03edf44345e2ffb"
FORGE = "c6f27c4c2f767758efc7f6dfa6eb1fac9bc0127a"
RELEASE = "20261129"
FORGE_ZIP = "ef65493db678bd958408c75a8c989b090463d308149e2995bc6b469fd1414e5a"
MAX_DOWNLOAD = 64 * 1024 * 1024

def sha(data):
    return hashlib.sha256(data).hexdigest()

def fetch(url, target, expected=None, offline=False):
    if target.exists():
        data = target.read_bytes()
    else:
        if offline:
            raise ValueError("offline-source-missing:" + str(target))
        request = urllib.request.Request(url, headers={"User-Agent": "KSword-rule-data-import"})
        with urllib.request.urlopen(request, timeout=60) as response:
            data = response.read(MAX_DOWNLOAD + 1)
        if len(data) > MAX_DOWNLOAD:
            raise ValueError("source-download-too-large")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    if expected and sha(data) != expected:
        raise ValueError("source-hash-mismatch:" + str(target))
    return data

def strip_comment(text):
    quote = None
    start = True  # 引号只在键/值开头起语法作用，plain文本中的apostrophe不打开引号。
    index = 0
    while index < len(text):
        ch = text[index]
        if quote:
            if ch == quote:
                if quote == "'" and index + 1 < len(text) and text[index + 1] == "'":
                    index += 2
                    continue
                quote = None
            elif ch == "\\" and quote == '"':
                index += 1
        elif ch in "\"'" and start:
            quote = ch
        elif ch == "#" and (index == 0 or text[index - 1] in " \t\r\n"):
            return text[:index].rstrip(" \t")
        if not quote and ch not in " \t\r\n":
            start = (ch == ":" or (ch == "-" and start)) and (index + 1 == len(text) or text[index + 1] in " \t\r\n")
        index += 1
    return text.rstrip(" \t")

def quoted_end(text):
    """唯一首引号的关闭位置；单引号双写和双引号转义均不提前闭合。"""
    quote = text[0]
    index = 1
    while index < len(text):
        if text[index] == quote:
            if quote == "'" and index + 1 < len(text) and text[index + 1] == "'":
                index += 2
                continue
            return index
        if text[index] == "\\" and quote == '"':
            index += 1
        index += 1
    return None

def yaml_pair(text):
    """只认键外的冒号+分隔空白；URL、盘符和引号内冒号不是分隔符。"""
    if text.startswith(("'", '"')):
        end = quoted_end(text)
        if end is None:
            return None
        index = end + 1
        while index < len(text) and text[index] in " \t\r\n":
            index += 1
        if index == len(text) or text[index] != ":":
            return None
    else:
        index = next((i for i, ch in enumerate(text) if ch == ":" and
                      (i + 1 == len(text) or text[i + 1] in " \t\r\n")), len(text))
    if index == len(text) or (index + 1 < len(text) and text[index + 1] not in " \t\r\n"):
        return None
    key = text[:index].strip(" \t")
    if not key:
        raise ValueError("yaml-empty-key")
    return key, text[index + 1:].strip(" \t")

def scalar(text):
    text = strip_comment(text.strip(" \t"))
    if text.startswith(("'", '"')):
        if quoted_end(text) != len(text) - 1:
            raise ValueError("yaml-quoted-scalar")
        decoded = text[1:-1].replace("''", "'") if text[0] == "'" else json.loads(text)
        try:
            decoded.encode("utf-8")
        except UnicodeError as exc:
            raise ValueError("yaml-invalid-unicode") from exc
        return decoded
    if text.startswith("[") or text.startswith("{"):
        # YAML flow syntax is deliberately not guessed as JSON.
        raise ValueError("yaml-flow-collection")
    # YAML node properties and aliases can only start a node. Once a plain
    # scalar has begun, e.g. "Arts & Crafts" or "files *.txt", they are data.
    if text.startswith(("&", "*", "!")):
        raise ValueError("yaml-anchor-tag-alias")
    if text.startswith(("|", ">", "%", "@", "`", "]", "}", ",")) or re.match(r"^[?:-](?:\s|$)", text):
        raise ValueError("yaml-unsupported-scalar")
    if yaml_pair(text) is not None:
        raise ValueError("yaml-plain-colon")
    # YAML 1.2的这些非canonical隐式标量尚未实现；不能偷偷改成字符串。
    if text not in ("null", "true", "false") and text.lower() in ("null", "true", "false"):
        raise ValueError("yaml-unsupported-implicit-scalar")
    if re.fullmatch(r"[-+]?(?:(?:[0-9][0-9_]*\.[0-9_]*|\.[0-9_]+)(?:[eE][-+]?[0-9]+)?|[0-9][0-9_]*[eE][-+]?[0-9]+|0[xob][0-9a-fA-F_]+|[0-9]+_[0-9_]+)", text) or re.fullmatch(r"\+[0-9]+", text) or text.lower() in (".inf", "+.inf", "-.inf", ".nan"):
        raise ValueError("yaml-unsupported-implicit-scalar")
    if text in ("null", "~"):
        return None
    if text in ("true", "false"):
        return text == "true"
    if re.fullmatch(r"-?[0-9]+", text):
        number = int(text)
        if not -(1 << 63) <= number <= (1 << 64) - 1:
            raise ValueError("yaml-integer-range")
        return number
    return text

class MetadataBlockScalar(str):
    """Display-only block text; indentation/chomping are not decoded as rule data."""


def yaml_subset(text):
    """Block maps/sequences and folded plain/quoted scalars; no constructors or flow guessing."""
    try:
        text.encode("utf-8")
    except UnicodeError as exc:
        raise ValueError("yaml-invalid-unicode") from exc
    if re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x84\x86-\x9f\ufffe\uffff]", text):
        raise ValueError("yaml-nonprintable-character")
    # Python splitlines also splits Unicode separators which YAML1.2 does not fold.
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for raw in lines:
        if "\t" in raw[:len(raw) - len(raw.lstrip())]:
            raise ValueError("yaml-tab-indent")
    pos = 0

    def line(index):
        raw = lines[index]
        indent = len(raw) - len(raw.lstrip(" "))
        return indent, strip_comment(raw[indent:])

    def peek():
        nonlocal pos
        while pos < len(lines):
            indent, body = line(pos)
            if body:
                if body in ("---", "..."):
                    raise ValueError("yaml-multiple-documents")
                return indent, body
            pos += 1
        return None

    def sequence(body):
        return re.match(r"^-(?: +|$)", body)

    def value(text, indent, indentless=False):
        nonlocal pos
        if not text:
            child = peek()
            if child is None or child[0] < indent:
                return None
            child_indent, body = child
            # YAML permits an indentless sequence as the value of a mapping key.
            if child_indent == indent:
                return node(indent) if indentless and sequence(body) else None
            if sequence(body) or yaml_pair(body) is not None:
                return node(child_indent)
            # A scalar may start below the key or dash. Fold its remaining
            # lines relative to the parent, just as for an inline first line.
            text = body
            pos += 1
        elif re.fullmatch(r"[|>][-+]?", text):
            # Keep the display-only block reader limited to inline headers.
            block = []
            while pos < len(lines) and (not lines[pos].strip(" \t") or
                    len(lines[pos]) - len(lines[pos].lstrip(" ")) > indent):
                block.append(lines[pos].strip(" \t"))
                pos += 1
            return MetadataBlockScalar(("\n" if text[0] == "|" else " ").join(block))
        quoted = text.startswith(("'", '"'))
        parts, blanks = [text], 0
        initial_raw = lines[pos - 1].lstrip(" ")
        comment_ended = not quoted and strip_comment(initial_raw) != initial_raw.rstrip(" \t")
        while pos < len(lines):
            closed = quoted and quoted_end("".join(parts)) is not None
            if closed:
                break
            raw = lines[pos]
            if not raw.strip(" \t"):
                blanks += 1
                pos += 1
                continue
            next_indent = len(raw) - len(raw.lstrip(" "))
            if next_indent <= indent:
                break
            continuation = raw[next_indent:] if quoted else strip_comment(raw[next_indent:])
            if not continuation:
                comment_ended = True
                pos += 1  # Comment-only lines do not insert a character into a plain scalar.
                continue
            if not quoted and comment_ended:
                raise ValueError("yaml-plain-comment-continuation")
            if not quoted and (yaml_pair(continuation) is not None or sequence(continuation)):
                raise ValueError("yaml-unconsumed-child")
            if quoted and text[0] == '"' and re.search(r"(?<!\\)(?:\\\\)*\\$", parts[-1]):
                raise ValueError("yaml-quoted-escape-continuation")
            parts.extend(["\n" * blanks if blanks else " ", continuation.strip(" \t")])
            if not quoted:
                comment_ended = continuation != raw[next_indent:].rstrip(" \t")
            blanks = 0
            pos += 1
        joined = "".join(parts)
        # json.loads does not accept physical folded line breaks in quoted strings;
        # represent those breaks as escapes without touching the original escapes.
        if quoted and text[0] == '"':
            joined = joined.replace("\n", "\\n")
        return scalar(joined)

    def node(indent, first=None):
        nonlocal pos
        current = (indent, first) if first is not None else peek()
        is_list = bool(sequence(current[1]))
        result = [] if is_list else {}
        while current and current[0] == indent:
            body = current[1]
            if first is None:
                pos += 1
            first = None
            marker = sequence(body)
            if is_list:
                if not marker:
                    pos -= 1  # Same-indent map may follow an indentless value sequence.
                    break
                item = body[marker.end():]
                item_indent = indent + marker.end()
                if yaml_pair(item) is not None or sequence(item):
                    result.append(node(item_indent, item))
                else:
                    result.append(value(item, indent))
            else:
                if marker:
                    raise ValueError("yaml-mixed-container")
                pair = yaml_pair(body)
                if pair is None:
                    raise ValueError("yaml-map-syntax")
                key, raw_value = pair
                key = scalar(key)
                if not isinstance(key, str) or not key or isinstance(key, MetadataBlockScalar):
                    raise ValueError("yaml-map-key-type")
                if key == "<<":
                    raise ValueError("yaml-merge-key")
                if key in result:
                    raise ValueError("yaml-duplicate-key:" + key)
                result[key] = value(raw_value, indent, indentless=True)
            current = peek()
            if current and current[0] > indent:
                raise ValueError("yaml-unconsumed-child")
        return result

    first = peek()
    if first is None:
        raise ValueError("yaml-empty")
    if first[0] != 0:
        raise ValueError("yaml-root-indent")
    result = node(0)
    if peek() is not None:
        raise ValueError("yaml-trailing-content")
    return result

def logic(op, children):
    if not children:
        raise ValueError("empty-condition-group")
    return children[0] if len(children) == 1 else {"op": op, "args": children}

class Condition:
    # 输入来源条件及本作用域引用；YARA 4.3+的零量词与自有atleast(0)分开解释。
    def __init__(self, text, references, zero_is_none=False):
        self.tokens = re.findall(r"\$?[\w.*]+|[(),]|\S", text)
        self.pos = 0
        self.references = references
        self.zero_is_none = zero_is_none  # 仅YARA调用方显式选择“恰好零命中”语义。
    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else ""
    def take(self):
        value = self.peek()
        self.pos += 1
        return value
    def expression(self, precedence=0):
        token = self.take()
        if token == "not":
            left = {"op": "not", "args": [self.expression(3)]}
        elif token == "(":
            left = self.expression()
            if self.take() != ")":
                raise ValueError("condition-parenthesis")
        elif token in ("all", "any") or token.isdigit():
            if self.take() != "of":
                raise ValueError("condition-quantifier")
            patterns = []
            if self.peek() == "(":
                self.take()
                while self.peek() and self.peek() != ")":
                    patterns.append(self.take())
                    if self.peek() != ",":
                        break
                    self.take()
                if self.take() != ")":
                    raise ValueError("condition-pattern-set")
            else:
                patterns = [self.take()]
            names = [name for name in self.references if any(pattern == "them" or fnmatch.fnmatchcase(name, pattern) for pattern in patterns)]
            if not names:
                raise ValueError("condition-empty-set")
            # names是本作用域实际展开的引用；零命中必须扫描子条件，不能变为恒真。
            children = [self.references[name] for name in names]
            if self.zero_is_none and token.isdigit() and int(token) == 0:
                left = {"op": "not", "args": [{"op": "atleast", "count": 1, "args": children}]}
            else:
                left = {"op": "atleast", "count": len(names) if token == "all" else (1 if token == "any" else int(token)), "args": children}
        elif token in self.references:
            left = self.references[token]
        else:
            raise ValueError("condition-unsupported-token:" + token)
        while self.peek() in ("and", "or") and {"or": 1, "and": 2}[self.peek()] > precedence:
            op = self.take()
            left = logic(op, [left, self.expression({"or": 1, "and": 2}[op])])
        return left
    def parse(self):
        result = self.expression()
        if self.pos != len(self.tokens):
            raise ValueError("condition-trailing-token:" + self.peek())
        return result

def sigma_selection(value):
    if isinstance(value, list):
        return logic("or", [sigma_selection(item) for item in value])
    if not isinstance(value, dict):
        raise ValueError("sigma-keyword-search")
    nodes = []
    for key, values in value.items():
        if not isinstance(key, str):
            raise ValueError("sigma-field-type")
        field, *modifiers = key.split("|")
        if not field.strip():
            raise ValueError("sigma-empty-field")
        try:
            field.encode("utf-8")
        except UnicodeError as exc:
            raise ValueError("sigma-field-unicode") from exc
        if len(set(modifiers)) != len(modifiers):
            raise ValueError("sigma-duplicate-modifier:" + key)
        if any(mod not in ("contains", "startswith", "endswith", "all", "cased", "windash") for mod in modifiers):
            raise ValueError("sigma-modifier:" + key)
        modes = [mod for mod in modifiers if mod in ("contains", "startswith", "endswith")]
        if len(modes) > 1:
            raise ValueError("sigma-modifier-combination:" + key)
        values = values if isinstance(values, list) else [values]
        if any(isinstance(v, MetadataBlockScalar) for v in values):
            raise ValueError("sigma-block-scalar-value:" + key)
        if not values or any(not isinstance(v, (str, int, bool)) and v is not None for v in values):
            raise ValueError("sigma-value-type:" + key)
        if "windash" in modifiers and any(not isinstance(v, str) for v in values):
            raise ValueError("sigma-windash-value-type:" + key)
        if modes and any(v is None for v in values):
            raise ValueError("sigma-null-mode:" + key)
        for item in values:
            if isinstance(item, str):
                try:
                    item.encode("utf-8")
                except UnicodeError as exc:
                    raise ValueError("sigma-value-unicode:" + key) from exc
            elif isinstance(item, int) and not -(1 << 63) <= item <= (1 << 64) - 1:
                raise ValueError("sigma-integer-range:" + key)
        node = {"op": "field", "field": field, "mode": modes[0] if modes else "equals", "all": "all" in modifiers, "cased": "cased" in modifiers, "values": [str(v).lower() if isinstance(v, bool) else v for v in values]}
        if "windash" in modifiers:
            # Sigma string modifier: preserve the source values. The product
            # matcher handles -, /, en dash, em dash and horizontal bar.
            node["windash"] = True
        nodes.append(node)
    return logic("and", nodes)

def sigma_fields(node):
    if node["op"] == "field":
        yield node["field"]
    else:
        for child in node["args"]:
            yield from sigma_fields(child)


SIGMA_EVENT_TEXT = {
    "process_creation": ("进程规则：", "进程事件符合来源条件。", "Process event matches the source conditions."),
    "image_load": ("映像加载规则：", "映像加载事件符合来源条件。", "Image load event matches the source conditions."),
    "file_event": ("文件创建规则：", "文件创建事件符合来源条件。", "File creation event matches the source conditions."),
    "registry_set": ("注册表值设置规则：", "注册表值设置事件符合来源条件。", "Registry value set event matches the source conditions."),
}


def sigma_rule(text):
    rule = yaml_subset(text)
    if not isinstance(rule, dict):
        raise ValueError("sigma-rule-type")
    source = rule.get("logsource", {})
    if (not isinstance(source, dict) or source.get("product") != "windows"
            or not isinstance(source.get("category"), str) or source["category"] not in SIGMA_EVENT_TEXT
            or isinstance(source["product"], MetadataBlockScalar)
            or isinstance(source["category"], MetadataBlockScalar)
            or set(source) - {"product", "category", "definition"}):
        raise ValueError("sigma-logsource-not-mapped")
    if "definition" in source and not isinstance(source["definition"], str):
        raise ValueError("sigma-logsource-definition-type")
    detection = rule.get("detection")
    if not isinstance(detection, dict) or not isinstance(detection.get("condition"), str):
        raise ValueError("sigma-condition-type")
    if isinstance(detection["condition"], MetadataBlockScalar):
        raise ValueError("sigma-block-scalar-condition")
    if any(not isinstance(key, str) or not key for key in detection):
        raise ValueError("sigma-selection-name")
    if "timeframe" in detection or "correlation" in rule:
        raise ValueError("sigma-correlation")
    refs = {key: sigma_selection(value) for key, value in detection.items() if key != "condition"}
    ast = Condition(detection["condition"], refs).parse()
    # Each archived path belongs to its own event. Keep every other operand
    # for three-valued evaluation, including those under NOT.
    if source["category"] == "image_load" and "ImageLoaded" not in sigma_fields(ast):
        raise ValueError("sigma-image-load-without-loaded-path")
    if source["category"] == "file_event" and "TargetFilename" not in sigma_fields(ast):
        raise ValueError("sigma-file-event-without-target-filename")
    if source["category"] == "registry_set" and "TargetObject" not in sigma_fields(ast):
        raise ValueError("sigma-registry-set-without-target-object")
    return rule, ast

# Tokens consume comments and strings before punctuation, so braces in strings/regex
# cannot accidentally end a source rule. Regex syntax is checked separately.
YARA_TOKEN = re.compile(r'\s+|/\*[\s\S]*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|/(?:\\.|[^/\\\n])+/[is]*|\$[A-Za-z0-9_]*\*?|[A-Za-z_][A-Za-z_0-9]*|0x[0-9a-fA-F]+|[0-9]+|==|!=|<=|>=|\S')
def yara_tokens(text):
    return [(m.group(), m.start(), m.end()) for m in YARA_TOKEN.finditer(text) if not m.group().isspace() and not m.group().startswith(("//", "/*"))]


class YaraCondition(Condition):
    """The existing boolean grammar plus literal reads/file sizes, YARA only."""
    formats = {"uint8": 8, "uint8be": 8, "uint16": 16, "uint16be": 16,
               "uint32": 32, "uint32be": 32}
    comparisons = {"==", "!=", "<", "<=", ">", ">="}

    def __init__(self, tokens, references):
        # Keep the original token boundaries and multi-character comparisons.
        # Re-tokenizing a joined string could turn malformed constants into atoms.
        self.source_tokens = tokens
        self.tokens = [token[0] for token in tokens]
        self.pos = 0
        self.references = references
        self.zero_is_none = True

    def unsigned_literal(self, maximum, decimal_units=False):
        index = self.pos
        word = self.take()
        if not re.fullmatch(r"(?:0x[0-9a-fA-F]+|[0-9]+)", word):
            raise ValueError("yara-uint-constant:" + word)
        last = index
        multiplier = 1
        if (decimal_units and re.fullmatch(r"[0-9]+", word) and self.peek() in ("KB", "MB")
                and self.source_tokens[index][2] == self.source_tokens[self.pos][1]):
            # YARA postfixes attach to decimal constants; whitespace/comments
            # between the digits and unit are not a compound numeric literal.
            multiplier = 1024 if self.take() == "KB" else 1048576
            last = self.pos - 1
        begin, end = self.source_tokens[index][1], self.source_tokens[last][2]
        # Do not accept the numeric prefix of e.g. 1and, 0x01or or 4_offset.
        # Comments/whitespace can separate tokens; source-adjacent word pieces
        # and decimal points cannot split a simple constant into valid syntax.
        if ((index and self.source_tokens[index - 1][2] == begin
             and (self.tokens[index - 1][-1].isalnum() or self.tokens[index - 1][-1] in "_."))
                or (last + 1 < len(self.tokens) and self.source_tokens[last + 1][1] == end
                    and (self.tokens[last + 1][0].isalnum() or self.tokens[last + 1][0] in "_."))):
            raise ValueError("yara-uint-constant-boundary")
        base = 16 if word.startswith("0x") else 10
        digits = (word[2:] if base == 16 else word).lower().lstrip("0") or "0"
        limit = format(maximum // multiplier, "x" if base == 16 else "d")
        if len(digits) > len(limit) or (len(digits) == len(limit) and digits > limit):
            raise ValueError("yara-uint-constant-range")
        return int(digits, base) * multiplier

    def read_uint(self):
        form = self.take()
        if self.take() != "(":
            raise ValueError("yara-uint-offset")
        offset = self.unsigned_literal((1 << 63) - 1)
        if self.take() != ")":
            raise ValueError("yara-uint-offset")
        comparison = self.take()
        if comparison not in self.comparisons:
            raise ValueError("yara-uint-comparison")
        value = self.unsigned_literal((1 << self.formats[form]) - 1)
        return {"op": "read-uint", "format": form, "offset": offset,
                "comparison": comparison, "value": value}

    def read_file_size(self):
        self.take()  # The expression/anonymous guard already matched filesize.
        comparison = self.take()
        if comparison not in self.comparisons:
            raise ValueError("yara-filesize-comparison")
        value = self.unsigned_literal((1 << 63) - 1, decimal_units=True)
        return {"op": "file-size", "comparison": comparison, "value": value}

    def expression(self, precedence=0):
        if self.peek() == "filesize":
            left = self.read_file_size()
        elif self.peek() in self.formats:
            left = self.read_uint()
        else:
            return super().expression(precedence)
        while self.peek() in ("and", "or") and {"or": 1, "and": 2}[self.peek()] > precedence:
            op = self.take()
            left = logic(op, [left, self.expression({"or": 1, "and": 2}[op])])
        return left

# 输入同一来源文件的完整词元，只检查顶层global声明；字符串、注释及规则正文不作声明。
# gate作用于整个文件，不能因它出现在普通规则之后就丢掉依赖并发布确定命中。
def yara_file_has_global_gate(tokens):
    depth = 0  # 规则和hex正文的大括号深度；顶层才可能声明global规则。
    for word, _, _ in tokens:
        if depth == 0 and word == "global":
            return True
        if word == "{":
            depth += 1
        elif word == "}":
            depth -= 1
    return False

def yara_string(text):
    """YARA quoted byte strings; unsupported escapes are explicit failures."""
    output = bytearray()
    index = 1
    while index < len(text) - 1:
        ch = text[index]
        index += 1
        if ch == "\\":
            escape = text[index]
            index += 1
            if escape == "x":
                output.append(int(text[index:index + 2], 16))
                index += 2
            elif escape in {'n': 10, 'r': 13, 't': 9, '\\': 92, '"': 34}:
                output.append({'n': 10, 'r': 13, 't': 9, '\\': 92, '"': 34}[escape])
            else:
                raise ValueError("yara-string-escape")
        elif ord(ch) < 128:
            output.append(ord(ch))
        else:
            raise ValueError("yara-nonascii-string")
    if not output:
        raise ValueError("yara-empty-string")
    return output.hex()

# Bound the extra work of translating jumps and finite branches. A large range or product is
# rejected in full before constructing any wildcard runs or enumerating tuples.
MAX_JUMP_VARIANTS = 256
MAX_JUMP_BYTES = 64 * 1024
MAX_RULE_JUMP_VARIANTS = 512
MAX_RULE_JUMP_BYTES = 256 * 1024
MAX_RULE_JUMP_LEAVES = 4096


def hex_run(tokens, index, delimiters):
    """The tokenizer can split a byte, but whitespace cannot join two nibbles."""
    start = index
    digits = 0
    while index < len(tokens) and tokens[index][0] not in delimiters:
        word, begin, _ = tokens[index]
        if (not re.fullmatch(r"[a-fA-F0-9?]+", word) or
                (digits % 2 and begin != tokens[index - 1][2])):
            raise ValueError("yara-hex-jump-alternative")
        digits += len(word)
        index += 1
    if not digits or digits % 2:
        raise ValueError("yara-hex-jump-syntax")
    if digits > 2 * MAX_JUMP_BYTES:
        raise ValueError("yara-hex-jump-declaration-limit")
    return "".join(t[0] for t in tokens[start:index]).lower(), index


class HexJumps:
    """A single YARA hex declaration, split at fixed or closed decimal jumps."""

    @staticmethod
    def distance(word):
        if not re.fullmatch(r"0|[1-9][0-9]*", word):
            raise ValueError("yara-hex-jump-syntax")
        if len(word) > len(str(MAX_JUMP_BYTES)) or int(word) > MAX_JUMP_BYTES:
            raise ValueError("yara-hex-jump-declaration-limit")
        return int(word)

    @classmethod
    def gap(cls, tokens, index):
        # index points just after '['. Both syntaxes use exactly the same bounds.
        if index >= len(tokens):
            raise ValueError("yara-hex-jump-syntax")
        low = high = cls.distance(tokens[index][0])
        index += 1
        if index < len(tokens) and tokens[index][0] == "-":
            index += 1
            if index >= len(tokens):
                raise ValueError("yara-hex-jump-syntax")
            high = cls.distance(tokens[index][0])
            index += 1
        if index >= len(tokens) or tokens[index][0] != "]" or high == 0 or low > high:
            raise ValueError("yara-hex-jump-syntax")
        return range(low, high + 1), index + 1

    def __init__(self, tokens):
        self.parts = []
        self.gaps = []
        self.variants = 1
        longest = 0
        index = 0
        while True:
            part, index = hex_run(tokens, index, ("[",))
            longest += len(part) // 2
            if longest * self.variants > MAX_JUMP_BYTES:
                raise ValueError("yara-hex-jump-declaration-limit")
            self.parts.append(part)
            if index == len(tokens):
                break
            gap, index = self.gap(tokens, index + 1)
            self.variants *= len(gap)
            longest += gap[-1]
            if self.variants > MAX_JUMP_VARIANTS or longest * self.variants > MAX_JUMP_BYTES:
                raise ValueError("yara-hex-jump-declaration-limit")
            self.gaps.append(gap)
        self.max_bytes = self.variants * longest

    def patterns(self):
        for distances in itertools.product(*self.gaps):
            yield self.parts[0] + "".join("??" * n + part for n, part in zip(distances, self.parts[1:]))


def hex_terms(tokens):
    """Yield whole-byte runs, unexpanded jumps and branch delimiters."""
    index = 0
    while index < len(tokens):
        word = tokens[index][0]
        if word in ("(", "|", ")"):
            yield word
            index += 1
        elif word == "[":
            gap, index = HexJumps.gap(tokens, index + 1)
            yield gap
        else:
            run, index = hex_run(tokens, index, ("(", "|", ")", "["))
            yield run


def literal_regex_terms(text):
    """Only printable ASCII literals, byte escapes, parentheses and alternation."""
    run = bytearray()
    index = 0
    while index < len(text):
        ch = text[index]
        index += 1
        if ch in "()|":
            if run:
                yield run.hex()
                run.clear()
            yield ch
            continue
        if ch == "\\":
            escape = text[index:index + 1]
            index += 1
            if escape == "x" and re.fullmatch(r"[0-9A-Fa-f]{2}", text[index:index + 2]):
                run.append(int(text[index:index + 2], 16))
                index += 2
            elif escape in ("n", "r", "t"):
                run.append({"n": 10, "r": 13, "t": 9}[escape])
            elif escape and escape in r"\/.()|[]{}*+?^$":
                run.append(ord(escape))
            else:
                raise ValueError("yara-regex-string")
        elif not 32 <= ord(ch) <= 126 or ch in "./[]{}*+?^$":
            raise ValueError("yara-regex-string")
        else:
            run.append(ord(ch))
        if len(run) > MAX_JUMP_BYTES:
            raise ValueError("yara-hex-jump-declaration-limit")
    if run:
        yield run.hex()


class ByteAlternatives:
    """Plan finite concatenations and choices without enumerating any product."""

    def __init__(self, terms, *, regex=False, depth=0):
        error = "yara-regex-string" if regex else "yara-hex-jump-alternative"
        if depth > 16:
            raise ValueError(error)
        self.branches = []
        self.variants = self.longest = 0
        branch = []
        count, length = 1, 0
        while True:
            term = next(terms, None)
            if term in (None, "|", ")"):
                if (not branch or isinstance(branch[-1], range) or
                        (term is None and depth) or (term == ")" and not depth) or
                        (term == "|" and not regex and not depth)):
                    raise ValueError(error)
                self.branches.append(branch)
                self.variants += count
                self.longest = max(self.longest, length)
                if term != "|":
                    if depth and not regex and len(self.branches) < 2:
                        raise ValueError(error)
                    self.max_bytes = self.variants * self.longest
                    return
                branch = []
                count, length = 1, 0
                continue
            if term == "(":
                term = ByteAlternatives(terms, regex=regex, depth=depth + 1)
                count *= term.variants
                length += term.longest
            elif isinstance(term, range):
                # Do not extend YARA's special jump rules inside alternatives.
                if depth or not branch or isinstance(branch[-1], range):
                    raise ValueError(error)
                count *= len(term)
                length += term[-1]
            else:
                length += len(term) // 2
            total = self.variants + count
            if total > MAX_JUMP_VARIANTS or total * max(self.longest, length) > MAX_JUMP_BYTES:
                raise ValueError("yara-hex-jump-declaration-limit")
            branch.append(term)

    @staticmethod
    def choices(part):
        if isinstance(part, str):
            return (part,)
        if isinstance(part, range):
            return ("??" * length for length in part)
        return part.patterns()

    def patterns(self):
        for branch in self.branches:
            for parts in itertools.product(*(self.choices(part) for part in branch)):
                yield "".join(parts)


def expand_hex_jumps(strings, plans, ast):
    # Check the whole rule, including repeated condition references in the
    # serialized tree. The AST still has exactly one leaf per source reference.
    if (sum(plan.variants for plan in plans.values()) > MAX_RULE_JUMP_VARIANTS or
            sum(plan.max_bytes for plan in plans.values()) > MAX_RULE_JUMP_BYTES):
        raise ValueError("yara-hex-jump-rule-limit")
    pending = [ast]
    leaves = 0
    targets = {}
    while pending:
        node = pending.pop()
        if node["op"] == "string" and node["id"] in plans:
            leaves += plans[node["id"]].variants
            if leaves > MAX_RULE_JUMP_LEAVES:
                raise ValueError("yara-hex-jump-rule-limit")
            # Condition can reuse the very same leaf object for repeated references.
            targets[id(node)] = node
        pending.extend(node.get("args", ()))

    reserved = {item["id"] for item in strings}
    expanded = []
    alternatives = {}
    for ordinal, item in enumerate(strings, 1):
        name = item["id"]
        if name not in plans:
            expanded.append(item)
            continue
        children = []
        fullwords = set()
        for variant, pattern in enumerate(plans[name].patterns(), 1):
            identifier = name
            if variant > 1:
                identifier = f"$__ksword_jump_{ordinal}_{variant}"
                while identifier in reserved:
                    identifier += "_"
                reserved.add(identifier)
            expanded.append({**item, "id": identifier, "hex": pattern})
            children.append({"op": "string", "id": identifier})
            if item["fullword"]:
                literal = bytes.fromhex(pattern)
                fullwords.add(literal.lower() if item["nocase"] else literal)
        # A short regex branch can win at the same offset but fail its word
        # boundary. Do not assume the regex engine retries a longer branch.
        ordered = sorted(fullwords)
        if any(b.startswith(a) for a, b in zip(ordered, ordered[1:])):
            raise ValueError("yara-regex-fullword-prefix")
        alternatives[name] = logic("or", children)

    # Quantifiers and globs were already resolved over the original declarations.
    # Replace only their leaves. Matching two lengths still counts exactly once.
    for node in targets.values():
        replacement = alternatives[node["id"]]
        node.clear()
        node.update(replacement)
    return expanded, ast


def yara_rule(tokens):
    words = [t[0] for t in tokens]
    if "private" in words[:3] or "global" in words[:3]:
        raise ValueError("yara-private-global-dependency")
    si = words.index("strings") if "strings" in words else -1
    ci = words.index("condition") if "condition" in words else -1
    if si < 0 or ci < si or words[si + 1] != ":" or words[ci + 1] != ":":
        raise ValueError("yara-sections")
    strings = []
    plans = {}
    # Reserve every source name before allocating anonymous IDs, including names
    # declared later. The output ID records the one-based declaration ordinal;
    # the ordered strings and original rule source identify its declaration.
    named = {word for word in words[si + 2:ci]
             if re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", word)}
    anonymous = {}
    pos = si + 2
    while pos < ci:
        name = words[pos]
        if not (name == "$" or re.fullmatch(r"\$[A-Za-z_][A-Za-z0-9_]*", name)) or words[pos + 1] != "=":
            raise ValueError("yara-string-declaration")
        if name == "$":
            ordinal = len(strings) + 1
            name = "$__ksword_anonymous_" + str(ordinal)
            while name in named:
                name += "_"
            # This internal key cannot be a source identifier or match a $prefix*.
            # `them` and $* see it; the leaf uses the runtime-compatible output ID.
            anonymous[name] = "$@anonymous:" + str(ordinal)
        pos += 2
        value = words[pos]
        pos += 1
        modifiers = []
        if value.startswith('"'):
            pattern = yara_string(value)
        elif value == "{":
            end = words.index("}", pos)
            if "|" in words[pos:end]:
                plans[name] = ByteAlternatives(hex_terms(tokens[pos:end]))
                pattern = None
            elif "[" in words[pos:end]:
                plans[name] = HexJumps(tokens[pos:end])
                pattern = None  # Materialize only after checking the entire rule.
            else:
                raw = "".join(words[pos:end])
                if not raw or len(raw) % 2 or re.search(r"[^A-Fa-f0-9?]", raw):
                    raise ValueError("yara-hex-jump-alternative")
                pattern = raw.lower()
            pos = end + 1
        elif value.startswith("/"):
            literal, delimiter, flags = value[1:].rpartition("/")
            if not delimiter or flags not in ("", "i", "s", "is"):
                raise ValueError("yara-regex-string")
            # Dot is not in the grammar, so the dot-all flag has no effect.
            if "i" in flags:
                modifiers.append("nocase")
            plans[name] = ByteAlternatives(literal_regex_terms(literal), regex=True)
            pattern = None
        else:
            raise ValueError("yara-regex-string")
        while pos < ci and not words[pos].startswith("$"):
            if (words[pos] not in ("ascii", "wide", "nocase", "fullword") or
                    (value == "{" and (pattern is None or "?" in pattern)) or
                    (value.startswith("/") and words[pos] in modifiers)):
                raise ValueError("yara-string-modifier:" + words[pos])
            modifiers.append(words[pos])
            pos += 1
        if name in [s["id"] for s in strings]:
            raise ValueError("yara-duplicate-string")
        strings.append({"id": name, "hex": pattern, "ascii": "wide" not in modifiers or "ascii" in modifiers, "wide": "wide" in modifiers, "nocase": "nocase" in modifiers, "fullword": "fullword" in modifiers})
    if not strings:
        raise ValueError("yara-string-declaration")
    refs = {anonymous.get(s["id"], s["id"]): {"op": "string", "id": s["id"]} for s in strings}
    condition_tokens = tokens[ci + 2:-1]
    condition_words = words[ci + 2:-1]
    condition = " ".join(condition_words)
    parser = YaraCondition(condition_tokens, refs)
    if anonymous or plans:
        # The shared parser intentionally serves other source languages too.
        # Admit only the string/boolean/constant-read subset here: in particular,
        # bare globs, rule dependencies and bare $ must not reach internal keys.
        guard = "yara-anonymous-" if anonymous else "yara-jump-"
        index = 0
        while index < len(condition_words):
            word = condition_words[index]
            if word in parser.formats or word == "filesize":
                # Only a fully decoded numeric atom bypasses the source-reference
                # guard. Its constants never become quantifier-set references.
                parser.pos = index
                if word == "filesize":
                    parser.read_file_size()
                else:
                    parser.read_uint()
                index = parser.pos
                continue
            if word.startswith("$"):
                if not (word == "$*" or word in named or
                        (re.fullmatch(r"\$(?:[A-Za-z_][A-Za-z0-9_]*)?\*", word)
                         and any(fnmatch.fnmatchcase(name, word) for name in named))):
                    raise ValueError(guard + "source-reference:" + word)
            elif word == "them":
                if (index < 2 or condition_words[index - 1] != "of"
                        or not (condition_words[index - 2] in ("all", "any")
                                or condition_words[index - 2].isdigit())):
                    raise ValueError(guard + "them-context")
            elif word == "of":
                if index + 1 >= len(condition_words) or condition_words[index + 1] not in ("them", "("):
                    raise ValueError(guard + "string-set")
                if plans and condition_words[index + 1] == "(":
                    # No non-string rule references or empty terms may disappear
                    # when the shared selector builds the union of matched IDs.
                    term = index + 2
                    while term < len(condition_words) and condition_words[term].startswith("$"):
                        term += 1
                        if term < len(condition_words) and condition_words[term] == ")":
                            break
                        if term >= len(condition_words) or condition_words[term] != ",":
                            raise ValueError(guard + "string-set")
                        term += 1
                    else:
                        raise ValueError(guard + "string-set")
            elif word not in ("all", "any", "not", "and", "or", "(", ")", ",") and not word.isdigit():
                raise ValueError("condition-unsupported-token:" + word)
            index += 1
    parser.pos = 0
    ast = parser.parse()
    if plans:
        strings, ast = expand_hex_jumps(strings, plans, ast)
    return strings, condition, ast

def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    destination = parser.add_mutually_exclusive_group()
    destination.add_argument("--output", type=Path)
    destination.add_argument("--candidate", metavar="NAME", help="Offline research build under cache/NAME, preserving the reviewed input, inventory and lock")
    parser.add_argument("--cache", type=Path, default=HERE / "cache")
    parser.add_argument("--offline", action="store_true", help="Require cached archives and root licenses; never download")
    args = parser.parse_args()
    cache = args.cache.resolve()
    development_root = HERE
    locked = {}
    if args.candidate is not None:
        from candidate_inventory import candidate_destination, read_pins
        development_root = candidate_destination(HERE / "cache", args.candidate)
        args.output = development_root / "behavior_analysis_source_rules.json"
        args.offline = True
        locked = read_pins(HERE / "source-lock.json", SIGMA, FORGE, RELEASE, FORGE_ZIP)
    elif args.output is None:
        args.output = ROOT / "Ksword5.1/Ksword5.1/profiles/behavior_analysis_source_rules.json"
    sigma_url = f"https://codeload.github.com/SigmaHQ/sigma/zip/{SIGMA}"
    sigma_bytes = fetch(sigma_url, cache / "sigma.zip", locked.get("sigma", {}).get("sha256"), offline=args.offline)
    forge_url = f"https://github.com/YARAHQ/yara-forge/releases/download/{RELEASE}/yara-forge-rules-full.zip"
    forge_bytes = fetch(forge_url, cache / "yara-forge-full.zip", FORGE_ZIP, offline=args.offline)
    sigma_zip = zipfile.ZipFile(io.BytesIO(sigma_bytes))
    forge_zip = zipfile.ZipFile(io.BytesIO(forge_bytes))
    rules, inventory, sources = [], [], []
    licenses = HERE / "licenses"
    if args.candidate is not None:
        development_root.mkdir(exist_ok=False)
        (development_root / "licenses").mkdir()
    notice_root = args.output.parent / "behavior_analysis_source_notices"
    notices = NoticeStore(notice_root)
    sigma_license = None
    for source, commit, license_path, url, data in [
        ("sigma", SIGMA, "LICENSE", sigma_url, sigma_bytes),
        ("yara-forge", FORGE, "LICENSE", forge_url, forge_bytes),
    ]:
        license_bytes = fetch(f"https://raw.githubusercontent.com/{'SigmaHQ/sigma' if source == 'sigma' else 'YARAHQ/yara-forge'}/{commit}/{license_path}", licenses / (source + ".txt"), locked.get(source, {}).get("licenseSha256"), offline=args.offline)
        if args.candidate is not None:
            (development_root / "licenses" / (source + ".txt")).write_bytes(license_bytes)
        sources.append({"id": source, "version": commit, "release": RELEASE if source == "yara-forge" else None, "url": url, "sha256": sha(data), "licenseFile": "licenses/" + source + ".txt", "licenseSha256": sha(license_bytes), "licenseScope": "rules: DRL-1.1" if source == "sigma" else "Forge tool: GPL-3.0; rules retain individual package notices"})
        notices.packages.append({"kind": "repository-root" if source == "sigma" else "forge-tool-only",
                                 "sourceId": source, "version": commit, "notice": notices.retain(license_bytes),
                                 "licenseScope": sources[-1]["licenseScope"]})
        if source == "sigma":
            sigma_license = license_bytes
    for name in sorted(sigma_zip.namelist()):
        relative = name.partition("/")[2]
        if not relative.startswith(("rules/", "rules-emerging-threats/", "rules-threat-hunting/", "rules-compliance/")) or not relative.endswith((".yml", ".yaml")):
            continue
        raw = sigma_zip.read(name)
        text = raw.decode("utf-8-sig")
        source = {"id": "sigma", "version": SIGMA, "path": relative, "fileSha256": sha(raw), "url": f"https://github.com/SigmaHQ/sigma/blob/{SIGMA}/{relative}", "license": "DRL-1.1"}
        # Keep source coordinates and condition metadata; the pinned archive hash
        # is the immutable original, so do not duplicate whole YAML in product data.
        record = {"source": source}
        try:
            rule, ast = sigma_rule(text)
            rule_id = str(rule["id"])
            source.update({"ruleId": rule_id, "author": rule.get("author"), "originalTitle": rule.get("title"), "originalDescription": rule.get("description"), "logsource": rule["logsource"], "originalCondition": rule["detection"], "references": rule.get("references", [])})
            fields = sorted(set(sigma_fields(ast)))
            prefix, summary_zh, summary = SIGMA_EVENT_TEXT[rule["logsource"]["category"]]
            rules.append({"ruleId": "sigma." + rule_id, "kind": "sigma", "title": rule["title"],
                          "summary": summary, "titleZh": prefix + rule["title"], "summaryZh": summary_zh,
                          "source": source, "ast": ast, "fields": fields})
            record.update({"status": "converted", "ruleId": "sigma." + rule_id, "fields": fields})
        except (ValueError, KeyError, TypeError, IndexError) as exc:
            record.update({"status": "unsupported", "reason": str(exc)})
        inventory.append(record)
        source["noticeEvidence"] = notices.sigma(source, raw, sigma_license)
    for name in sorted(forge_zip.namelist()):
        if not name.endswith((".yar", ".yara")):
            continue
        raw = forge_zip.read(name)
        text = raw.decode("utf-8-sig")
        member_notices = ForgeNotices(notices, raw, name, sha(forge_bytes), YARA_TOKEN)
        tokens = yara_tokens(text)
        global_gate = yara_file_has_global_gate(tokens)  # 完整来源作用域先判依赖，声明次序不改变准入。
        pos = 0
        while pos < len(tokens):
            if tokens[pos][0] != "rule":
                pos += 1
                continue
            start = pos
            while start and tokens[start - 1][0] in ("global", "private"):
                start -= 1
            rule_name = tokens[pos + 1][0]
            body = pos + 2
            while body < len(tokens) and tokens[body][0] != "{":
                body += 1
            end, depth = body + 1, 1
            while end < len(tokens) and depth:
                depth += (tokens[end][0] == "{") - (tokens[end][0] == "}")
                end += 1
            if depth:
                raise ValueError("yara-unclosed-rule:" + rule_name)
            begin_char, end_char = tokens[start][1], tokens[end - 1][2]
            original = text[begin_char:end_char]
            # Upstream package embeds repository licenses and commits before rules.
            header_start = text.rfind("/*", 0, begin_char)
            header = text[header_start:begin_char] if header_start >= 0 else ""
            source = {"id": "yara-forge", "version": FORGE, "release": RELEASE, "path": name, "ruleId": rule_name, "fileSha256": sha(raw), "ruleSha256": sha(original.encode()), "url": forge_url, "sourceOffsetCharacters": begin_char}
            record = {"source": source, "packageNoticeSha256": sha(header.encode()), "status": "unsupported"}
            try:
                if global_gate:
                    raise ValueError("yara-global-gate")
                strings, condition, ast = yara_rule(tokens[start:end])
                meta = dict(re.findall(r'\b(author|description|source_url|license_url|reference)\s*=\s*("(?:\\.|[^"\\])*")', original))
                source.update({key: json.loads(value) for key, value in meta.items()})
                source["packageNoticeSha256"] = sha(header.encode())
                rules.append({"ruleId": "yara-forge." + rule_name, "kind": "yara-bytes", "title": rule_name, "titleZh": "内容规则：" + rule_name, "summary": "Captured bytes match the source rule.", "summaryZh": "已采字节符合来源规则。", "source": source, "strings": strings, "ast": ast, "originalCondition": condition})
                record["status"] = "converted"
            except (ValueError, KeyError, TypeError, IndexError) as exc:
                record["reason"] = str(exc)
            inventory.append(record)
            source["noticeEvidence"] = member_notices.rule(source, begin_char, end_char)
            pos = end
    counts = {source: {status: sum(r["source"]["id"] == source and r["status"] == status for r in inventory) for status in ("converted", "unsupported")} for source in ("sigma", "yara-forge")}
    if args.candidate is not None:
        from candidate_inventory import inventory_delta
        delta = inventory_delta(HERE / "inventory.jsonl", inventory)
        write_json(development_root / "conversion-delta.json", delta)
        if delta["lostConversions"]:
            raise ValueError("candidate-lost-conversions:see-conversion-delta")
    notice_index = notices.finish(sources)
    for source in sources:
        source["noticeIndexFile"] = notice_root.name + "/" + notice_index["file"]
        source["noticeIndexSha256"] = notice_index["sha256"]
    # Inventory is a development artifact; the executable loads only converted IR.
    with (development_root / "inventory.jsonl").open("w", encoding="utf-8") as out:
        for record in inventory:
            out.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")
    write_json(development_root / "source-lock.json", {"schemaVersion": 1, "sources": sources, "counts": counts})
    write_json(args.output, {"schemaVersion": 1, "profile": "ksword-source-ir-v1", "sources": sources, "counts": counts, "rules": rules})
    print(json.dumps({"output": str(args.output), "sha256": sha(args.output.read_bytes()), "counts": counts}, ensure_ascii=False))

if __name__ == "__main__":
    main()
