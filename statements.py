"""Where a use of cryptography is, said so that it survives the code moving: file, enclosing scope, a fingerprint of the
statement, and a number when a scope holds several identical ones. Never a line number.

Python: the fingerprint is a hash of the syntax tree of the smallest statement around the place (for `if`, `with`, `for`,
`def` and the like the header only), written out by `canonical` below and not by `ast.dump`, whose text differs between
Python versions. Layout, comments, quotes and redundant brackets are not in the tree, so they do not count.
Any other file: the words and symbols of its line, or, on a very long line (minified code), those next to the place.
"""

import ast
import bisect
import hashlib
import io
import json
import re
import tokenize
from dataclasses import dataclass, field
from pathlib import Path

MODULE = "<module>"
LONG_LINE = 200         # characters; a longer line of a file that is not Python counts as minified
WINDOW = 20             # words and symbols kept on each side of a place in minified code
LABEL = 100
BLOCKS = (ast.stmt, ast.excepthandler, ast.match_case)
SCOPES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)
# Not part of what a statement means, or a copy of something that is (`str`: the source text inside a t-string).
NOT_MEANING = {"ctx", "kind", "type_comment", "type_ignores", "str"}


@dataclass(frozen=True)
class Statement:
    file: str
    scope: str          # "" in a file that is not Python
    fingerprint: str
    ordinal: int        # 1, 2, ... among identical statements of one scope, in source order
    label: str = field(compare=False)
    line: int = field(compare=False)

    def key(self):
        return (self.file, self.scope, self.fingerprint, self.ordinal)


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def shorten(text):
    return text if len(text) <= LABEL else text[:LABEL - 3] + "..."


# ---- Python -------------------------------------------------------------------------------------------------------------


def is_block(value):
    return isinstance(value, list) and any(isinstance(v, BLOCKS) for v in value)


def header_fields(node):
    """The fields of a node without the statements nested in it."""
    return [(name, value) for name, value in ast.iter_fields(node) if name not in NOT_MEANING and not is_block(value)]


def canonical(value):
    """A syntax tree as plain lists. A field that is unset (None, empty, 0) is left out: that is how a field only a newer
    Python knows looks on code that does not use it."""
    if isinstance(value, ast.Constant):
        raw = value.value
        text = raw.hex() if isinstance(raw, bytes) else hex(raw) if type(raw) is int else raw if isinstance(raw, str) else repr(raw)
        return ["Constant", type(raw).__name__, text]
    if isinstance(value, ast.MatchSingleton):       # `case None` and `case False`: here None and 0 do mean something
        return ["MatchSingleton", repr(value.value)]
    if isinstance(value, ast.AST):
        return [type(value).__name__, *([name, canonical(v)] for name, v in sorted(header_fields(value)) if v not in (None, [], 0))]
    if isinstance(value, list):
        return [canonical(v) for v in value]
    return value


def fingerprint(node):
    return digest(json.dumps(canonical(node)))


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{dotted(node.value)}.{node.attr}"
    if isinstance(node, ast.Call):
        return dotted(node.func) + "()"
    if isinstance(node, ast.Subscript):
        return dotted(node.value) + "[]"
    if isinstance(node, (ast.Tuple, ast.List)):
        return ", ".join(dotted(e) for e in node.elts)
    return "..."


def outer_calls(value):
    """The calls of a header in source order, leaving out those already named by the call around them (`a(x).b()`)."""
    if isinstance(value, list):
        return [c for v in value for c in outer_calls(v)]
    if not isinstance(value, ast.AST):
        return []
    named = []
    if isinstance(value, ast.Call):
        named = [dotted(value)]
        inner = value.func
        rest = [value.args, value.keywords]
        while isinstance(inner, (ast.Attribute, ast.Call, ast.Subscript)):
            if isinstance(inner, ast.Call):
                rest = [inner.args, inner.keywords, *rest]
            inner = inner.func if isinstance(inner, ast.Call) else inner.value
        return named + [c for r in [inner, *rest] for c in outer_calls(r)]
    return [c for _, v in header_fields(value) for c in outer_calls(v)]


def label(node):
    """A short name for a statement, from names only: no literal ever reaches it, so no secret can, and it does not depend
    on layout."""
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        names = ", ".join(a.name for a in node.names)
        return shorten(f"import {names}" if isinstance(node, ast.Import) else f"from {'.' * node.level}{node.module or ''} import {names}")
    if isinstance(node, SCOPES):
        return shorten(("class " if isinstance(node, ast.ClassDef) else "def ") + node.name)
    calls = ", ".join(dict.fromkeys(outer_calls([v for _, v in header_fields(node)]))) or "..."
    targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, (ast.AnnAssign, ast.AugAssign)) else []
    if targets:
        return shorten(" = ".join([*(dotted(t) for t in targets), calls]))
    if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
        return "a docstring or bare literal"
    if isinstance(node, ast.Expr):
        return shorten(calls)
    word = {"ExceptHandler": "except", "match_case": "case", "AsyncFor": "async for", "AsyncWith": "async with"}
    return shorten(f"{word.get(type(node).__name__, type(node).__name__.lower())} {calls}")


class PythonFile:
    def __init__(self, name, text):
        self.name, self.lines = name, text.split("\n")
        try:
            tree = ast.parse(text)
        except (SyntaxError, ValueError) as error:
            raise SystemExit(f"cbom: {name} does not parse with this Python, line {getattr(error, 'lineno', None) or '?'}: "
                             f"{getattr(error, 'msg', error)}. Run the kit with the Python the project is written for") from error
        self.found = []         # (first, last, depth, node, scope); places are (line, column in characters)
        self._walk(tree, [], 0)
        self.found.sort(key=lambda f: (f[0], f[2]))
        self.known, seen = {}, {}
        for first, _, _, node, scope in self.found:
            mark = (scope, fingerprint(node))
            seen[mark] = seen.get(mark, 0) + 1
            self.known[id(node)] = Statement(name, *mark, seen[mark], label(node), first[0])

    def place(self, line, byte):
        return line, len(self.lines[line - 1].encode()[:byte].decode(errors="ignore"))

    def span(self, node):
        """The first and last place of a node, or None for one without a place (such as an argument list)."""
        if isinstance(node, ast.match_case):
            return self.span(node.pattern)[0], self.span(node.body[-1])[1]
        if not hasattr(node, "lineno"):
            return None
        start = min([node, *getattr(node, "decorator_list", [])], key=lambda n: (n.lineno, n.col_offset))
        return self.place(start.lineno, start.col_offset), self.place(node.end_lineno, node.end_col_offset)

    def _walk(self, node, scope, depth):
        for _, value in ast.iter_fields(node):
            if is_block(value):
                for child in value:
                    self.found.append((*self.span(child), depth, child, ".".join(scope) or MODULE))
                    self._walk(child, [*scope, child.name] if isinstance(child, SCOPES) else scope, depth + 1)

    def locate(self, line, column=None):
        """-> (statement, path of the innermost expression in it). Without a column: the first statement of the line."""
        if column is None:
            around = [f for f in self.found if f[0][0] <= line <= f[1][0]]
        else:
            around = [f for f in self.found if f[0] <= (line, column) <= f[1]]
        if not around:
            return None, ()
        deepest = max(f[2] for f in around)
        chosen = [f for f in around if f[2] == deepest]
        # Two statements can touch at a `;`, where the later one starts: take that one.
        node = (chosen[0] if column is None else chosen[-1])[3]
        return self.known[id(node)], () if column is None else self._path(node, (line, column)) or ()

    def _path(self, node, at):
        children = [c for _, v in header_fields(node) for c in (v if isinstance(v, list) else [v]) if isinstance(c, ast.AST)]
        for index, child in enumerate(children):
            span = self.span(child)
            if span is None:
                below = self._path(child, at)
                if below is not None:
                    return (index, *below)
            elif span[0] <= at < span[1]:
                return (index, *(self._path(child, at) or ()))
        return () if self.span(node) else None

    def code(self):
        """The text with its comments blanked out, so that nothing is ever found in one."""
        lines = [list(line) for line in self.lines]
        for token in tokenize.generate_tokens(io.StringIO("\n".join(self.lines)).readline):
            if token.type == tokenize.COMMENT:
                (row, start), (_, end) = token.start, token.end
                lines[row - 1][start:end] = " " * (end - start)
        return "\n".join("".join(line) for line in lines)


# ---- any other file -------------------------------------------------------------------------------------------------------


class OtherFile:
    def __init__(self, name, text):
        self.name, self.text, self.lines = name, text, text.split("\n")
        found = list(re.finditer(r"\w+|[^\w\s]", text))
        self.words, self.starts, self.ends = [m.group() for m in found], [m.start() for m in found], [m.end() for m in found]
        self.line_starts = [0]
        for line in self.lines:
            self.line_starts.append(self.line_starts[-1] + len(line) + 1)

    def locate(self, line, column=None):
        start, end = self.line_starts[line - 1], self.line_starts[line] - 1
        first, last = bisect.bisect_left(self.starts, start), bisect.bisect_left(self.starts, end)
        if first == last:
            return None, ()
        if end - start > LONG_LINE:
            here = min(max(bisect.bisect_right(self.starts, start + (column or 0)) - 1, first), last - 1)
            first, last = max(first, here - WINDOW), min(last, here + WINDOW + 1)
        words = self.words[first:last]
        earlier = sum(1 for i in range(first) if self.words[i] == words[0] and self.words[i:i + len(words)] == words)
        text = " ".join(self.text[self.starts[first]:self.ends[last - 1]].split())
        return Statement(self.name, "", digest(json.dumps(words)), earlier + 1, shorten(text), line), ()

    def code(self):
        return self.text


# ---- a project's files ----------------------------------------------------------------------------------------------------


class Code:
    """The files of one project, read once."""

    def __init__(self, root):
        self.root, self.files, self.squeezed = Path(root), {}, {}

    def exists(self, name):
        return (self.root / name).is_file()

    def file(self, name):
        if name not in self.files:
            text = (self.root / name).read_text(encoding="utf-8-sig", errors="replace")
            self.files[name] = PythonFile(name, text) if name.endswith((".py", ".pyi")) else OtherFile(name, text)
        return self.files[name]

    def raw(self, name):
        return "\n".join(self.file(name).lines)

    def at(self, name, line, column=None):
        return self.file(name).locate(line, column)

    def search(self, name, contains=None, matches=None):
        """Every statement that holds the text (compared without regard to white space, so wrapping a call does not lose
        it) or the regular expression, in source order. Comments are not searched."""
        if name not in self.squeezed:
            text = self.file(name).code()
            places = [i for i, c in enumerate(text) if not c.isspace()]
            self.squeezed[name] = text, places, "".join(text[i] for i in places)
        text, places, squeezed = self.squeezed[name]
        if matches is not None:
            offsets = [m.start() + len(m.group()) - len(m.group().lstrip()) for m in re.finditer(matches, text, re.M) if m.group().strip()]
        else:
            wanted = re.escape("".join(contains.split()))
            offsets = [places[m.start()] for m in re.finditer(wanted, squeezed)] if wanted else []
        starts = [0, *(m.end() for m in re.finditer("\n", text))]
        found = {}
        for offset in offsets:
            line = bisect.bisect_right(starts, offset)
            statement, _ = self.at(name, line, offset - starts[line - 1])
            if statement:
                found.setdefault(statement.key(), statement)
        return list(found.values())
