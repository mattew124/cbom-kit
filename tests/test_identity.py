"""A use of cryptography is known by its file, scope and statement, never by its line. The scanner is a stand-in that reports
real lines and columns for the code it is given."""
import ast
import importlib.util
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("cbom_tool", HERE.parent / "cbom.py")
cbom = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cbom)

MARK = "py/quantum-readiness/cbom/"
KINDS = {"hash-algorithms": r"hashlib\.(\w+)\(", "symmetric-encryption-algorithms": r"algorithms\.(\w+)\(",
         "block-cipher-mode": r"modes\.(\w+)\("}

CODE = '''import hashlib
import hmac

SALT = b"x"


class Box:
    def seal(self, data, key):
        if hashlib.sha384(key).digest() == SALT:
            return None
        return hashlib.sha256(data).hexdigest()

    def same(self, a, b):
        return hmac.compare_digest(a, b)


def wrap(key, iv):
    return Cipher(algorithms.AES(key), modes.CBC(iv))
'''


def hit(kind, name, file, line, column):
    return {"ruleId": MARK + kind, "message": {"text": f"Use of algorithm {name.upper()}"}, "locations": [
        {"physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": line, "startColumn": column + 1}}}]}


def scan(root):
    """What CodeQL would report: rule, place and message for every call the patterns know, comments left out."""
    return [hit(kind, m.group(1), path.relative_to(root).as_posix(), number, m.start())
            for path in sorted(root.rglob("*.py")) for number, line in enumerate(path.read_text().split("\n"), 1)
            for kind, pattern in KINDS.items() for m in re.finditer(pattern, line.split("#")[0])]


def make(root, files, sources=None, **more):
    """A project in `root` holding `files`; the declaration `compare` points at `sources`."""
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8")
    sources = sources or [{"file": "app/mod.py", "contains": "hmac.compare_digest(a, b)", "covers": ["hmac"]}]
    config = {"name": "demo", "root": ".", "source": {"include": ["app/*.py"]}, "declared": "declared.json", "baseline": "baseline.json",
              "output": "cbom.cdx.json"}
    (root / "config.json").write_text(json.dumps(config))
    (root / "declared.json").write_text(json.dumps(
        {"assets": [{"id": "compare", "name": "Constant-time comparison", "primitive": "other", "sources": sources}], **more}))
    return root


def built(root, lines=False):
    config = cbom.load_config(root / "config.json")
    (root / "s.sarif").write_text(json.dumps({"runs": [{"results": scan(root)}]}))
    return cbom.assemble(config, json.loads((root / "declared.json").read_text()), cbom.read_sarif(root / "s.sarif"), [], lines=lines)


def problems(root):
    config = cbom.load_config(root / "config.json")
    return cbom.declared_problems(config, json.loads((root / "declared.json").read_text()))


def both(tmp_path, before, after, **more):
    """The CBOMs of two versions of a project, and what the check says about going from one to the other."""
    old, new = make(tmp_path / "old", before, **more), make(tmp_path / "new", after, **more)
    a, b = built(old), built(new)
    return a, b, cbom.differences(a, b, built(new, lines=True), new)


def uses(bom, name):
    (comp,) = [c for c in bom["components"] if c["name"] == name]
    return comp["evidence"]["occurrences"]


def edit(old, new, code=CODE):
    assert old in code
    return code.replace(old, new, 1)


SEAL = CODE[CODE.index("    def seal"):CODE.index("    def same")]
SAME = CODE[CODE.index("    def same"):CODE.index("\n\ndef wrap")]
WRAP = CODE[CODE.index("def wrap"):]

UNCHANGED = {
    "lines inserted above": "'''A module.'''\n\n\nVERSION = 1\n" + CODE,
    "methods reordered": CODE.replace(SEAL, "").replace(SAME, SAME + "\n" + SEAL),
    "function moved to the top": edit("SALT =", WRAP + "\n\nSALT =", CODE.replace(WRAP, "")),
    "re-indented": re.sub(r"^( +)", lambda m: m.group(1) * 2, CODE, flags=re.M),
    "re-wrapped": edit("return hashlib.sha256(data).hexdigest()", "return (\n            hashlib.sha256(\n                data,\n            )\n            .hexdigest()\n        )"),
    "cipher and mode wrapped": edit("Cipher(algorithms.AES(key), modes.CBC(iv))", "Cipher(\n        algorithms.AES(key),\n        modes.CBC(iv),\n    )"),
    "declared call wrapped": edit("hmac.compare_digest(a, b)", "hmac.compare_digest(\n            a,\n            b)"),
    "comment added": edit("return hashlib.sha256(data)", "# hmac.compare_digest(a, b) is not used here\n        return hashlib.sha256(data)")
                     .replace("modes.CBC(iv))", "modes.CBC(iv))  # why: old files"),
    "quotes and parentheses": edit('SALT = b"x"', "SALT = (b'x')"),
    "body of the if changed": edit("return None", "raise ValueError(key)"),
    "unrelated code added": CODE + "\n\ndef other():\n    return 1\n",
}


@pytest.mark.parametrize("after", UNCHANGED.values(), ids=UNCHANGED)
def test_the_cbom_does_not_change_when_the_cryptography_does_not(tmp_path, after):
    ast.parse(after)
    a, b, said = both(tmp_path, {"app/mod.py": CODE}, {"app/mod.py": after})
    assert cbom.dump(a) == cbom.dump(b) and said == []


DOUBLE = edit("return hashlib.sha256(data).hexdigest()", "return hashlib.sha256(data).hexdigest()\n        return hashlib.sha256(data).hexdigest()")
CHANGED = {   # name: (before, after, what the message must name)
    "algorithm swapped": (CODE, edit("sha256", "sha512"), ["changed", "app/mod.py", "Box.seal", "SHA-256", "SHA-512", "hashlib.sha512(data)"]),
    "mode swapped": (CODE, edit("modes.CBC", "modes.ECB"), ["changed", "wrap", "AES-CBC", "AES-ECB"]),
    "argument changed": (CODE, edit("hashlib.sha256(data)", "hashlib.sha256(data + SALT)"), ["changed", "Box.seal", "SHA-256", "data + SALT"]),
    "condition changed": (CODE, edit("== SALT", "!= SALT"), ["changed", "Box.seal", "SHA-384"]),
    "use added": (CODE, CODE + "\n\ndef more(x):\n    return hashlib.sha256(x)\n", ["added", "more", "SHA-256", "hashlib.sha256(x)"]),
    "use removed": (CODE + "\n\ndef more(x):\n    return hashlib.sha256(x)\n", CODE, ["removed", "more", "SHA-256", "hashlib.sha256()"]),
    "duplicate added": (CODE, DOUBLE, ["added", "Box.seal", "SHA-256", "identical"]),
    "duplicate removed": (DOUBLE, CODE, ["removed", "Box.seal", "SHA-256", "identical"]),
    "moved to another function": (CODE, edit("def seal", "def close"), ["moved", "Box.seal", "Box.close"]),
}


@pytest.mark.parametrize(("before", "after", "named"), CHANGED.values(), ids=CHANGED)
def test_the_check_names_the_use_that_changed(tmp_path, before, after, named):
    a, b, said = both(tmp_path, {"app/mod.py": before}, {"app/mod.py": after})
    assert a["serialNumber"] != b["serialNumber"]
    text = "\n".join(said)
    assert [n for n in named if n not in text] == [], text


def test_a_use_moved_to_another_file_is_a_change(tmp_path):
    _, _, said = both(tmp_path, {"app/mod.py": CODE, "app/two.py": "x = 1\n"},
                      {"app/mod.py": CODE.replace(WRAP, ""), "app/two.py": "x = 1\n" + WRAP})
    assert len(said) == 1 and all(n in said[0] for n in ("moved", "app/mod.py", "app/two.py", "wrap", "AES-CBC"))


def test_the_committed_file_has_no_lines_and_the_release_file_has_them(tmp_path):
    root = make(tmp_path, {"app/mod.py": CODE})
    assert '"line"' not in cbom.dump(built(root))
    (use,) = uses(built(root, lines=True), "SHA-256")
    assert (use["location"], use["symbol"], use["line"]) == ("app/mod.py", "Box.seal", 11)
    assert use["additionalContext"] == "return hashlib.sha256().hexdigest()"


def test_identical_statements_in_one_scope_are_both_kept(tmp_path):
    found = uses(built(make(tmp_path, {"app/mod.py": DOUBLE})), "SHA-256")
    assert len(found) == 2 and found[0]["bom-ref"].endswith(":1") and found[1]["bom-ref"].endswith(":2")


def test_two_statements_on_one_line_are_told_apart(tmp_path):
    found = uses(built(make(tmp_path, {"app/mod.py": CODE + "a = hashlib.md5(b'1'); b = hashlib.md5(b'2')\n"})), "MD5")
    assert sorted(o["additionalContext"] for o in found) == ["a = hashlib.md5()", "b = hashlib.md5()"]


def test_a_column_after_non_ascii_text_still_finds_its_statement(tmp_path):
    found = uses(built(make(tmp_path, {"app/mod.py": CODE + "a = 'ééééééééééééééééééé'; b = hashlib.md5(b'2')\n"})), "MD5")
    assert [o["additionalContext"] for o in found] == ["b = hashlib.md5()"]


def test_each_mode_goes_with_its_own_cipher_in_one_statement(tmp_path):
    code = CODE + "PAIR = (Cipher(algorithms.AES(k), modes.GCM(n)), Cipher(algorithms.TripleDES(k), modes.CBC(n)))\n"
    names = {c["name"] for c in built(make(tmp_path, {"app/mod.py": code}))["components"]}
    assert {"AES-GCM", "3DES-CBC"} <= names and not {"3DES-GCM"} & names


def test_a_literal_never_reaches_the_file(tmp_path):
    code = CODE + "K = hashlib.sha512(b'hunter2-not-a-real-key')\n"
    assert "hunter2" not in cbom.dump(built(make(tmp_path, {"app/mod.py": code})))


def test_a_file_this_python_cannot_parse_is_an_error_not_a_different_fingerprint(tmp_path):
    with pytest.raises(SystemExit, match=r"app/mod\.py.*line 1"):
        built(make(tmp_path, {"app/mod.py": "x = = hashlib.md5(b'')\n"}))


# Fixed values: the same on every supported Python, or a committed CBOM would depend on who ran the tool.
GOLDEN = {
    "x = hashlib.sha256(f'{a!r:>{w}}b' 'c', *z, k=-1.5e300, **o)": "cdd6c7f91e60",
    "from cryptography.hazmat import a as b, c": "8b6354b46b8e",
    "async def f[T: int](a, /, b: int = 3, *, c=None) -> bytes: pass": "937319fea732",
    "match x:\n    case {'a': [1, *_]} if hashlib.md5(y): pass": "a60f5f965c2f",
    "try: pass\nexcept* (A, B) as e: pass": "2989613d7122",
    "x: bytes = (yield (a := b'\\x00\\xff')) if not c else ... @ 3j": "f787f7d0d23a",
}


@pytest.mark.parametrize(("code", "value"), GOLDEN.items(), ids=[c[:20] for c in GOLDEN])
def test_the_fingerprint_does_not_depend_on_the_python_version(code, value):
    assert cbom.statements.fingerprint(ast.parse(code).body[0]) == value


@pytest.mark.parametrize(("one", "two"), [("None", "False"), ("1", "True"), ("'1'", "1"), ("b'a'", "'a'"), ("-1", "1"), ("0", "None")])
def test_different_literals_have_different_fingerprints(one, two):
    for code in ("f({})", "match x:\n  case {}: pass"):
        first, second = (cbom.statements.fingerprint(ast.parse(code.format(v)).body[0]) if "f(" in code else
                         cbom.statements.fingerprint(ast.parse(code.format(v)).body[0].cases[0]) for v in (one, two))
        assert first != second


def test_a_field_only_a_newer_python_has_is_left_out_while_it_is_unset():
    node = ast.parse("import hashlib").body[0]
    before = cbom.statements.fingerprint(node)
    node._fields = (*node._fields, "is_new")
    node.is_new = 0
    assert cbom.statements.fingerprint(node) == before


# ---- declarations ------------------------------------------------------------------------------------------------------


def declared_use(root):
    return uses(built(root), "Constant-time comparison")


def test_a_declaration_records_the_statement_it_points_at(tmp_path):
    (use,) = declared_use(make(tmp_path, {"app/mod.py": CODE}))
    assert (use["symbol"], use["additionalContext"]) == ("Box.same", "return hmac.compare_digest()")


@pytest.mark.parametrize(("text", "expected"), [("hmac.compare_digest", []), ("hmac", ["2 statements", "Box.same", "<module>", "every"])],
                         ids=["one statement", "import and use"])
def test_a_text_in_several_statements_is_reported_with_each(tmp_path, text, expected):
    said = "\n".join(problems(make(tmp_path, {"app/mod.py": CODE}, sources=[{"file": "app/mod.py", "contains": text}])))
    assert bool(said) == bool(expected) and all(e in said for e in expected)


@pytest.mark.parametrize(("extra", "scopes"), [({"scope": "Box.same"}, ["Box.same"]), ({"every": True}, ["<module>", "Box.same"])],
                         ids=["scope", "every"])
def test_an_ambiguous_text_is_settled_by_a_scope_or_by_taking_every_match(tmp_path, extra, scopes):
    root = make(tmp_path, {"app/mod.py": CODE}, sources=[{"file": "app/mod.py", "matches": r"\bhmac\b", **extra}])
    assert problems(root) == [] and [u["symbol"] for u in declared_use(root)] == scopes


@pytest.mark.parametrize(("source", "expected"), [
    ({"contains": "no_such_call("}, "no longer contains"),
    ({"contains": "only here"}, "comment"),
    ({"contains": "hmac.compare_digest", "scope": "Box.seal"}, "Box.same"),
], ids=["gone", "only in a comment", "in another scope"])
def test_a_missing_match_says_why(tmp_path, source, expected):
    (said,) = problems(make(tmp_path, {"app/mod.py": CODE + "# only here\n"}, sources=[{"file": "app/mod.py", **source}]))
    assert "compare" in said and expected in said


def test_an_annotation_is_for_its_own_statement_only(tmp_path):
    code = CODE + "\n\ndef more(x):\n    return hashlib.sha256(x)\n"
    root = make(tmp_path, {"app/mod.py": code}, annotations=[
        {"file": "app/mod.py", "name": "SHA-256", "contains": "hashlib.sha256(x)", "purpose": "cache key"}])
    assert {u["symbol"]: u["additionalContext"] for u in uses(built(root), "SHA-256")} == {
        "Box.seal": "return hashlib.sha256().hexdigest()", "more": "return hashlib.sha256(): cache key"}


# ---- files that are not Python -------------------------------------------------------------------------------------------

MINIFIED = "!function(){" + "".join(f"var a{i}=f{i}(b{i},{i});" for i in range(60)) + "class ARC4{constructor(k){this.k=k}}" \
           + "".join(f"var c{i}=g{i}(d{i},{i});" for i in range(60)) + "}();\n"
JS = [{"file": "app/lib.min.js", "contains": "class ARC4"}]
YML = [{"file": "stack.yml", "contains": "tls=true"}]


@pytest.mark.parametrize(("name", "before", "after", "sources", "same"), [
    ("stack.yml", "a: 1\nb: tls=true\n", "# note\na: 1\nz: 3\n  b:  tls=true\n", YML, True),
    ("stack.yml", "a: 1\nb: tls=true\n", "a: 1\nc: tls=true\n", YML, False),
    ("app/lib.min.js", MINIFIED, MINIFIED.replace("var a3=", "var zz9="), JS, True),
    ("app/lib.min.js", MINIFIED, "/* licence */\n" + MINIFIED, JS, True),
    ("app/lib.min.js", MINIFIED, MINIFIED.replace("this.k=k", "this.k=k^1"), JS, False),
], ids=["line moved and re-indented", "line changed", "minified, far away", "minified, moved down", "minified, close by"])
def test_other_files_use_the_line_or_the_tokens_around_the_match(tmp_path, name, before, after, sources, same):
    a, b, said = both(tmp_path, {"app/mod.py": CODE, name: before}, {"app/mod.py": CODE, name: after}, sources=sources)
    assert (cbom.dump(a) == cbom.dump(b)) is same and bool(said) is not same


def test_many_hits_on_one_minified_line_are_separate_uses(tmp_path):
    root = make(tmp_path, {"app/mod.py": CODE, "app/lib.min.js": MINIFIED.replace("var c40", "new ARC4;var c40")},
                sources=[{"file": "app/lib.min.js", "contains": "ARC4", "every": True}])
    assert len(declared_use(root)) == 2


# ---- the comparison ------------------------------------------------------------------------------------------------------


def test_a_file_from_before_statements_is_told_to_be_written_again(tmp_path):
    root = make(tmp_path, {"app/mod.py": CODE})
    new, old = built(root), built(root, lines=True)
    for comp in old["components"]:
        for use in comp["evidence"]["occurrences"]:
            del use["bom-ref"], use["symbol"]
    (said,) = cbom.differences(old, new, None, root)
    assert "older cbom-kit" in said
    assert cbom.differences({}, new, None, root) != []


@pytest.mark.parametrize(("change", "named"), [
    (lambda b: b["metadata"]["tools"]["components"].append({"type": "application", "name": "codeql", "version": "9"}), "codeql"),
    (lambda b: next(c for c in b["components"] if c["name"] == "SHA-256")["properties"].append({"name": "cbom:use", "value": "x"}), "SHA-256"),
    (lambda b: b["dependencies"].clear(), "dependencies"),
    (lambda b: b.update(serialNumber="urn:uuid:0"), "by hand"),
], ids=["tool", "asset", "dependencies", "edited"])
def test_a_difference_outside_the_statements_is_named_too(tmp_path, change, named):
    root = make(tmp_path, {"app/mod.py": CODE})
    old, new = built(root), built(root)
    change(old)
    said = cbom.differences(old, new, None, root)
    assert said and named in "\n".join(said)


@pytest.mark.skipif(shutil.which("cyclonedx") is None, reason="cyclonedx-cli is not installed")
@pytest.mark.parametrize("lines", [False, True])
def test_both_files_validate_against_the_schema(tmp_path, lines):
    path = tmp_path / "out.cdx.json"
    path.write_text(cbom.dump(built(make(tmp_path, {"app/mod.py": DOUBLE}), lines=lines)), encoding="utf-8")
    run = subprocess.run(["cyclonedx", "validate", "--input-file", str(path), "--input-format", "json", "--input-version", "v1_7",
                          "--fail-on-errors"], capture_output=True, text=True, check=False)
    assert run.returncode == 0, run.stdout + run.stderr
