"""run.sh end to end, with a stand-in for CodeQL that reports no findings, on a small invented project."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

FAKE_CODEQL = """#!/bin/sh
case "$1 $2" in
  "version --format=terse") echo 2.0.0 ;;
  "database create") ;;
  "database analyze")
    for a in "$@"; do case "$a" in --output=*) out="${a#--output=}" ;; esac; done
    echo '{"runs":[{"results":[]}]}' > "$out" ;;
esac
"""


def project(tmp_path, code="import hashlib\nDIGEST = hashlib.md5(b'x')\n", declared=None):
    (tmp_path / "bin").mkdir()
    fake = tmp_path / "bin" / "codeql"
    fake.write_text(FAKE_CODEQL)
    fake.chmod(0o755)
    (tmp_path / "app.py").write_text(code)
    (tmp_path / "requirements.txt").write_text("")
    (tmp_path / "cbom").mkdir()
    config = {"name": "demo", "source": {"include": ["*.py"], "exclude": []}, "requirements": ["requirements.txt"],
              "declared": "cbom/declared.json", "baseline": "cbom/baseline.json", "output": "cbom/cbom.cdx.json",
              "codeql": {"language": "python", "bundle": "x", "queries": ["codeql/python-queries:x"]},
              "tools": {"codeql": "2.0.0"}, "tripwire": {"modules": ["hashlib"], "calls": [], "detected_covers": [], "reviewed": []}}
    (tmp_path / "cbom" / "config.json").write_text(json.dumps(config))
    (tmp_path / "cbom" / "declared.json").write_text(json.dumps(declared or {"assets": [], "annotations": [], "dependencies": []}))
    (tmp_path / "cbom" / "baseline.json").write_text(json.dumps({"accepted": []}))
    return tmp_path


def run(tmp_path, *args):
    env = {**os.environ, "CODEQL": str(tmp_path / "bin" / "codeql")}
    return subprocess.run([str(ROOT / "run.sh"), *args], cwd=tmp_path, env=env, capture_output=True, text=True, check=False)


def test_the_version_is_printed_and_recorded_as_the_tool(tmp_path):
    version = (ROOT / "VERSION").read_text().strip()
    assert version in subprocess.run([str(ROOT / "run.sh"), "--version"], capture_output=True, text=True, check=False).stdout
    p = project(tmp_path, declared={"assets": [{"id": "d", "name": "SHA-256", "primitive": "hash", "bits": 256,
                                                  "purpose": "x", "sources": [{"file": "app.py", "contains": "import hashlib", "covers": ["hashlib"]}]}],
                                    "annotations": [], "dependencies": []})
    assert run(p).returncode == 0
    bom = json.loads((p / "cbom" / "cbom.cdx.json").read_text())
    assert {"type": "application", "name": "cbom-kit", "version": version} in bom["metadata"]["tools"]["components"]


def test_the_check_and_the_gate_are_both_reported_in_one_run(tmp_path):
    """Undeclared hashlib use fails the check; a declared MD5 fails the gate. One run shows both."""
    p = project(tmp_path, declared={"assets": [{"id": "d", "name": "MD5", "primitive": "hash", "bits": 128, "purpose": "x",
                                                  "sources": [{"file": "app.py", "contains": "md5"}]}],
                                    "annotations": [], "dependencies": [{"name": "nothing", "crypto": "none"}]})
    (p / "other.py").write_text("import hashlib\n")
    out = run(p)
    assert out.returncode == 1
    assert "hashlib, which no declaration covers" in out.stdout
    assert "new" in out.stdout and "weak-hash" in out.stdout
    assert "not clean" in out.stderr


def test_check_fails_when_the_committed_cbom_is_out_of_date_and_passes_once_written(tmp_path):
    p = project(tmp_path, declared={"assets": [{"id": "d", "name": "SHA-256", "primitive": "hash", "bits": 256, "purpose": "x",
                                                  "sources": [{"file": "app.py", "contains": "import hashlib", "covers": ["hashlib"]}]}],
                                    "annotations": [], "dependencies": []})
    (p / "app.py").write_text("import hashlib\nDIGEST = hashlib.sha256(b'x')\n")
    (p / "cbom" / "cbom.cdx.json").write_text("{}\n")
    assert run(p, "--check").returncode == 1
    assert run(p).returncode == 0
    assert run(p, "--check").returncode == 0


def test_check_passes_when_code_moves_and_names_the_statement_when_it_changes(tmp_path):
    p = project(tmp_path, code="import hashlib\n\n\ndef key(x):\n    return hashlib.sha256(x)\n", declared={
        "assets": [{"id": "d", "name": "SHA-256", "primitive": "hash", "bits": 256, "purpose": "x",
                    "sources": [{"file": "app.py", "contains": "hashlib.sha256(", "covers": ["hashlib"]}]}], "annotations": [], "dependencies": []})
    assert run(p).returncode == 0
    committed = (p / "cbom" / "cbom.cdx.json").read_text()
    assert '"line"' not in committed
    (p / "app.py").write_text("# moved down\nimport hashlib\n\nN = 1\n\n\ndef key(x):\n    return hashlib.sha256(\n        x)\n")
    assert run(p, "--check").returncode == 0
    with_lines = json.loads((p / ".dev" / "cbom" / "cbom-lines.cdx.json").read_text())
    assert with_lines["components"][0]["evidence"]["occurrences"][0]["line"] == 8
    (p / "app.py").write_text("import hashlib\n\n\ndef key(x, y):\n    return hashlib.sha256(x + y)\n")
    out = run(p, "--check")
    assert out.returncode == 1 and (p / "cbom" / "cbom.cdx.json").read_text() == committed
    assert "changed  SHA-256 in app.py, key" in out.stderr and "line 5: return hashlib.sha256(x + y)" in out.stderr
    assert "@@" not in out.stderr


def test_check_names_the_changed_statement_even_when_a_declaration_fails_as_well(tmp_path):
    p = project(tmp_path, code="import hashlib\nDIGEST = hashlib.sha256(b'x')\n", declared={
        "assets": [{"id": "d", "name": "SHA-256", "primitive": "hash", "bits": 256, "purpose": "x",
                    "sources": [{"file": "app.py", "contains": "hashlib.sha256(", "covers": ["hashlib"]}]}], "annotations": [], "dependencies": []})
    assert run(p).returncode == 0
    (p / "app.py").write_text("import hashlib\nDIGEST = hashlib.sha512(b'x')\n")
    out = run(p, "--check")
    assert out.returncode == 1 and "no longer contains" in out.stdout and "removed  SHA-256 in app.py, <module>" in out.stderr


@pytest.mark.skipif(shutil.which("shellcheck") is None, reason="shellcheck not installed")
def test_shellcheck_is_clean():
    for script in ("run.sh", "scripts/ship.sh", "hooks/pre-commit"):
        assert subprocess.run(["shellcheck", str(ROOT / script)], check=False).returncode == 0, script
