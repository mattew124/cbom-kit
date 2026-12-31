"""scripts/secrets.sh must scan the commit it guards, also in a git worktree, whose repository is outside the folder."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parent.parent / "scripts" / "secrets.sh"
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


def git(where, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=where, env=ENV, check=True, capture_output=True)


@pytest.mark.skipif(shutil.which("docker") is None and shutil.which("gitleaks") is None, reason="needs docker or gitleaks")
@pytest.mark.parametrize("place", ["clone", "worktree"])
def test_a_staged_secret_is_refused(tmp_path, place):
    main = tmp_path / "main"
    main.mkdir()
    git(main, "init", "-q")
    git(main, "commit", "-q", "--allow-empty", "-m", "first")
    if place == "worktree":
        git(main, "worktree", "add", "-q", str(tmp_path / "wt"))
    where = main if place == "clone" else tmp_path / "wt"
    scan = [str(SCRIPT), "staged"]
    (where / "a.txt").write_text("nothing here\n")
    git(where, "add", "a.txt")
    assert subprocess.run(scan, cwd=where, env=ENV, check=False, capture_output=True).returncode == 0
    (where / "a.txt").write_text("token = ghp_" + "".join(chr(97 + i * 7 % 26) + str(i % 10) for i in range(18)) + "\n")    # invented
    git(where, "add", "a.txt")
    out = subprocess.run(scan, cwd=where, env=ENV, check=False, capture_output=True, text=True)
    assert out.returncode == 1 and "leaks found" in out.stdout + out.stderr
