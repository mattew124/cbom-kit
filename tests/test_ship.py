"""scripts/ship.sh against a stand-in for gh and a throwaway repository."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# The slim Python containers have no git or make; the script does not depend on the Python version.
pytestmark = pytest.mark.skipif(not (shutil.which("git") and shutil.which("make")), reason="needs git and make")

FAKE_GH = """#!/bin/sh
d="$FAKE_DIR"
case "$1 $2" in
  "pr view") cat "$d/view.json" ;;
  "pr checks") cat "$d/checks.json" ;;
  "pr merge") echo "$@" >> "$d/merged.log" ;;
  api*) cat "$d/annotation.txt" ;;
esac
"""


def git(cwd, *args):
    subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=cwd, check=True, capture_output=True)


def setup(tmp_path, checks, annotation="", make_check_passes=True):
    bin_dir, data = tmp_path / "bin", tmp_path / "data"
    bin_dir.mkdir()
    data.mkdir()
    gh = bin_dir / "gh"
    gh.write_text(FAKE_GH)
    gh.chmod(0o755)
    remote, work = tmp_path / "remote.git", tmp_path / "work"
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(remote)], check=True)
    subprocess.run(["git", "clone", "-q", str(remote), str(work)], check=True, capture_output=True)
    (work / "Makefile").write_text(f"check:\n\t{'true' if make_check_passes else 'false'}\n")
    git(work, "add", ".")
    git(work, "commit", "-qm", "base")
    git(work, "push", "-q", "origin", "HEAD:main")
    git(work, "checkout", "-qb", "topic")
    (work / "f.txt").write_text("x")
    git(work, "add", ".")
    git(work, "commit", "-qm", "change")
    git(work, "push", "-q", "origin", "HEAD:refs/pull/1/head")
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=work, capture_output=True, text=True, check=True).stdout.strip()
    git(work, "checkout", "-q", "main")
    (data / "view.json").write_text(json.dumps({"state": "OPEN", "isDraft": False, "baseRefName": "main", "headRefOid": sha,
                                                 "reviewDecision": "", "headRefName": "topic"}))
    (data / "checks.json").write_text(json.dumps(checks))
    (data / "annotation.txt").write_text(annotation)
    env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "FAKE_DIR": str(data), "SHIP_POLL_SECONDS": "1",
           "SHIP_WAIT_SECONDS": "3", "SHIP_QUEUED": "1"}
    return work, env, data


def ship(work, env):
    return subprocess.run([str(ROOT / "scripts" / "ship.sh"), "1"], cwd=work, env=env, capture_output=True, text=True, check=False)


def job(bucket, n=7):
    return {"name": "test", "bucket": bucket, "link": f"https://github.com/o/r/actions/runs/1/job/{n}"}


def test_merges_when_every_check_passed(tmp_path):
    work, env, data = setup(tmp_path, [job("pass"), job("skipping")])
    assert ship(work, env).returncode == 0
    assert "--squash" in (data / "merged.log").read_text()


def test_a_failed_check_is_red_and_nothing_merges(tmp_path):
    work, env, data = setup(tmp_path, [job("pass"), job("fail")], annotation="a test failed")
    out = ship(work, env)
    assert out.returncode == 1 and "red" in out.stderr
    assert not (data / "merged.log").exists()


def test_a_pending_check_is_waited_for_then_refused(tmp_path):
    work, env, data = setup(tmp_path, [job("pending")])
    out = ship(work, env)
    assert out.returncode == 1 and "still running" in out.stderr and not (data / "merged.log").exists()


def test_no_checks_at_all_is_not_green(tmp_path):
    work, env, data = setup(tmp_path, [])
    assert ship(work, env).returncode == 1 and not (data / "merged.log").exists()


def test_checks_blocked_by_billing_fall_back_to_make_check_on_the_merge(tmp_path):
    work, env, data = setup(tmp_path, [job("fail")], annotation="The job was not started because recent account payments have failed")
    assert ship(work, env).returncode == 0
    assert (data / "merged.log").exists()


def test_billing_fallback_still_fails_when_make_check_fails(tmp_path):
    work, env, data = setup(tmp_path, [job("fail")], annotation="spending limit needs to be increased", make_check_passes=False)
    out = ship(work, env)
    assert out.returncode == 1 and not (data / "merged.log").exists()


def test_takes_its_turn_in_the_machines_ship_queue_when_there_is_one(tmp_path):
    work, env, data = setup(tmp_path, [])
    stub = tmp_path / "bin" / "ship-queue"
    stub.write_text('#!/bin/sh\necho "ship-queue $*"\n')
    stub.chmod(0o755)
    del env["SHIP_QUEUED"]
    r = subprocess.run([ROOT / "scripts" / "ship.sh", "1"], cwd=work, env=env, capture_output=True, text=True)
    assert r.stdout == f"ship-queue --dir {ROOT / 'scripts'} --pr 1 -- {ROOT / 'scripts' / 'ship.sh'} 1\n", r.stderr
    assert not (data / "merged.log").exists()
