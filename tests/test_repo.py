"""The repository's own rules: versions agree, actions are pinned, nothing needs paid minutes."""
import re
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = {p.name: yaml.safe_load(p.read_text()) for p in sorted((ROOT / ".github" / "workflows").glob("*.yml"))}


def test_version_file_and_changelog_agree():
    version = (ROOT / "VERSION").read_text().strip()
    assert re.fullmatch(r"\d+\.\d+\.\d+", version)
    headings = re.findall(r"^## (\S+)", (ROOT / "CHANGELOG.md").read_text(), re.M)
    assert headings[:2] == ["Unreleased", version]


def test_every_action_is_pinned_to_a_commit_and_runs_on_a_standard_runner():
    for name, workflow in WORKFLOWS.items():
        for job in workflow["jobs"].values():
            assert job.get("runs-on", "ubuntu-latest") == "ubuntu-latest", name
            for step in job.get("steps", []):
                if "uses" in step:
                    assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", step["uses"]), step["uses"]


def test_every_workflow_asks_for_read_only_by_default():
    for name, workflow in WORKFLOWS.items():
        assert workflow["permissions"] == {"contents": "read"}, name


def test_the_python_range_in_ci_is_the_one_the_readme_states():
    matrix = WORKFLOWS["ci.yml"]["jobs"]["test"]["strategy"]["matrix"]["python"]
    assert matrix == ["3.13", "3.15"]
    assert "3.13" in (ROOT / "README.md").read_text() and "3.15" in (ROOT / "README.md").read_text()
