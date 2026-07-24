"""Path containment for scanner-reported file paths.

Scanner output is attacker-influenced: a scanned repo controls its own
filenames, and PROpener reads the named file and commits its contents to a
branch. Anything that resolves outside the clone must be refused.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from aegis_triage.remediation.pr_opener import PathEscape, _resolve_in_repo


def test_plain_relative_path(tmp_path: Path):
    rel, absolute = _resolve_in_repo("main.tf", tmp_path)
    assert rel == Path("main.tf")
    assert absolute == (tmp_path.resolve() / "main.tf")


def test_leading_slash_is_treated_as_repo_relative(tmp_path: Path):
    """Checkov reports "/main.tf"; tmp_path / "/main.tf" would yield "/main.tf"."""
    rel, absolute = _resolve_in_repo("/main.tf", tmp_path)
    assert rel == Path("main.tf")
    assert absolute == (tmp_path.resolve() / "main.tf")
    assert str(absolute) != "/main.tf"


def test_nested_path(tmp_path: Path):
    rel, _ = _resolve_in_repo("/deploy/docker/Dockerfile", tmp_path)
    assert rel == Path("deploy/docker/Dockerfile")


@pytest.mark.parametrize(
    "hostile",
    [
        "../../../etc/passwd",
        "../outside.txt",
        "a/../../../../etc/shadow",
    ],
)
def test_rejects_paths_escaping_the_repo(tmp_path: Path, hostile: str):
    repo = tmp_path / "repo"
    repo.mkdir()
    (tmp_path / "outside.txt").write_text("secret")
    with pytest.raises(PathEscape):
        _resolve_in_repo(hostile, repo)


def test_rejects_symlink_pointing_outside(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    secret = tmp_path / "id_rsa"
    secret.write_text("PRIVATE KEY")
    (repo / "config.yml").symlink_to(secret)
    with pytest.raises(PathEscape):
        _resolve_in_repo("config.yml", repo)


def test_absolute_path_is_contained_not_escaped(tmp_path: Path):
    """Stripping the leading separator is what makes absolute paths harmless:
    "/etc/passwd" becomes repo-relative rather than reaching the real /etc."""
    repo = tmp_path / "repo"
    repo.mkdir()
    rel, absolute = _resolve_in_repo("/etc/passwd", repo)
    assert rel == Path("etc/passwd")
    assert absolute == repo.resolve() / "etc" / "passwd"
    assert str(absolute) != "/etc/passwd"


@pytest.mark.parametrize("degenerate", ["/", "", "  ", ".", ".."])
def test_rejects_degenerate_paths(tmp_path: Path, degenerate: str):
    """These collapse to the repo root itself, which is a directory."""
    with pytest.raises(PathEscape):
        _resolve_in_repo(degenerate, tmp_path)
