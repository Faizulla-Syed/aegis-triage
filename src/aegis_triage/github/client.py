"""Thin wrapper around PyGithub for the operations we actually need."""
from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from github.Repository import Repository

log = logging.getLogger(__name__)


@dataclass
class OpenedPR:
    number: int
    url: str
    branch: str


class GithubClient:
    def __init__(self, token: str | None = None, repo: str | None = None) -> None:
        from github import Github

        token = token or os.environ.get("GITHUB_TOKEN")
        if not token:
            raise RuntimeError("GITHUB_TOKEN not set")
        self._gh = Github(token)
        self._repo: Repository | None = self._gh.get_repo(repo) if repo else None

    def bind_repo(self, repo: str) -> None:
        self._repo = self._gh.get_repo(repo)

    def _require_repo(self) -> Repository:
        if self._repo is None:
            raise RuntimeError("Repo not bound; call bind_repo() first")
        return self._repo

    def default_branch(self) -> str:
        return self._require_repo().default_branch

    def create_branch(self, base: str, new_branch: str) -> None:
        repo = self._require_repo()
        base_ref = repo.get_branch(base)
        try:
            repo.create_git_ref(f"refs/heads/{new_branch}", base_ref.commit.sha)
        except Exception as e:
            # If the branch already exists, that's fine - we'll amend it.
            if "Reference already exists" not in str(e):
                raise

    def upsert_file(
        self,
        branch: str,
        path: str,
        content: str,
        message: str,
    ) -> None:
        repo = self._require_repo()
        try:
            existing = repo.get_contents(path, ref=branch)
            repo.update_file(
                path=path,
                message=message,
                content=content,
                sha=existing.sha,  # type: ignore[union-attr]
                branch=branch,
            )
        except Exception as e:
            if "Not Found" in str(e) or "404" in str(e):
                repo.create_file(path=path, message=message, content=content, branch=branch)
            else:
                raise

    def open_pull_request(
        self,
        branch: str,
        base: str,
        title: str,
        body: str,
        labels: list[str] | None = None,
        reviewers: list[str] | None = None,
    ) -> OpenedPR:
        repo = self._require_repo()
        pr = repo.create_pull(title=title, body=body, head=branch, base=base)
        if labels:
            pr.add_to_labels(*labels)
        if reviewers:
            try:
                pr.create_review_request(reviewers=reviewers)
            except Exception as exc:
                # Reviewer requests fail on personal repos (no collaborators to
                # request). Not worth blocking the PR, but log why it was skipped.
                log.warning("could not request reviewers %s on #%d: %s", reviewers, pr.number, exc)
        return OpenedPR(number=pr.number, url=pr.html_url, branch=branch)
