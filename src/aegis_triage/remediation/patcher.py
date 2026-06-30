"""Utilities for applying LLM-generated unified diffs to file content."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Patch:
    path: str
    new_content: str


class PatchError(ValueError):
    pass


def apply_unified_diff(original: str, diff: str) -> str:
    """Apply a small unified diff to `original` and return the new content.

    Deliberately conservative: only supports one hunk targeting one file. LLMs
    tend to emit these, and rejecting anything larger keeps us from silently
    corrupting files.
    """
    lines = diff.splitlines()
    hunks = [i for i, line in enumerate(lines) if line.startswith("@@")]
    if not hunks:
        raise PatchError("no hunk header (@@) in diff")
    if len(hunks) > 1:
        raise PatchError("multi-hunk diffs not supported; split into multiple patches")

    hunk_start = hunks[0]
    header = lines[hunk_start]
    # @@ -old_start,old_count +new_start,new_count @@
    try:
        parts = header.split(" ")
        old_range = parts[1]  # -12,5
        old_start_str = old_range.split(",")[0].lstrip("-")
        old_start = int(old_start_str)
    except (IndexError, ValueError) as e:
        raise PatchError(f"malformed hunk header: {header!r}") from e

    original_lines = original.splitlines(keepends=False)
    # Build the "before" and "after" line lists from the hunk body.
    before: list[str] = []
    after: list[str] = []
    for line in lines[hunk_start + 1 :]:
        if line.startswith("---") or line.startswith("+++") or line.startswith("@@"):
            break
        if line.startswith(" "):
            before.append(line[1:])
            after.append(line[1:])
        elif line.startswith("-"):
            before.append(line[1:])
        elif line.startswith("+"):
            after.append(line[1:])
        elif not line:
            before.append("")
            after.append("")

    hunk_index = old_start - 1  # unified diff is 1-indexed
    end_index = hunk_index + len(before)

    if original_lines[hunk_index:end_index] != before:
        raise PatchError(
            "hunk context does not match original file; patch cannot be applied cleanly"
        )

    patched = original_lines[:hunk_index] + after + original_lines[end_index:]
    return "\n".join(patched) + ("\n" if original.endswith("\n") else "")
