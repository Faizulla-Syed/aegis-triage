"""Utilities for applying LLM-generated unified diffs to file content."""
from __future__ import annotations

import re
from dataclasses import dataclass

# @@ -old_start[,old_count] +new_start[,new_count] @@ [section heading]
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

# A single "minimal remediation" should never rewrite an entire file. This caps
# the blast radius of one patch regardless of what the model returns.
MAX_PATCH_LINES = 200


@dataclass
class Patch:
    path: str
    new_content: str


class PatchError(ValueError):
    pass


def _detect_newline(text: str) -> str:
    """Return the dominant line ending so we can round-trip it."""
    if "\r\n" in text:
        return "\r\n"
    if "\r" in text and "\n" not in text:
        return "\r"
    return "\n"


def apply_unified_diff(original: str, diff: str) -> str:
    """Apply a small unified diff to `original` and return the new content.

    Deliberately conservative: only one hunk targeting one file. LLMs tend to
    emit these, and rejecting anything larger keeps us from silently corrupting
    files.

    The hunk body is consumed according to the counts declared in the hunk
    header rather than by scanning for a terminator. That matters: a deleted
    line whose content begins with "--" renders as "---...", which is
    indistinguishable from a file header by prefix alone.
    """
    lines = diff.splitlines()
    hunk_positions = [i for i, line in enumerate(lines) if line.startswith("@@")]
    if not hunk_positions:
        raise PatchError("no hunk header (@@) in diff")
    if len(hunk_positions) > 1:
        raise PatchError("multi-hunk diffs not supported; split into multiple patches")

    hunk_start = hunk_positions[0]
    header = lines[hunk_start]
    match = _HUNK_RE.match(header)
    if not match:
        raise PatchError(f"malformed hunk header: {header!r}")

    old_start = int(match.group(1))
    # A count omitted from the header means 1, per unified diff format.
    old_count = int(match.group(2)) if match.group(2) is not None else 1
    new_count = int(match.group(4)) if match.group(4) is not None else 1

    if old_count > MAX_PATCH_LINES or new_count > MAX_PATCH_LINES:
        raise PatchError(
            f"patch too large ({old_count} -> {new_count} lines, max {MAX_PATCH_LINES})"
        )

    before: list[str] = []
    after: list[str] = []
    for line in lines[hunk_start + 1 :]:
        if len(before) >= old_count and len(after) >= new_count:
            break
        if line.startswith("\\"):
            # "\ No newline at end of file" - metadata, not content.
            continue
        if line.startswith(" "):
            before.append(line[1:])
            after.append(line[1:])
        elif line.startswith("-"):
            before.append(line[1:])
        elif line.startswith("+"):
            after.append(line[1:])
        elif line == "":
            # An empty context line; diff tools may strip the leading space.
            before.append("")
            after.append("")
        else:
            raise PatchError(f"unexpected line in hunk body: {line!r}")

    if len(before) != old_count or len(after) != new_count:
        raise PatchError(
            f"hunk body does not match header: header declares {old_count} old / "
            f"{new_count} new lines, body has {len(before)} / {len(after)}"
        )

    newline = _detect_newline(original)
    original_lines = original.splitlines(keepends=False)

    if old_count == 0:
        # Pure insertion. old_start is the line *after* which to insert, so 0
        # means "at the very beginning". There is no context to verify, so the
        # only defence is a strict bounds check - without it a bogus offset
        # silently appends or splices at a negative index.
        insert_at = old_start
        if not 0 <= insert_at <= len(original_lines):
            raise PatchError(
                f"insertion point {insert_at} is outside the file "
                f"(0..{len(original_lines)})"
            )
        patched = original_lines[:insert_at] + after + original_lines[insert_at:]
    else:
        hunk_index = old_start - 1  # unified diff is 1-indexed
        end_index = hunk_index + old_count
        if hunk_index < 0 or end_index > len(original_lines):
            raise PatchError(
                f"hunk range {old_start}..{old_start + old_count - 1} is outside the "
                f"file (1..{len(original_lines)})"
            )
        if original_lines[hunk_index:end_index] != before:
            raise PatchError(
                "hunk context does not match original file; patch cannot be applied cleanly"
            )
        patched = original_lines[:hunk_index] + after + original_lines[end_index:]

    return newline.join(patched) + (newline if original.endswith(("\n", "\r")) else "")
