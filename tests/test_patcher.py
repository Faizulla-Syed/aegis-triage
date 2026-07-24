from __future__ import annotations

import pytest

from aegis_triage.remediation.patcher import PatchError, apply_unified_diff


def test_apply_patch_single_line_replace():
    original = "a\nb\nc\nd\n"
    diff = """\
@@ -2,1 +2,1 @@
-b
+B
"""
    assert apply_unified_diff(original, diff) == "a\nB\nc\nd\n"


def test_apply_patch_insert_lines():
    original = "a\nb\n"
    diff = """\
@@ -1,2 +1,4 @@
 a
+X
+Y
 b
"""
    assert apply_unified_diff(original, diff) == "a\nX\nY\nb\n"


def test_apply_patch_rejects_multi_hunk():
    diff = """\
@@ -1,1 +1,1 @@
-a
+A
@@ -3,1 +3,1 @@
-c
+C
"""
    with pytest.raises(PatchError, match="multi-hunk"):
        apply_unified_diff("a\nb\nc\n", diff)


def test_apply_patch_rejects_bad_context():
    diff = """\
@@ -1,1 +1,1 @@
-nomatch
+X
"""
    with pytest.raises(PatchError, match="context does not match"):
        apply_unified_diff("a\nb\nc\n", diff)


def test_apply_patch_rejects_no_hunk():
    with pytest.raises(PatchError, match="no hunk"):
        apply_unified_diff("a\n", "just text no diff\n")


# --- regression tests: cases that previously corrupted files silently ---


def test_rejects_addition_only_hunk_past_eof():
    """before == [] made the context check vacuous, so any offset was accepted."""
    diff = "@@ -999999,0 +1,1 @@\n+MALICIOUS = True\n"
    with pytest.raises(PatchError, match="outside the file"):
        apply_unified_diff("a\nb\nc\n", diff)


def test_prepend_at_zero_goes_to_the_top_not_second_to_last():
    """old_start=0 gave hunk_index=-1, splicing before the LAST line."""
    diff = "@@ -0,0 +1,1 @@\n+first\n"
    assert apply_unified_diff("a\nb\nc\n", diff) == "first\na\nb\nc\n"


def test_insert_after_given_line():
    diff = "@@ -2,0 +3,1 @@\n+X\n"
    assert apply_unified_diff("a\nb\nc\n", diff) == "a\nb\nX\nc\n"


def test_deleting_a_line_starting_with_dashes():
    """"-" + "--- " renders as "----", which used to terminate the hunk body."""
    original = "keep\n--- separator\ntail\n"
    diff = "@@ -2,1 +2,0 @@\n---- separator\n"
    assert apply_unified_diff(original, diff) == "keep\ntail\n"


def test_preserves_crlf_line_endings():
    original = "a\r\nb\r\nc\r\n"
    diff = "@@ -2,1 +2,1 @@\n-b\n+B\n"
    assert apply_unified_diff(original, diff) == "a\r\nB\r\nc\r\n"


def test_rejects_body_that_contradicts_header_counts():
    diff = "@@ -1,3 +1,1 @@\n-a\n+A\n"
    with pytest.raises(PatchError, match="does not match header"):
        apply_unified_diff("a\nb\nc\n", diff)


def test_rejects_oversized_patch():
    diff = f"@@ -1,1 +1,{ 5000 } @@\n-a\n" + "".join(f"+l{i}\n" for i in range(5000))
    with pytest.raises(PatchError, match="too large"):
        apply_unified_diff("a\n", diff)


def test_header_without_explicit_counts_means_one_line():
    diff = "@@ -2 +2 @@\n-b\n+B\n"
    assert apply_unified_diff("a\nb\nc\n", diff) == "a\nB\nc\n"
