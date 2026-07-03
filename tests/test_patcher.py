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
