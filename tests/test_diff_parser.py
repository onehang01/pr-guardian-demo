"""Unit tests for Unified Diff parser (T1)."""

from pr_guardian.core.diff_parser import detect_language, is_ignored_path, parse_unified_diff


def test_parse_multi_file_and_line_mapping():
    diff = """diff --git a/app/service.py b/app/service.py
--- a/app/service.py
+++ b/app/service.py
@@ -10,3 +10,5 @@ def existing():
 context_line_10()
-old_line_removed()
+added_line_11()
+added_line_12()
 context_line_13()
diff --git a/package-lock.json b/package-lock.json
--- a/package-lock.json
+++ b/package-lock.json
@@ -1,1 +1,2 @@
 {
+  "lockfileVersion": 3
"""
    files = parse_unified_diff(diff)
    assert len(files) == 1  # package-lock.json must be ignored
    f = files[0]
    assert f.path == "app/service.py"
    assert f.language == "python"
    assert f.additions == 2
    assert f.deletions == 1
    assert f.added_lines == {11: "added_line_11()", 12: "added_line_12()"}
    assert f.valid_lines == {10, 11, 12, 13}


def test_parse_empty_and_deleted_files():
    assert parse_unified_diff("") == []
    deleted_diff = """diff --git a/old.py b/old.py
deleted file mode 100644
--- a/old.py
+++ /dev/null
@@ -1,2 +0,0 @@
-line1
-line2
"""
    assert parse_unified_diff(deleted_diff) == []


def test_truncation_limit():
    body = "\n".join(f"+x_{i} = {i}" for i in range(1, 25))
    diff = f"""diff --git a/big.py b/big.py
new file mode 100644
--- /dev/null
+++ b/big.py
@@ -0,0 +1,24 @@
{body}
"""
    files = parse_unified_diff(diff, max_lines_per_file=10)
    assert len(files) == 1
    assert files[0].truncated is True
    assert files[0].additions == 10


def test_language_and_ignore_helpers():
    assert detect_language("src/main.ts") == "typescript"
    assert detect_language("unknown.xyz") == "text"
    assert is_ignored_path("dist/bundle.js", ["dist/*"]) is True
    assert is_ignored_path("src/app.py", ["dist/*"]) is False
