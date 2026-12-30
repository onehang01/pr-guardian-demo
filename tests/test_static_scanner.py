"""Unit tests for StaticScanner deterministic rules (T2)."""

from pr_guardian.core.diff_parser import parse_unified_diff
from pr_guardian.core.static_scanner import StaticScanner


def test_static_scanner_detects_security_bug_and_style():
    long_line = "x = '" + "a" * 130 + "'"
    diff = f"""diff --git a/vuln.py b/vuln.py
new file mode 100644
--- /dev/null
+++ b/vuln.py
@@ -0,0 +1,14 @@
+API_KEY = "sk-live-1234567890abcdef1234567890abcdef"
+cursor.execute(f"SELECT * FROM users WHERE name = '{{user}}'")
+eval(user_input)
+import pickle
+data = pickle.loads(raw)
+def bad_func(items=[]):
+    if items == None:
+        pass
+    try:
+        return items
+    except:
+        return []
+{long_line}
+# API_KEY = "sk-comment-should-be-ignored-1234567890abcdef"
"""
    files = parse_unified_diff(diff)
    findings = StaticScanner().scan(files)
    rule_ids = {f.rule_id for f in findings}

    assert "SEC-001" in rule_ids
    assert "SEC-002" in rule_ids
    assert "SEC-003" in rule_ids
    assert "SEC-004" in rule_ids
    assert "BUG-001" in rule_ids
    assert "BUG-002" in rule_ids
    assert "BUG-003" in rule_ids
    assert "STY-001" in rule_ids
    # Comment line 14 should not trigger SEC-001
    sec001_lines = [f.line for f in findings if f.rule_id == "SEC-001"]
    assert 14 not in sec001_lines


def test_static_scanner_js_xss_and_clean_python():
    js_diff = """diff --git a/ui.js b/ui.js
new file mode 100644
--- /dev/null
+++ b/ui.js
@@ -0,0 +1,3 @@
+element.innerHTML = userComment;
+console.log(userComment);
"""
    findings = StaticScanner().scan(parse_unified_diff(js_diff))
    ids = {f.rule_id for f in findings}
    assert "SEC-005" in ids
    assert "STY-002" in ids

    clean_diff = """diff --git a/safe.py b/safe.py
new file mode 100644
--- /dev/null
+++ b/safe.py
@@ -0,0 +1,4 @@
+def add(a: int, b: int) -> int:
+    return a + b
"""
    assert StaticScanner().scan(parse_unified_diff(clean_diff)) == []
