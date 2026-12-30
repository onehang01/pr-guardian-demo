"""Built-in realistic PR Unified Diff samples for live demonstration and testing."""

from __future__ import annotations

DEMO_SAMPLES: list[dict[str, str]] = [
    {
        "id": "security-high-risk",
        "name": "示例 1：高危安全漏洞 PR（SQL 注入 + 硬编码密钥 + 命令执行）",
        "repo": "demo-org/payment-service",
        "pr_title": "feat: add user lookup and export report endpoint",
        "diff": """diff --git a/app/auth_service.py b/app/auth_service.py
new file mode 100644
--- /dev/null
+++ b/app/auth_service.py
@@ -0,0 +1,22 @@
+import os
+import sqlite3
+import subprocess
+import requests
+
+API_KEY = "sk-live-9876543210abcdef9876543210abcdef"
+
+def fetchUserByName(conn, username):
+    cursor = conn.cursor()
+    query = f"SELECT id, email, role FROM users WHERE username = '{username}'"
+    cursor.execute(query)
+    return cursor.fetchone()
+
+def export_user_report(filename):
+    path = os.path.join("/var/reports", filename)
+    subprocess.run(f"cat {path}", shell=True)
+    resp = requests.get("https://internal.example.com/sync", verify=False)
+    print("exported:", resp.status_code)
+    return resp.text
""",
    },
    {
        "id": "bug-logic-defects",
        "name": "示例 2：隐藏逻辑 Bug PR（资源泄漏 + 除零风险 + 可变默认参数 + None 解引用）",
        "repo": "demo-org/analytics-engine",
        "pr_title": "feat: implement batch metrics calculator",
        "diff": """diff --git a/analytics/calculator.py b/analytics/calculator.py
new file mode 100644
--- /dev/null
+++ b/analytics/calculator.py
@@ -0,0 +1,24 @@
+def aggregate_scores(scores, cache=[]):
+    total = sum(scores)
+    average = total / len(scores)
+    cache.append(average)
+    return average
+
+def load_user_profile(config_map, user_id):
+    # TODO: handle missing user gracefully
+    name = config_map.get(user_id).strip()
+    f = open(f"/tmp/{user_id}.txt", "r")
+    data = f.read()
+    try:
+        return {"name": name, "data": data}
+    except Exception: pass
""",
    },
    {
        "id": "clean-good-pr",
        "name": "示例 3：高质量规范 PR（预期 PASS 通过门禁）",
        "repo": "demo-org/core-utils",
        "pr_title": "feat: add safe percentage helper with validation",
        "diff": """diff --git a/utils/math_helper.py b/utils/math_helper.py
new file mode 100644
--- /dev/null
+++ b/utils/math_helper.py
@@ -0,0 +1,14 @@
+from __future__ import annotations
+
+
+def safe_ratio(numerator: float, denominator: float) -> float:
+    \"\"\"Return numerator / denominator safely, returning 0.0 when denominator is zero.\"\"\"
+    if denominator == 0:
+        return 0.0
+    return round(numerator / denominator, 4)
""",
    },
]
