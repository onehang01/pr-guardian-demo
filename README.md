# PR-Guardian：基于多 Agent 的 GitHub PR 审计系统

项目名称：PR-Guardian —— 基于多 Agent 的 GitHub 全自动 PR 审计系统

小组成员：李导航（241310217）、陆知远（241310320）、杨博文（241310527）

## 项目简介

PR-Guardian 面向 GitHub Pull Request 的代码审查场景，把静态预检、多个专职审计 Agent、GitHub Actions 和 Web 看板组合在一起。PR 触发后，系统读取变更 Diff，先做确定性的规则扫描，再分别进行规范、缺陷和安全三个方向的语义审计，最后由汇总裁判校验问题位置、合并重复项并给出评分与门禁结论。

- **规范审计（StyleAuditAgent）**：命名习惯、代码异味、复杂度、可读性和遗留调试语句。
- **缺陷审计（BugAuditAgent）**：空引用、边界条件和除零风险、可变默认参数、异常处理与资源泄漏。
- **安全审计（SecurityAuditAgent）**：OWASP Top 10、注入类问题、XSS、硬编码密钥、路径遍历和 TLS 配置。
- **汇总裁判（AuditAggregator）**：跨来源去重，按 Diff 合法行号校验问题位置，计算 0 到 100 分的综合评分并判定门禁状态。

## 快速开始

### 1. 安装依赖

```bash
pip install -r requirements.txt
```

### 2. 启动本地 Web 控制台

```bash
python -m pr_guardian serve --host 127.0.0.1 --port 8000
```

浏览器打开 `http://127.0.0.1:8000`。默认使用内置的 Mock 启发式引擎，不需要外部 API Key，内置 3 组演示 PR，可以直接运行审计、查看报告详情和历史记录。

如需切换真实大模型（支持任意 OpenAI 兼容接口，例如 DeepSeek、通义千问、OpenAI 或 Ollama），先设置环境变量：

```powershell
# Windows PowerShell
$env:LLM_MODE = "openai"
$env:LLM_BASE_URL = "https://api.deepseek.com/v1"
$env:LLM_API_KEY = "your_api_key"
$env:LLM_MODEL = "deepseek-chat"
python -m pr_guardian serve
```

```bash
# Linux / macOS
export LLM_MODE=openai
export LLM_BASE_URL=https://api.deepseek.com/v1
export LLM_API_KEY=your_api_key
export LLM_MODEL=deepseek-chat
python -m pr_guardian serve
```

### 3. 用 CLI 审计本地 Diff

```bash
python -m pr_guardian audit-diff --file changes.diff --mode mock
```

加上 `--output json` 可以输出结构化结果，加上 `--no-fail` 则无论门禁是否失败都返回 0。

### 4. 接入 GitHub Actions

本仓库自带 [`.github/workflows/pr-audit.yml`](.github/workflows/pr-audit.yml) 和 [`.pr-guardian.yml`](.pr-guardian.yml)。工作流会检出当前仓库、安装 `requirements.txt` 并执行 `python -m pr_guardian audit-pr`，因此它默认用于 PR-Guardian 仓库自身的 PR。

如果要在其他仓库使用，在目标仓库的 Settings → Secrets and variables → Actions → Variables 中设置 `PR_GUARDIAN_REPO` 为 PR-Guardian 仓库的 `owner/repo`，必要时设置 `PR_GUARDIAN_REF`（默认 `main`）。工作流会把源码检出到 `pr-guardian-src/`，安装其中的依赖并审计当前 PR。目标仓库仍需提供 `.pr-guardian.yml`，并配置 `LLM_API_KEY`；按当前工作流，`LLM_BASE_URL` 从 Secrets 读取，`LLM_MODE` 和 `LLM_MODEL` 从 Variables 读取。只复制工作流和策略文件无法运行。来自 fork 的 PR 通常只有只读 Token，发布评论可能失败，但 CLI 会保留审计结果和退出码。工作流返回失败状态后，若要真正阻止合并，还要在分支保护规则中把该检查设为必需。

### 5. Docker Compose 部署

```bash
docker compose up -d --build
# 健康检查: http://127.0.0.1:8000/api/v1/health
# 运维指标: http://127.0.0.1:8000/api/v1/metrics
```

Compose 将端口绑定到 `127.0.0.1`，使用命名卷 `pr-guardian-data` 保存数据库，以非 root 用户 `appuser` 运行，并启用只读根文件系统、临时 `/tmp`、`no-new-privileges`、内存和 CPU 限制。容器内的客户端地址不属于回环地址，因此远程写请求需要在宿主机设置 `PR_GUARDIAN_API_TOKEN`，并在 Web 页面的“访问令牌”输入框中填写同一个值。

### 6. 运行测试

```bash
python -m pytest -v --cov=pr_guardian --cov-report=term-missing --cov-fail-under=85
```

2026 年 12 月 30 日复测结果：40 项用例全部通过，核心语句覆盖率 89.48%。
