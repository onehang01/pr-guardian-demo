"""Asynchronous GitHub REST API client for PR diff fetching and review publishing."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

import httpx

from pr_guardian.core.report_formatter import (
    REPORT_MARKER,
    build_inline_comments,
    render_markdown_report,
)
from pr_guardian.models import AuditReport, PRContext

logger = logging.getLogger(__name__)

INLINE_REVIEW_MARKER = "<!-- pr-guardian-inline -->"
RETRYABLE_STATUS = (429, 500, 502, 503, 504)


class GitHubClient:
    """Async GitHub REST API v3 client."""

    def __init__(
        self,
        token: str,
        api_base: str = "https://api.github.com",
        transport: httpx.AsyncBaseTransport | None = None,
        bot_login: str | None = None,
    ) -> None:
        self.token = token
        self.api_base = api_base.rstrip("/")
        self.transport = transport
        self.bot_login = bot_login

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self.api_base,
            headers=self._headers(),
            timeout=30.0,
            transport=self.transport,
        )

    async def _request(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
        **kwargs: Any,
    ) -> httpx.Response:
        """Request with a small retry for transient GitHub errors."""
        response: httpx.Response | None = None
        for attempt in range(3):
            response = await client.request(method, url, **kwargs)
            if response.status_code in RETRYABLE_STATUS and attempt < 2:
                await asyncio.sleep(0.05 if self.transport is not None else 1.0 * (2**attempt))
                continue
            return response
        assert response is not None
        return response

    async def _get_paginated(
        self,
        client: httpx.AsyncClient,
        url: str,
        params: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Follow GitHub Link headers until all pages are read."""
        items: list[dict[str, Any]] = []
        next_url: str | None = url
        next_params = params
        pages = 0
        while next_url and pages < 100:
            pages += 1
            resp = await self._request(client, "GET", next_url, params=next_params)
            resp.raise_for_status()
            data = resp.json()
            if not isinstance(data, list):
                raise ValueError("GitHub list endpoint returned a non-list payload")
            items.extend(data)
            links = resp.links or {}
            next_link = links.get("next")
            next_url = next_link.get("url") if isinstance(next_link, dict) else None
            next_params = None
        return items

    async def _get_bot_login(self, client: httpx.AsyncClient) -> str | None:
        if self.bot_login:
            return self.bot_login
        resp = await self._request(client, "GET", "/user")
        if resp.status_code == 200:
            try:
                self.bot_login = str(resp.json().get("login") or "") or None
            except ValueError:
                self.bot_login = None
        return self.bot_login

    @staticmethod
    def _is_bot_user(comment: dict[str, Any], bot_login: str | None) -> bool:
        user = comment.get("user") or {}
        login = str(user.get("login") or "")
        if bot_login:
            return login == bot_login
        return user.get("type") == "Bot" or login.endswith("[bot]")

    async def fetch_pr_and_diff(self, repo: str, pr_number: int) -> tuple[PRContext, str]:
        """Fetch PR metadata and assemble a unified diff from all changed files."""
        async with self._client() as client:
            pr_resp = await self._request(client, "GET", f"/repos/{repo}/pulls/{pr_number}")
            pr_resp.raise_for_status()
            pr_data = pr_resp.json()

            ctx = PRContext(
                repo=repo,
                pr_number=pr_number,
                title=pr_data.get("title", ""),
                description=pr_data.get("body") or "",
                author=(pr_data.get("user") or {}).get("login", "unknown"),
                head_sha=(pr_data.get("head") or {}).get("sha", ""),
                base_branch=(pr_data.get("base") or {}).get("ref", "main"),
                head_branch=(pr_data.get("head") or {}).get("ref", ""),
            )
            files_data = await self._get_paginated(
                client,
                f"/repos/{repo}/pulls/{pr_number}/files",
                params={"per_page": 100},
            )

        diff_parts: list[str] = []
        for f in files_data:
            patch = f.get("patch")
            filename = f.get("filename", "")
            status = f.get("status", "modified")
            if not patch or not filename or status == "removed":
                continue
            old_path = "/dev/null" if status == "added" else f"a/{f.get('previous_filename') or filename}"
            diff_parts.append(
                f"diff --git a/{filename} b/{filename}\n"
                f"--- {old_path}\n"
                f"+++ b/{filename}\n"
                f"{patch}"
            )
        return ctx, "\n".join(diff_parts)

    async def _find_existing_report_comment(
        self,
        client: httpx.AsyncClient,
        repo: str,
        pr_number: int,
        bot_login: str | None,
    ) -> int | None:
        comments = await self._get_paginated(
            client,
            f"/repos/{repo}/issues/{pr_number}/comments",
            params={"per_page": 100},
        )
        for comment in comments:
            body = comment.get("body") or ""
            if REPORT_MARKER in body and self._is_bot_user(comment, bot_login):
                return int(comment["id"])
        return None

    async def _find_existing_inline_review(
        self,
        client: httpx.AsyncClient,
        repo: str,
        pr_number: int,
        head_sha: str,
        bot_login: str | None,
    ) -> bool:
        reviews = await self._get_paginated(
            client,
            f"/repos/{repo}/pulls/{pr_number}/reviews",
            params={"per_page": 100},
        )
        for review in reviews:
            if INLINE_REVIEW_MARKER not in (review.get("body") or ""):
                continue
            if head_sha and review.get("commit_id") not in (None, head_sha):
                continue
            user = review.get("user") or {}
            login = str(user.get("login") or "")
            if bot_login:
                if login != bot_login:
                    continue
            elif not (user.get("type") == "Bot" or login.endswith("[bot]")):
                continue
            return True
        return False

    async def publish_audit_report(
        self,
        repo: str,
        pr_number: int,
        report: AuditReport,
        max_inline_comments: int = 15,
    ) -> dict[str, Any]:
        """Post idempotent summary and inline comments to a GitHub PR."""
        markdown_body = render_markdown_report(report)
        inline_comments = build_inline_comments(report, max_comments=max_inline_comments)
        result: dict[str, Any] = {
            "summary_updated": False,
            "inline_posted": 0,
            "inline_skipped": False,
        }

        async with self._client() as client:
            bot_login = await self._get_bot_login(client)

            # 1. Idempotent summary comment on issue thread. A failed lookup
            # raises instead of creating a duplicate comment.
            existing_id = await self._find_existing_report_comment(client, repo, pr_number, bot_login)
            if existing_id is not None:
                resp = await self._request(
                    client,
                    "PATCH",
                    f"/repos/{repo}/issues/comments/{existing_id}",
                    json={"body": markdown_body},
                )
                resp.raise_for_status()
                result["summary_updated"] = True
            else:
                resp = await self._request(
                    client,
                    "POST",
                    f"/repos/{repo}/issues/{pr_number}/comments",
                    json={"body": markdown_body},
                )
                resp.raise_for_status()
                result["summary_updated"] = True

            # 2. Inline PR review comments (best-effort, idempotent per commit).
            if inline_comments:
                try:
                    already_reviewed = await self._find_existing_inline_review(
                        client, repo, pr_number, report.pr.head_sha, bot_login
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Could not inspect existing inline reviews; skipping inline comments: %s", exc)
                    already_reviewed = True
                    result["inline_skipped"] = True
                    result["inline_error"] = str(exc)
                if already_reviewed:
                    result["inline_skipped"] = True
                else:
                    review_payload: dict[str, Any] = {
                        "event": "COMMENT",
                        "body": (
                            f"{INLINE_REVIEW_MARKER}\n"
                            f"PR-Guardian 自动行级审计完成（共标注 {len(inline_comments)} 处代码位置）。"
                        ),
                        "comments": inline_comments,
                    }
                    if report.pr.head_sha:
                        review_payload["commit_id"] = report.pr.head_sha

                    rev_resp = await self._request(
                        client,
                        "POST",
                        f"/repos/{repo}/pulls/{pr_number}/reviews",
                        json=review_payload,
                    )
                    if rev_resp.status_code in (200, 201):
                        result["inline_posted"] = len(inline_comments)
                    elif rev_resp.status_code == 422:
                        logger.warning(
                            "GitHub Review inline comment returned 422; falling back to summary comment only."
                        )
                    else:
                        logger.warning(
                            "GitHub Review inline comment failed with HTTP %s; summary comment remains available.",
                            rev_resp.status_code,
                        )
                        result["inline_error"] = rev_resp.text[:500]

        return result
