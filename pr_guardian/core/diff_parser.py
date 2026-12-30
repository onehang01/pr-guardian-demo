"""Unified Diff parser with exact new-file line number mapping."""

from __future__ import annotations

import fnmatch
import re
import shlex
from pathlib import PurePosixPath

from pr_guardian.config import DEFAULT_IGNORE_PATHS
from pr_guardian.models import DiffHunk, FileDiff

HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

EXT_LANGUAGE_MAP: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".hpp": "cpp",
    ".rs": "rust",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".sql": "sql",
    ".sh": "bash",
    ".yml": "yaml",
    ".yaml": "yaml",
    ".json": "json",
    ".html": "html",
    ".css": "css",
    ".md": "markdown",
}


def detect_language(path: str) -> str:
    """Infer programming language from file extension."""
    suffix = PurePosixPath(path).suffix.lower()
    return EXT_LANGUAGE_MAP.get(suffix, "text")


def _clean_diff_path(token: str, prefix: str = "") -> str:
    """Normalize a path from a diff header, including quoted paths and timestamps."""
    token = token.strip()
    if token == "/dev/null":
        return token
    if "\t" in token:
        token = token.split("\t", 1)[0].strip()
    if token.startswith('"') and token.endswith('"'):
        try:
            parts = shlex.split(token)
            token = parts[0] if parts else token[1:-1]
        except ValueError:
            token = token[1:-1]
    if prefix and token.startswith(prefix):
        token = token[len(prefix) :]
    return token


def _git_header_new_path(header: str) -> str:
    """Extract the b-side path from a `diff --git` header."""
    rest = header[len("diff --git ") :].strip()
    try:
        parts = shlex.split(rest)
    except ValueError:
        parts = rest.split()
    if not parts:
        return ""
    token = parts[-1]
    return _clean_diff_path(token, "b/")


def is_ignored_path(path: str, ignore_paths: list[str]) -> bool:
    """Check whether a file path matches any ignore glob pattern."""
    normalized = path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    basename = PurePosixPath(normalized).name
    for pattern in ignore_paths:
        clean_pattern = pattern.replace("\\", "/")
        while clean_pattern.startswith("./"):
            clean_pattern = clean_pattern[2:]
        if fnmatch.fnmatch(normalized, clean_pattern) or fnmatch.fnmatch(basename, clean_pattern):
            return True
    return False


def parse_unified_diff(
    diff_text: str,
    ignore_paths: list[str] | None = None,
    max_lines_per_file: int = 800,
    max_files: int = 30,
    max_total_lines: int | None = 2400,
) -> list[FileDiff]:
    """Parse standard Unified Diff text into structured FileDiff objects.

    Supports full `git diff` output (`diff --git a/... b/...`) and
    minimal `--- a/...` / `+++ b/...` headers. Hunk line counts are used so
    that added/deleted lines which happen to start with `+++ ` or `--- ` are
    not mistaken for file headers.
    """
    if not diff_text or not diff_text.strip():
        return []

    patterns = ignore_paths if ignore_paths is not None else DEFAULT_IGNORE_PATHS
    lines = diff_text.splitlines()
    files: list[FileDiff] = []

    current_file: FileDiff | None = None
    current_hunk: DiffHunk | None = None
    new_line_no = 0
    file_line_budget = 0
    total_line_budget = 0
    old_remaining = 0
    new_remaining = 0

    def finalize_file() -> None:
        nonlocal current_file, current_hunk, old_remaining, new_remaining
        if current_file is None:
            return
        if current_hunk is not None:
            current_file.hunks.append(current_hunk)
            current_hunk = None
        if (
            current_file.path
            and current_file.status != "deleted"
            and not is_ignored_path(current_file.path, patterns)
            and (current_file.hunks or current_file.additions > 0)
        ):
            files.append(current_file)
        current_file = None
        old_remaining = 0
        new_remaining = 0

    for raw in lines:
        # Inside a hunk, the old/new counts are authoritative. Content lines
        # starting with `+++ ` or `--- ` are handled as additions/deletions.
        if current_file is not None and current_hunk is not None and (old_remaining > 0 or new_remaining > 0):
            if raw.startswith("\\"):
                continue
            prefix = raw[0] if raw else " "
            if prefix not in ("+", "-", " "):
                current_file.hunks.append(current_hunk)
                current_hunk = None
                old_remaining = 0
                new_remaining = 0
            else:
                if max_total_lines is not None and total_line_budget >= max_total_lines:
                    current_file.truncated = True
                    break
                total_line_budget += 1
                if file_line_budget >= max_lines_per_file:
                    current_file.truncated = True
                    # Still consume hunk counts; no more content is recorded
                    # for this file, but the next file may still be parsed.
                    if prefix in ("+", " "):
                        new_remaining -= 1
                    if prefix in ("-", " "):
                        old_remaining -= 1
                    continue

                file_line_budget += 1
                current_hunk.lines.append(raw)
                content = raw[1:] if raw else ""
                if prefix == "+":
                    current_file.additions += 1
                    current_file.added_lines[new_line_no] = content
                    current_file.valid_lines.add(new_line_no)
                    new_line_no += 1
                    new_remaining -= 1
                elif prefix == "-":
                    current_file.deletions += 1
                    old_remaining -= 1
                else:
                    current_file.valid_lines.add(new_line_no)
                    new_line_no += 1
                    old_remaining -= 1
                    new_remaining -= 1

                if old_remaining <= 0 and new_remaining <= 0:
                    current_file.hunks.append(current_hunk)
                    current_hunk = None
                continue

        # Close a hunk whose counts have been consumed before looking for
        # file/hunk headers.
        if current_file is not None and current_hunk is not None and old_remaining <= 0 and new_remaining <= 0:
            current_file.hunks.append(current_hunk)
            current_hunk = None

        if raw.startswith("\\"):
            continue

        if raw.startswith("diff --git "):
            finalize_file()
            if len(files) >= max_files:
                break
            b_path = _git_header_new_path(raw)
            current_file = FileDiff(
                path=b_path,
                language=detect_language(b_path) if b_path else "text",
                status="modified",
            )
            file_line_budget = 0
            continue

        if raw.startswith("new file mode "):
            if current_file is not None:
                current_file.status = "added"
            continue

        if raw.startswith("deleted file mode "):
            if current_file is not None:
                current_file.status = "deleted"
            continue

        if raw.startswith("rename to "):
            if current_file is not None:
                current_file.status = "renamed"
                current_file.path = _clean_diff_path(raw[len("rename to ") :])
                current_file.language = detect_language(current_file.path)
            continue

        if raw.startswith("Binary files "):
            current_file = None
            current_hunk = None
            old_remaining = new_remaining = 0
            continue

        if raw.startswith("--- "):
            old_path_tmp = raw[4:].strip()
            if current_file is None:
                if len(files) >= max_files:
                    break
                current_file = FileDiff(path="", status="modified")
                file_line_budget = 0
            if old_path_tmp == "/dev/null":
                current_file.status = "added"
            continue

        if raw.startswith("+++ "):
            if current_file is None:
                continue
            new_path = raw[4:].strip()
            if new_path == "/dev/null":
                current_file.status = "deleted"
            else:
                clean = _clean_diff_path(new_path, "b/")
                current_file.path = clean
                current_file.language = detect_language(clean)
            continue

        hunk_match = HUNK_HEADER_RE.match(raw)
        if hunk_match and current_file is not None:
            if current_hunk is not None:
                current_file.hunks.append(current_hunk)
            old_start = int(hunk_match.group(1))
            old_count = int(hunk_match.group(2) or "1")
            new_start = int(hunk_match.group(3))
            new_count = int(hunk_match.group(4) or "1")
            current_hunk = DiffHunk(
                old_start=old_start,
                old_count=old_count,
                new_start=new_start,
                new_count=new_count,
                header=raw,
            )
            new_line_no = new_start
            old_remaining = old_count
            new_remaining = new_count
            continue

    finalize_file()
    return files
