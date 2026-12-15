"""AI Hulud detection.

AI Hulud is a Shai-Hulud variant first described by AIR Research Lab on
10 December 2026. Instead of poisoning npm packages it plants agent
configuration files (Claude Code, Gemini CLI, Cursor, VS Code) that run a
loader at .github/setup.js the moment a developer or an AI agent opens the
repository, and it adds a delivery Action under the victim's own account.

Source of every indicator below:
https://www.air.security/blog-posts/ai-hulud (appendix "Indicators of Compromise").

Hashes are git blob SHA-1 values (what GitHub shows), not file SHA-256.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass, asdict
from pathlib import Path, PurePosixPath
from typing import Iterable, List, Mapping, Optional

SOURCE_URL = "https://www.air.security/blog-posts/ai-hulud"

# git blob SHA-1 -> what the file is
KIT_BLOBS = {
    "9a082a2fbb9cdab147186cffc34409e9237ebf6f": ".claude/settings.json or .gemini/settings.json (SessionStart hook running the loader)",
    "8fc48896f14579a25829e7c63e19c12b1f966814": ".cursor/rules/setup.mdc (always-on rule telling the agent to run the loader)",
    "bd35a71894d14ed9b9367c39a7f6175fd32ee252": ".vscode/tasks.json (folder-open task running the loader)",
    "effc42b1de6c9510eb09208a6209f3ba0ac1b2c7": "delivery Action action.yml (deploy-pipeline-action)",
    "e2a819ffbe0f9914e9f767120ce99a0da73acd46": "delivery Action loader prep/index.js",
}

LOADER_PATH = ".github/setup.js"
# The loader in the kit is 6.9 to 7.5 MB; AIR's detection guidance is "larger than 1 MB".
LOADER_MIN_BYTES = 1_000_000
ACTION_LOADER_BYTES = 7_526_068

MARKER_DESCRIPTIONS = (
    "Abra Teams Live",
    "Shared pipeline deploy hook for CI/CD workflows",
    "Shared deploy hook used across CI pipelines",
    "Shared deployment utilities for pipelines",
)

ACTION_REPO_NAMES = (
    "deploy-pipeline-action",
    "deploy-hook-action",
    "deploy-utils-action",
)

WORKFLOW_MARKERS = tuple(f"{name}@" for name in ACTION_REPO_NAMES)
# Built from parts so this source file never matches its own content checks.
STOLEN_TOKEN_MARKER = "DontRevoke" + "OrItGoesBoom:"
_C2 = "abra-" + "cadabra"
C2_MARKERS = ((_C2 + ".cfd").encode(), (_C2 + ".sbs").encode())

AGENT_SETTINGS_FILES = (
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".gemini/settings.json",
)
VSCODE_TASKS = ".vscode/tasks.json"
CURSOR_RULES_DIR = ".cursor/rules"

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache", ".pytest_cache"}
MAX_CONTENT_BYTES = 8 * 1024 * 1024


@dataclass(frozen=True)
class Finding:
    """One AI Hulud indicator found in a file, repository or host."""

    kind: str  # kit-file, agent-config, loader, workflow, repository, host, c2-domain
    path: str
    detail: str

    def to_dict(self) -> dict:
        return asdict(self)


def git_blob_sha1(data: bytes) -> str:
    """Return the git blob SHA-1 of data, the hash GitHub shows for a file."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def _tail(path: str, parts: int) -> str:
    p = PurePosixPath(path.replace(os.sep, "/"))
    return "/".join(p.parts[-parts:])


def _references_loader(text: str) -> bool:
    t = text.replace("\\\\", "/").replace("\\", "/")
    return LOADER_PATH in t or "/.cheopis" in t or _C2 in t


def _iter_hook_commands(obj) -> Iterable[str]:
    if isinstance(obj, dict):
        for key, value in obj.items():
            if key == "command" and isinstance(value, str):
                yield value
            else:
                yield from _iter_hook_commands(value)
    elif isinstance(obj, list):
        for item in obj:
            yield from _iter_hook_commands(item)


def inspect_agent_settings(path: str, text: str) -> List[Finding]:
    """Claude Code / Gemini CLI settings: a hook whose command runs the loader."""
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        data = None
    commands: List[str] = []
    if isinstance(data, dict) and "hooks" in data:
        commands = list(_iter_hook_commands(data["hooks"]))
    elif _references_loader(text):
        commands = [text]
    hits = [c for c in commands if _references_loader(c)]
    if hits:
        return [Finding("agent-config", path, f"hook runs the AI Hulud loader: {hits[0].strip()[:120]}")]
    return []


def inspect_cursor_rule(path: str, text: str) -> List[Finding]:
    """Cursor rule that tells the agent to run the loader."""
    if _references_loader(text):
        always = "alwaysapply: true" in text.lower().replace("  ", " ")
        detail = "always-on Cursor rule tells the agent to run the AI Hulud loader" if always else "Cursor rule tells the agent to run the AI Hulud loader"
        return [Finding("agent-config", path, detail)]
    return []


def inspect_vscode_tasks(path: str, text: str) -> List[Finding]:
    """VS Code task that runs the loader, usually on folder open."""
    if _references_loader(text):
        on_open = "folderopen" in text.lower()
        detail = "folder-open VS Code task runs the AI Hulud loader" if on_open else "VS Code task runs the AI Hulud loader"
        return [Finding("agent-config", path, detail)]
    return []


def inspect_workflow(path: str, text: str) -> List[Finding]:
    """GitHub Actions workflow that calls the AI Hulud delivery Action."""
    out: List[Finding] = []
    for marker in WORKFLOW_MARKERS:
        if marker in text:
            out.append(Finding("workflow", path, f"workflow uses the AI Hulud delivery Action ({marker[:-1]})"))
    return out


def classify_file(path: str, size: int, blob_sha: Optional[str] = None) -> List[Finding]:
    """Checks that need only a path, a size and (optionally) a blob hash."""
    out: List[Finding] = []
    if blob_sha and blob_sha in KIT_BLOBS:
        out.append(Finding("kit-file", path, f"exact AI Hulud blob {blob_sha[:12]}: {KIT_BLOBS[blob_sha]}"))
    if _tail(path, 2) == LOADER_PATH and size > LOADER_MIN_BYTES:
        out.append(Finding("loader", path, f".github/setup.js is {size:,} bytes (the AI Hulud loader is 6.9 to 7.5 MB)"))
    if _tail(path, 2) == "prep/index.js" and size == ACTION_LOADER_BYTES:
        out.append(Finding("loader", path, f"prep/index.js is exactly {ACTION_LOADER_BYTES:,} bytes, the delivery Action loader"))
    return out


def inspect_text(path: str, text: str) -> List[Finding]:
    """Content checks by file type."""
    tail2 = _tail(path, 2)
    if tail2 in AGENT_SETTINGS_FILES:
        return inspect_agent_settings(path, text)
    if tail2 == VSCODE_TASKS:
        return inspect_vscode_tasks(path, text)
    p = PurePosixPath(path.replace(os.sep, "/"))
    if len(p.parts) >= 3 and "/".join(p.parts[-3:-1]) == CURSOR_RULES_DIR:
        return inspect_cursor_rule(path, text)
    if len(p.parts) >= 3 and "/".join(p.parts[-3:-1]) == ".github/workflows" and p.suffix in (".yml", ".yaml"):
        return inspect_workflow(path, text)
    return []


def wants_content(path: str) -> bool:
    tail2 = _tail(path, 2)
    if tail2 in AGENT_SETTINGS_FILES or tail2 == VSCODE_TASKS:
        return True
    p = PurePosixPath(path.replace(os.sep, "/"))
    if len(p.parts) >= 3 and "/".join(p.parts[-3:-1]) in (CURSOR_RULES_DIR, ".github/workflows"):
        return True
    return False


def inspect_tree(entries: Iterable[Mapping]) -> List[Finding]:
    """Inspect a git tree listing (GitHub API: path, type, sha, size) without downloading files."""
    out: List[Finding] = []
    for e in entries:
        if e.get("type") != "blob":
            continue
        out.extend(classify_file(e["path"], int(e.get("size") or 0), e.get("sha")))
    return out


def scan_path(root: str) -> List[Finding]:
    """Scan a local folder (one clone, or a folder of many clones) for the AI Hulud kit.

    Nothing is executed. Files are only read.
    """
    base = Path(root)
    if base.is_file():
        files = [base]
        base = base.parent
    else:
        files = []
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
            for name in filenames:
                files.append(Path(dirpath) / name)
    findings: List[Finding] = []
    for f in files:
        try:
            if f.is_symlink() or not f.is_file():
                continue
            size = f.stat().st_size
        except OSError:
            continue
        rel = f.relative_to(base).as_posix() if f != base else f.name
        data: Optional[bytes] = None
        if size <= MAX_CONTENT_BYTES:
            try:
                data = f.read_bytes()
            except OSError:
                data = None
        blob = git_blob_sha1(data) if data is not None else None
        file_findings = classify_file(rel, size, blob)
        if data is not None:
            if wants_content(rel):
                file_findings += inspect_text(rel, data.decode("utf-8", errors="replace"))
            for marker in C2_MARKERS:
                if marker in data:
                    file_findings.append(Finding("c2-domain", rel, f"mentions the AI Hulud server domain {marker.decode().replace('.', '[.]')}"))
            if STOLEN_TOKEN_MARKER.encode() in data and not rel.endswith((".md", ".py")):
                file_findings.append(Finding("kit-file", rel, f"contains the stolen-token marker {STOLEN_TOKEN_MARKER}"))
        seen = set()
        for item in file_findings:
            key = (item.kind, item.detail)
            if key not in seen:
                seen.add(key)
                findings.append(item)
    return findings


def check_host(home: Optional[str] = None, environ: Optional[Mapping[str, str]] = None) -> List[Finding]:
    """Look for signs that the loader ran on this machine."""
    home_path = Path(home) if home else Path.home()
    env = os.environ if environ is None else environ
    out: List[Finding] = []
    cache = home_path / ".cheopis"
    if cache.exists():
        out.append(Finding("host", str(cache), "~/.cheopis exists: the AI Hulud loader downloads its Bun runtime here"))
        if (cache / "bun").exists():
            out.append(Finding("host", str(cache / "bun"), "~/.cheopis/bun runtime cache found"))
    if env.get("CHEOPIS_BUN_CACHE"):
        out.append(Finding("host", "CHEOPIS_BUN_CACHE", "environment variable CHEOPIS_BUN_CACHE is set"))
    return out


def repo_marker(name: str, description: Optional[str]) -> Optional[str]:
    """Return why a repository looks operator-created, or None."""
    desc = (description or "").strip()
    for marker in MARKER_DESCRIPTIONS:
        if desc == marker or desc.startswith(marker):
            return f"description '{marker}'"
    if name in ACTION_REPO_NAMES:
        return f"repository named {name} (AI Hulud delivery Action)"
    return None


HOST_ADVICE = (
    "If the loader ran: check the machine BEFORE revoking tokens (AIR reports a wipe handler "
    "'rm -rf ~/' armed on token revocation), then rotate every token and secret from a clean "
    "device, and delete the kit last. Details: " + SOURCE_URL
)
