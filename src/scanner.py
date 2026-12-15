from github import Github, GithubException
from typing import List, Optional, Callable, Set
from src.common import SuspiciousResult, ScanResult, ScanStats, ScanStatus, SuspiciousReason
from src import ai_hulud

PATTERNS = [
    "Sha1-Hulud: The Second Coming.",
    # Add more patterns here
]

SUSPICIOUS_FILES = [
    'actionsSecrets.json',
    'secrets.json',
    'env.json',
    'credentials.json',
    'contents.json',
    'environment.json',
    'cloud.json',
    'truffleSecrets.json',
]

def search_repos_by_description(github: Github, username: str, log: Callable[[str], None]) -> List[SuspiciousResult]:
    found: Set[SuspiciousResult] = set()
    query_parts = [f'user:{username}'] + [f'description:"{p}"' for p in PATTERNS]
    query = " OR ".join(query_parts)
    log(f"Searching for description patterns in {username}...")
    for repo in github.search_repositories(query=query):
        found.add(SuspiciousResult(
            name=repo.name,
            html_url=repo.html_url,
            reason=SuspiciousReason.DESCRIPTION_PATTERN
        ))
    return list(found)

def search_suspicious_files(
    github: Github,
    username: str,
    log: Callable[[str], None]
) -> List[SuspiciousResult]:
    found: Set[SuspiciousResult] = set()
    for filename in SUSPICIOUS_FILES:
        query = f'user:{username} filename:{filename}'
        log(f"Searching for suspicious file: {filename} in {username}...")
        for item in github.search_code(query=query):
            found.add(SuspiciousResult(
                name=item.repository.name,
                html_url=item.repository.html_url,
                file_path=item.path,
                reason=SuspiciousReason.SUSPICIOUS_FILE
            ))
    return list(found)

# Code searches for the AI Hulud kit (https://www.air.security/blog-posts/ai-hulud).
# GitHub code search only indexes default branches and misses some files, so --deep
# also reads every repository's git tree and matches the published blob hashes.
AI_HULUD_CODE_QUERIES = [
    ('"node .github/setup.js"', "agent config or task runs .github/setup.js"),
    ("deploy-pipeline-action path:.github/workflows", "workflow uses deploy-pipeline-action"),
    ("deploy-hook-action path:.github/workflows", "workflow uses deploy-hook-action"),
]


def search_ai_hulud(
    github: Github,
    username: str,
    log: Callable[[str], None],
    deep: bool = False,
) -> List[SuspiciousResult]:
    """Look for AI Hulud indicators in a user's or organization's public repositories."""
    found: Set[SuspiciousResult] = set()
    log(f"Checking repository names and descriptions for AI Hulud markers in {username}...")
    repos = list(github.get_user(username).get_repos())
    for repo in repos:
        why = ai_hulud.repo_marker(repo.name, repo.description)
        if why:
            found.add(SuspiciousResult(
                name=repo.name,
                html_url=repo.html_url,
                reason=SuspiciousReason.AI_HULUD_REPOSITORY,
                file_path=why,
            ))
    for query, label in AI_HULUD_CODE_QUERIES:
        log(f"Searching code for AI Hulud kit ({label}) in {username}...")
        for item in github.search_code(query=f"user:{username} {query}"):
            # Code search matches the text anywhere (READMEs, changelogs, security tool docs).
            # Keep only agent-config, task, rule and workflow files whose content really runs the kit.
            if not ai_hulud.wants_content(item.path):
                continue
            try:
                content = item.repository.get_contents(item.path)
                text = content.decoded_content.decode("utf-8", errors="replace")
            except GithubException:
                text = None
            if text is None:
                detail = item.path  # could not read it; the path alone is a kit location
            else:
                hits = ai_hulud.inspect_text(item.path, text)
                if not hits:
                    continue
                detail = f"{item.path} ({hits[0].detail})"
            found.add(SuspiciousResult(
                name=item.repository.name,
                html_url=item.repository.html_url,
                file_path=detail,
                reason=SuspiciousReason.AI_HULUD_FILE,
            ))
    if deep:
        for repo in repos:
            log(f"Reading git tree of {repo.full_name}...")
            try:
                tree = repo.get_git_tree(repo.default_branch, recursive=True)
            except GithubException as e:
                if e.status in (404, 409):  # empty repository or missing branch
                    continue
                raise
            entries = [
                {"path": t.path, "type": t.type, "sha": t.sha, "size": t.size}
                for t in tree.tree
            ]
            for finding in ai_hulud.inspect_tree(entries):
                found.add(SuspiciousResult(
                    name=repo.name,
                    html_url=repo.html_url,
                    file_path=f"{finding.path} ({finding.detail})",
                    reason=SuspiciousReason.AI_HULUD_FILE,
                ))
            for entry in entries:
                if entry["type"] == "blob" and ai_hulud.wants_content(entry["path"]) and (entry["size"] or 0) < 1_000_000:
                    try:
                        content = repo.get_contents(entry["path"], ref=repo.default_branch)
                        text = content.decoded_content.decode("utf-8", errors="replace")
                    except GithubException:
                        continue
                    for finding in ai_hulud.inspect_text(entry["path"], text):
                        found.add(SuspiciousResult(
                            name=repo.name,
                            html_url=repo.html_url,
                            file_path=f"{finding.path} ({finding.detail})",
                            reason=SuspiciousReason.AI_HULUD_FILE,
                        ))
    return list(found)


def scan_user(
    github: Github,
    username: str,
    verbose_callback: Optional[Callable[[str], None]] = None,
    deep: bool = False,
) -> ScanResult:
    stats = ScanStats()
    suspicious_results: Set[SuspiciousResult] = set()
    
    def log(msg: str):
        if verbose_callback:
            verbose_callback(msg)

    log(f"Scanning user: {username}")
    try:
        # Search for description patterns
        desc_hits = search_repos_by_description(github, username, log)
        suspicious_results.update(desc_hits)
        stats.search_description_hits = len(desc_hits)
        for hit in desc_hits:
            log(f"  ⚠️ Description match in {hit.name}: {hit.html_url}")

        # Search for suspicious files
        file_hits = search_suspicious_files(github, username, log)
        suspicious_results.update(file_hits)
        stats.suspicious_files_found = len(file_hits)
        for hit in file_hits:
            log(f"  ⚠️ Suspicious file in {hit.name}: {hit.file_path}")

        # Search for AI Hulud (agent-config variant, December 2026)
        ai_hits = search_ai_hulud(github, username, log, deep=deep)
        suspicious_results.update(ai_hits)
        stats.ai_hulud_hits = len(ai_hits)
        for hit in ai_hits:
            log(f"  ⚠️ AI Hulud indicator in {hit.name}: {hit.file_path}")

        suspicious_list = list(suspicious_results)
        if suspicious_list:
            log(f"FLAG {username}: {len(suspicious_list)} suspicious results")
            return ScanResult(
                username=username,
                status=ScanStatus.FLAG,
                suspicious_results=suspicious_list,
                stats=stats
            )
        else:
            log(f"OKAY {username}: clean")
            return ScanResult(
                username=username,
                status=ScanStatus.OKAY,
                suspicious_results=[],
                stats=stats
            )
    except GithubException as e:
        error_msg = str(e)
        log(f"ERROR {username}: GitHub API error - {error_msg}")
        return ScanResult(
            username=username,
            status=ScanStatus.ERROR,
            error=error_msg,
            stats=stats
        )
    except Exception as e:
        error_msg = str(e)
        log(f"ERROR {username}: Unexpected - {error_msg}")
        return ScanResult(
            username=username,
            status=ScanStatus.ERROR,
            error=error_msg,
            stats=stats
        )

def get_org_members(github: Github, org_name: str) -> List[str]:
    org = github.get_organization(org_name)
    return [member.login for member in org.get_members()]