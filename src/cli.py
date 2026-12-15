import json
import os
import typer
from typing import List, Optional
import concurrent.futures

from src.github_utils import get_github_client
from src.scanner import scan_user, get_org_members
from src.common import ScanResult
from src.utils import format_scan_result
from src import ai_hulud

app = typer.Typer(
    help="""
    Shai Hulud Detector

    A CLI tool to scan GitHub users and organizations for shai-hulud compromise detection,
    including the AI Hulud variant that poisons AI agent configuration files.
    """,
    invoke_without_command=True,
    no_args_is_help=True,
)

@app.callback(invoke_without_command=True)
def main(ctx: typer.Context):
    """
    Welcome to Shai-Hulud — the worm that detects worms.
    """
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())
        raise typer.Exit()

@app.command(no_args_is_help=True)
def scan(
    usernames: List[str] = typer.Argument(None, help="GitHub usernames to scan"),
    org: Optional[str] = typer.Option(None, "--org", "-o", help="GitHub org to scan all members"),
    token: Optional[str] = typer.Option(None, "--token", "-t", help="GitHub token (or set GITHUB_TOKEN)"),
    workers: int = typer.Option(5, "--workers", "-w", help="Concurrent workers"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show verbose output including repo counts"),
    deep: bool = typer.Option(False, "--deep", help="Also read every repository's git tree and match AI Hulud blob hashes (slower, more API calls)"),
):
    """
    Scan GitHub user(s) or org members for shai-hulud compromise.
    """
    github = get_github_client(token)

    scan_list: List[str] = []
    if org:
        try:
            scan_list = get_org_members(github, org)
            typer.echo(f"Scanning {len(scan_list)} org members of '{org}' ...")
        except Exception as e:
            typer.secho(f"Error getting org members: {e}", fg=typer.colors.RED, err=True)
            raise typer.Abort()
    elif usernames:
        scan_list = usernames
    if not scan_list:
        typer.secho("You must specify at least one GitHub username OR an organization with --org.", fg=typer.colors.RED, err=True)
        raise typer.Abort()

    def verbose_log(msg: str):
        if verbose:
            typer.echo(f"  {msg}", err=True)

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        futures = {pool.submit(scan_user, github, u, verbose_log if verbose else None, deep): u for u in scan_list}
        for future in concurrent.futures.as_completed(futures):
            result: ScanResult = future.result()
            format_scan_result(result)


def _report(findings: List[ai_hulud.Finding], label: str, as_json: bool) -> None:
    if as_json:
        typer.echo(json.dumps({"target": label, "findings": [f.to_dict() for f in findings]}, indent=2))
    elif findings:
        typer.secho(f"[FLAG] {label}: {len(findings)} AI Hulud indicator(s)", fg=typer.colors.RED)
        for f in findings:
            typer.secho(f"    {f.kind}: {f.path}", fg=typer.colors.RED)
            typer.secho(f"        {f.detail}", fg=typer.colors.YELLOW)
        typer.secho(f"    Do not open this folder in Claude Code, Gemini CLI, Cursor or VS Code until the kit is removed.", fg=typer.colors.YELLOW)
        typer.secho(f"    {ai_hulud.HOST_ADVICE}", fg=typer.colors.YELLOW)
    else:
        typer.secho(f"[OKAY] {label}: no AI Hulud indicators", fg=typer.colors.GREEN)


@app.command("scan-path")
def scan_path(
    path: str = typer.Argument(".", help="Folder to scan: one clone, or a folder holding many clones"),
    as_json: bool = typer.Option(False, "--json", help="Print findings as JSON"),
):
    """
    Scan a local folder for the AI Hulud kit before you or your agent open it. No token needed; nothing is executed.
    Exit code 1 means indicators were found; 2 means the path does not exist.
    """
    if not os.path.exists(path):
        typer.secho(f"[ERROR] {path}: no such file or folder", fg=typer.colors.RED, err=True)
        raise typer.Exit(2)
    findings = ai_hulud.scan_path(path)
    _report(findings, path, as_json)
    raise typer.Exit(1 if findings else 0)


@app.command("check-host")
def check_host(
    as_json: bool = typer.Option(False, "--json", help="Print findings as JSON"),
):
    """
    Check this machine for signs that the AI Hulud loader ran (~/.cheopis, CHEOPIS_BUN_CACHE).
    Exit code 1 means indicators were found.
    """
    findings = ai_hulud.check_host()
    _report(findings, "this machine", as_json)
    raise typer.Exit(1 if findings else 0)


def main():
    app()
