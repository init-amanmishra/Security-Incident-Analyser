import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from collector import collect_all
from ai_analyst import analyze
from database import init_db, save_incident
from digest import print_digest
from rich.console import Console
from rich.panel import Panel
from rich.text import Text
from rich.progress import Progress, SpinnerColumn, TextColumn

console = Console()


def print_banner():
    t = Text()
    t.append("  AI Security Incident Analyst\n", style="bold cyan")
    t.append("  Collects AWS findings → AI triage → stores in DB → digest\n", style="dim")
    t.append("  Powered by Claude + boto3", style="dim")
    console.print(Panel(t, border_style="cyan"))


def run():
    print_banner()
    init_db()

    console.print("\n[bold white]Step 1 — Collecting findings from AWS...[/bold white]")
    findings = collect_all()

    if not findings:
        console.print("[green]No findings collected from any source.[/green]")
        print_digest()
        return

    console.print(f"[dim]Collected {len(findings)} finding(s)[/dim]\n")

    console.print("[bold white]Step 2 — Sending findings to Claude for triage...[/bold white]\n")

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        for finding in findings:
            task = progress.add_task(
                f"Analyzing: {finding['title'][:60]}",
                total=None,
            )

            ai_result = analyze(finding)

            save_incident(
                finding_id=finding["id"],
                source=finding["source"],
                severity=finding["severity"],
                title=finding["title"],
                raw_finding=finding["detail"],
                ai_result=ai_result,
            )

            # print AI result inline
            progress.stop()
            fp_note = " [dim](likely false positive)[/dim]" if ai_result.get("false_positive") else ""
            console.print(
                f"  [cyan]{finding['source'].upper()}[/cyan] | "
                f"[yellow]{finding['severity']}[/yellow] | "
                f"Risk: [bold]{ai_result.get('risk_score', '?')}/10[/bold]{fp_note}"
            )
            console.print(f"  [dim]{ai_result.get('summary', '')}[/dim]")
            console.print(f"  [green]→ {ai_result.get('recommendation', '')}[/green]\n")

            progress.start()
            progress.remove_task(task)

    console.print("\n[bold white]Step 3 — Digest[/bold white]")
    console.rule()
    print_digest()


if __name__ == "__main__":
    run()
