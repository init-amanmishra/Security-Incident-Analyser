import sys
import os
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from database import get_recent_incidents, get_stats
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.columns import Columns
from rich.text import Text
from datetime import datetime, timezone

console = Console()

SEVERITY_COLOR = {"CRITICAL": "red bold", "HIGH": "yellow bold", "MEDIUM": "cyan", "LOW": "green"}
SOURCE_LABELS = {
    "guardduty": "GuardDuty",
    "cloudtrail": "CloudTrail",
    "security_groups": "Security Groups",
    "iam": "IAM",
    "s3": "S3",
}


def print_digest():
    console.print()
    console.print(Panel(
        f"[bold cyan]Security Incident Digest[/bold cyan]\n[dim]{datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}[/dim]",
        border_style="cyan",
    ))

    stats = get_stats()

    if stats["total"] == 0:
        console.print("[green]No incidents in the database yet.[/green]")
        return

    # Stats row
    stat_panels = [
        Panel(f"[white bold]{stats['total']}[/white bold]\n[dim]Total Incidents[/dim]", border_style="white"),
        Panel(f"[red bold]{stats['by_severity'].get('CRITICAL', 0)}[/red bold]\n[dim]Critical[/dim]", border_style="red"),
        Panel(f"[yellow]{stats['by_severity'].get('HIGH', 0)}[/yellow]\n[dim]High[/dim]", border_style="yellow"),
        Panel(f"[green]{stats['false_positives']}[/green]\n[dim]False Positives[/dim]", border_style="green"),
        Panel(f"[cyan]{stats['avg_risk_score'] or 'N/A'}[/cyan]\n[dim]Avg Risk Score[/dim]", border_style="cyan"),
    ]
    console.print(Columns(stat_panels))
    console.print()

    # Source breakdown
    source_table = Table(title="Findings by Source", show_lines=False, box=None)
    source_table.add_column("Source", style="cyan")
    source_table.add_column("Count", justify="right")
    for source, count in stats["by_source"].items():
        source_table.add_row(SOURCE_LABELS.get(source, source), str(count))
    console.print(source_table)
    console.print()

    # Recent incidents
    incidents = get_recent_incidents(limit=20)
    table = Table(title="Recent Incidents", show_lines=True)
    table.add_column("ID", style="dim", width=4)
    table.add_column("Source")
    table.add_column("Severity", justify="center")
    table.add_column("Title", style="white")
    table.add_column("AI Risk", justify="center")
    table.add_column("False Positive", justify="center")
    table.add_column("AI Recommendation")

    for inc in incidents:
        sev = inc["severity"]
        color = SEVERITY_COLOR.get(sev, "white")
        fp = "[green]Yes[/green]" if inc["ai_false_positive"] else "[red]No[/red]"
        risk = str(inc["ai_risk_score"]) if inc["ai_risk_score"] else "N/A"

        table.add_row(
            str(inc["id"]),
            SOURCE_LABELS.get(inc["source"], inc["source"]),
            f"[{color}]{sev}[/{color}]",
            inc["title"][:60] + ("..." if len(inc["title"]) > 60 else ""),
            risk,
            fp,
            (inc["ai_recommendation"] or "")[:70],
        )

    console.print(table)
