"""Terminal output. Uses rich when available and degrades to plain text."""

from __future__ import annotations

import sys
from typing import List, Optional

from ..checks.base import Outcome, TargetReport
from ..engine import ScanResult
from ..findings import Confidence, Finding, Severity

try:  # rich is optional; the tool must run without it
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    RICH = True
except ImportError:  # pragma: no cover
    RICH = False

SEVERITY_COLOR = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}

SEVERITY_PLAIN = {
    Severity.CRITICAL: "CRIT",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MED ",
    Severity.LOW: "LOW ",
    Severity.INFO: "INFO",
}

OUTCOME_MARK = {
    Outcome.VULNERABLE: "!",
    Outcome.NOT_VULNERABLE: "+",
    Outcome.INCONCLUSIVE: "?",
    Outcome.SUPPRESSED: "-",
    Outcome.SKIPPED: ".",
    Outcome.ERROR: "x",
}


def _banner(version: str) -> str:
    return (
        "\n"
        "  AWSProbe " + version + " - AWS misconfiguration scanner\n"
        "  Evidence-driven: every finding below was proven, not inferred.\n"
    )


def render_console(
    result: ScanResult,
    min_confidence: Confidence = Confidence.CONFIRMED,
    show_coverage: bool = True,
    version: str = "1.0.0",
    stream=None,
) -> None:
    stream = stream or sys.stdout
    findings = result.all_findings(min_confidence)
    if RICH and stream is sys.stdout:
        _render_rich(result, findings, min_confidence, show_coverage, version)
    else:
        _render_plain(result, findings, min_confidence, show_coverage, version, stream)


def _errored_probes(result: ScanResult) -> List[str]:
    """Probes that could not run. A scan that failed is not a scan that passed,
    so these are surfaced next to the summary rather than buried in coverage."""
    return [
        f"{report.resource} :: {probe.probe}"
        for report in result.reports
        for probe in report.probes
        if probe.outcome is Outcome.ERROR
    ]


def _summary_line(result: ScanResult, min_confidence: Confidence) -> str:
    counts = result.severity_counts(min_confidence)
    if not counts:
        return "No misconfigurations met the reporting threshold."
    parts = [
        f"{counts[severity.value]} {severity.value}"
        for severity in Severity
        if counts.get(severity.value)
    ]
    return " | ".join(parts)


# ---------------------------------------------------------------------------
# rich renderer
# ---------------------------------------------------------------------------


def _render_rich(
    result: ScanResult,
    findings: List[Finding],
    min_confidence: Confidence,
    show_coverage: bool,
    version: str,
) -> None:
    console = Console()
    console.print(Panel(_banner(version).strip(), border_style="blue", expand=False))

    if result.scanning_identity:
        console.print(f"[dim]Scanning identity:[/dim] {result.scanning_identity}")
    console.print(
        f"[dim]Targets:[/dim] {len(result.reports)}   "
        f"[dim]HTTP requests:[/dim] {result.request_stats.get('requests', 0)}   "
        f"[dim]Duration:[/dim] {result.duration:.1f}s\n"
    )

    if findings:
        table = Table(title="Confirmed misconfigurations", title_style="bold", expand=True)
        table.add_column("Sev", width=6)
        table.add_column("CVSS", width=5, justify="right")
        table.add_column("Check", width=30, overflow="fold")
        table.add_column("Resource", overflow="fold")
        table.add_column("Conf", width=9)
        for finding in findings:
            table.add_row(
                Text(finding.severity.value[:4], style=SEVERITY_COLOR[finding.severity]),
                f"{finding.cvss_score:.1f}" if finding.cvss_score else "-",
                finding.check_id,
                finding.resource,
                finding.confidence.value[:8],
            )
        console.print(table)
    else:
        console.print("[green]No misconfigurations met the reporting threshold.[/green]")

    console.print()
    for finding in findings:
        _print_finding_rich(console, finding)

    if show_coverage:
        _print_coverage_rich(console, result)

    console.print(f"\n[bold]Summary:[/bold] {_summary_line(result, min_confidence)}")
    errored = _errored_probes(result)
    if errored:
        console.print(
            f"[yellow]{len(errored)} probe(s) could not run, so the result above is "
            f"incomplete: {', '.join(errored[:5])}"
            f"{' ...' if len(errored) > 5 else ''}[/yellow]"
        )
    probable = [
        finding
        for report in result.reports
        for finding in report.findings
        if finding.confidence is Confidence.PROBABLE
    ]
    if probable and min_confidence is Confidence.CONFIRMED:
        console.print(
            f"[yellow]{len(probable)} additional finding(s) rated PROBABLE were withheld. "
            f"Re-run with --include-probable to review them.[/yellow]"
        )


def _print_finding_rich(console, finding: Finding) -> None:
    style = SEVERITY_COLOR[finding.severity]
    header = Text()
    header.append(f" {finding.severity.value} ", style=style)
    header.append(f"  {finding.title}", style="bold")
    console.print(header)
    console.print(f"  [dim]Resource:[/dim] {finding.resource}   [dim]Check:[/dim] {finding.check_id}")
    if finding.cvss_vector:
        console.print(f"  [dim]CVSS 3.1:[/dim] {finding.cvss_score} ({finding.cvss_vector})")
    console.print(f"  [dim]Confidence:[/dim] {finding.confidence.value}")
    console.print(f"\n  {finding.summary}\n")

    console.print("  [bold]Impact[/bold]")
    for line in finding.impact.splitlines():
        console.print(f"    {line}")

    console.print("\n  [bold]Validation[/bold]")
    for step in finding.validation_steps:
        console.print(f"    - {step}")

    console.print("\n  [bold]Proof of concept[/bold]")
    for line in finding.poc.splitlines():
        console.print(f"    [green]{line}[/green]")

    console.print("\n  [bold]Remediation[/bold]")
    console.print(f"    {finding.remediation}")
    console.print("[dim]" + "-" * 78 + "[/dim]\n")


def _print_coverage_rich(console, result: ScanResult) -> None:
    table = Table(title="Test coverage", title_style="bold", expand=True)
    table.add_column("Target", ratio=2, min_width=12, overflow="fold")
    table.add_column("Probe", ratio=2, min_width=16, max_width=32, overflow="fold")
    table.add_column("Outcome", width=15, no_wrap=True)
    table.add_column("Detail", ratio=6, min_width=24, overflow="fold")
    colours = {
        Outcome.VULNERABLE: "red",
        Outcome.NOT_VULNERABLE: "green",
        Outcome.INCONCLUSIVE: "yellow",
        Outcome.SUPPRESSED: "magenta",
        Outcome.SKIPPED: "dim",
        Outcome.ERROR: "red",
    }
    for report in result.reports:
        for probe in report.probes:
            table.add_row(
                report.resource,
                probe.probe,
                Text(probe.outcome.value, style=colours.get(probe.outcome, "")),
                probe.detail,
            )
    if table.row_count:
        console.print(table)


# ---------------------------------------------------------------------------
# plain renderer
# ---------------------------------------------------------------------------


def _render_plain(
    result: ScanResult,
    findings: List[Finding],
    min_confidence: Confidence,
    show_coverage: bool,
    version: str,
    stream,
) -> None:
    write = lambda text="": stream.write(text + "\n")
    write(_banner(version))
    if result.scanning_identity:
        write(f"Scanning identity: {result.scanning_identity}")
    write(
        f"Targets: {len(result.reports)}   "
        f"HTTP requests: {result.request_stats.get('requests', 0)}   "
        f"Duration: {result.duration:.1f}s"
    )
    write("=" * 78)

    if not findings:
        write("No misconfigurations met the reporting threshold.")
    for finding in findings:
        write("")
        write(f"[{SEVERITY_PLAIN[finding.severity]}] {finding.title}")
        write(f"  Resource   : {finding.resource}")
        write(f"  Check      : {finding.check_id}")
        write(f"  Confidence : {finding.confidence.value}")
        if finding.cvss_vector:
            write(f"  CVSS 3.1   : {finding.cvss_score} ({finding.cvss_vector})")
        write("")
        write(f"  {finding.summary}")
        write("")
        write("  Impact:")
        for line in finding.impact.splitlines():
            write(f"    {line}")
        write("")
        write("  Validation:")
        for step in finding.validation_steps:
            write(f"    - {step}")
        write("")
        write("  Proof of concept:")
        for line in finding.poc.splitlines():
            write(f"    {line}")
        write("")
        write("  Remediation:")
        write(f"    {finding.remediation}")
        write("-" * 78)

    if show_coverage:
        write("")
        write("Test coverage")
        write("-" * 78)
        for report in result.reports:
            for probe in report.probes:
                mark = OUTCOME_MARK.get(probe.outcome, "?")
                write(f"  [{mark}] {report.resource} :: {probe.probe} -> {probe.outcome.value}")
                if probe.detail:
                    write(f"        {probe.detail}")

    write("")
    write(f"Summary: {_summary_line(result, min_confidence)}")
    errored = _errored_probes(result)
    if errored:
        write(
            f"Warning: {len(errored)} probe(s) could not run, so the result above "
            f"is incomplete: {', '.join(errored[:5])}"
            f"{' ...' if len(errored) > 5 else ''}"
        )
