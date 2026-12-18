"""Self-contained HTML assessment report (no external assets)."""

from __future__ import annotations

import datetime
import html
from typing import List

from ..checks.base import Outcome
from ..engine import ScanResult
from ..findings import Confidence, Severity

CSS = """
:root {
  color-scheme: light dark;
  --bg: #f6f7f9; --panel: #ffffff; --ink: #16181d; --muted: #5f6672;
  --line: #dfe3e8; --accent: #1f4fd8; --code-bg: #f2f4f7;
  --crit: #7a0d1f; --crit-bg: #fdecef; --high: #a8340a; --high-bg: #fdefe7;
  --med: #8a6100; --med-bg: #fdf6e3; --low: #10618f; --low-bg: #eaf4fb;
  --info: #5f6672; --info-bg: #f0f1f3; --ok: #1b6b3a;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #14161a; --panel: #1c1f25; --ink: #e6e8ec; --muted: #9aa2ae;
    --line: #2c313a; --accent: #7fa2ff; --code-bg: #12141a;
    --crit: #ff9aa8; --crit-bg: #3a141c; --high: #ffb08a; --high-bg: #3a2015;
    --med: #f0cd7a; --med-bg: #33290f; --low: #8fc9ef; --low-bg: #122836;
    --info: #9aa2ae; --info-bg: #23262c; --ok: #7ddba3;
  }
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--ink);
  font: 15px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
.wrap { max-width: 1080px; margin: 0 auto; padding: 32px 20px 80px; }
h1 { font-size: 28px; margin: 0 0 4px; letter-spacing: -0.02em; }
h2 { font-size: 20px; margin: 40px 0 12px; padding-bottom: 8px;
  border-bottom: 1px solid var(--line); }
h3 { font-size: 17px; margin: 28px 0 10px; }
.sub { color: var(--muted); margin: 0 0 24px; }
.panel { background: var(--panel); border: 1px solid var(--line);
  border-radius: 10px; padding: 18px 20px; margin: 16px 0; }
table { width: 100%; border-collapse: collapse; font-size: 14px; }
th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--line);
  vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 12px;
  text-transform: uppercase; letter-spacing: 0.04em; }
.scroll { overflow-x: auto; }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 13px; }
pre { background: var(--code-bg); border: 1px solid var(--line); border-radius: 8px;
  padding: 12px 14px; overflow-x: auto; }
.badge { display: inline-block; padding: 2px 9px; border-radius: 999px;
  font-size: 11px; font-weight: 700; letter-spacing: 0.04em; }
.CRITICAL { color: var(--crit); background: var(--crit-bg); }
.HIGH { color: var(--high); background: var(--high-bg); }
.MEDIUM { color: var(--med); background: var(--med-bg); }
.LOW { color: var(--low); background: var(--low-bg); }
.INFO { color: var(--info); background: var(--info-bg); }
.finding { border-left: 4px solid var(--line); padding-left: 18px; margin: 28px 0; }
.finding.CRITICAL { border-left-color: var(--crit); }
.finding.HIGH { border-left-color: var(--high); }
.finding.MEDIUM { border-left-color: var(--med); }
.finding.LOW { border-left-color: var(--low); }
.meta { color: var(--muted); font-size: 13px; margin: 4px 0 14px; }
.label { font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em;
  color: var(--muted); font-weight: 600; margin: 18px 0 6px; }
ul { margin: 6px 0; padding-left: 22px; }
.tiles { display: flex; flex-wrap: wrap; gap: 10px; margin: 16px 0 8px; }
.tile { flex: 1 1 120px; background: var(--panel); border: 1px solid var(--line);
  border-radius: 10px; padding: 14px 16px; }
.tile .n { font-size: 26px; font-weight: 700; line-height: 1.1; }
.tile .k { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em;
  color: var(--muted); margin-top: 4px; }
details { margin: 10px 0; }
summary { cursor: pointer; color: var(--accent); font-size: 13px; }
.ok { color: var(--ok); font-weight: 600; }
.out-vulnerable { color: var(--high); font-weight: 600; }
.out-not-vulnerable { color: var(--ok); }
.out-suppressed { color: var(--med); }
.out-inconclusive, .out-skipped, .out-error { color: var(--muted); }
footer { margin-top: 48px; color: var(--muted); font-size: 12px;
  border-top: 1px solid var(--line); padding-top: 16px; }
"""


def _e(value: object) -> str:
    return html.escape(str(value if value is not None else ""))


def render_html(
    result: ScanResult,
    min_confidence: Confidence = Confidence.CONFIRMED,
    title: str = "AWS Misconfiguration Assessment",
    version: str = "1.0.0",
) -> str:
    findings = result.all_findings(min_confidence)
    counts = result.severity_counts(min_confidence)
    generated = datetime.datetime.fromtimestamp(
        result.finished_at or datetime.datetime.now().timestamp()
    ).strftime("%Y-%m-%d %H:%M:%S")

    out: List[str] = []
    add = out.append

    add("<!doctype html><html lang='en'><head><meta charset='utf-8'>")
    add("<meta name='viewport' content='width=device-width, initial-scale=1'>")
    add(f"<title>{_e(title)}</title><style>{CSS}</style></head><body><div class='wrap'>")

    add(f"<h1>{_e(title)}</h1>")
    add(
        f"<p class='sub'>Generated {_e(generated)} by AWSProbe {_e(version)} &middot; "
        f"{len(result.reports)} address(es) assessed &middot; "
        f"{result.request_stats.get('requests', 0)} HTTP requests &middot; "
        f"{result.duration:.1f}s</p>"
    )

    add("<div class='tiles'>")
    for severity in Severity:
        number = counts.get(severity.value, 0)
        if severity is Severity.INFO and not number:
            continue
        add(
            f"<div class='tile'><div class='n {severity.value}' "
            f"style='color:inherit'>{number}</div>"
            f"<div class='k'>{_e(severity.value)}</div></div>"
        )
    add("</div>")

    # ---- executive summary
    add("<h2>Executive summary</h2><div class='panel'>")
    if not findings:
        add(
            "<p>No misconfiguration met the evidence threshold for reporting. The "
            "coverage table records every probe that ran, so the absence of findings "
            "reflects testing rather than an absence of it.</p>"
        )
    else:
        distribution = ", ".join(
            f"{counts[severity.value]} {severity.value.lower()}"
            for severity in Severity
            if counts.get(severity.value)
        )
        add(
            f"<p>{len(findings)} misconfiguration(s) were confirmed across "
            f"{len(result.reports)} assessed address(es): {_e(distribution)}. Every "
            "finding was reproduced independently and is accompanied by the request "
            "and response that prove it.</p>"
        )
        top = [f for f in findings if f.severity in (Severity.CRITICAL, Severity.HIGH)]
        if top:
            add("<p><strong>Requires immediate attention:</strong></p><ul>")
            for finding in top:
                add(f"<li><strong>{_e(finding.title)}</strong> on <code>{_e(finding.resource)}</code></li>")
            add("</ul>")
    add("</div>")

    # ---- findings table
    add("<h2>Findings at a glance</h2><div class='scroll'><table>")
    add("<tr><th>#</th><th>Severity</th><th>CVSS</th><th>Finding</th><th>Resource</th><th>Confidence</th></tr>")
    if not findings:
        add("<tr><td colspan='6'>Nothing met the reporting threshold.</td></tr>")
    for index, finding in enumerate(findings, start=1):
        score = f"{finding.cvss_score:.1f}" if finding.cvss_score else "-"
        add(
            f"<tr><td>{index}</td>"
            f"<td><span class='badge {finding.severity.value}'>{finding.severity.value}</span></td>"
            f"<td>{score}</td>"
            f"<td><a href='#f{index}'>{_e(finding.title)}</a></td>"
            f"<td><code>{_e(finding.resource)}</code></td>"
            f"<td>{_e(finding.confidence.value)}</td></tr>"
        )
    add("</table></div>")

    # ---- detail
    if findings:
        add("<h2>Findings</h2>")
        for index, finding in enumerate(findings, start=1):
            add(f"<div class='finding {finding.severity.value}' id='f{index}'>")
            add(
                f"<h3>{index}. {_e(finding.title)} "
                f"<span class='badge {finding.severity.value}'>{finding.severity.value}</span></h3>"
            )
            meta = [
                f"<code>{_e(finding.check_id)}</code>",
                f"{_e(finding.service)}",
                f"<code>{_e(finding.resource)}</code>",
                f"confidence: {_e(finding.confidence.value)}",
            ]
            if finding.cvss_vector:
                meta.append(f"CVSS 3.1 {finding.cvss_score} <code>{_e(finding.cvss_vector)}</code>")
            add(f"<div class='meta'>{' &middot; '.join(meta)}</div>")
            add(f"<p>{_e(finding.summary)}</p>")

            add("<div class='label'>Impact</div>")
            add("<p>" + "<br>".join(_e(line) for line in finding.impact.splitlines()) + "</p>")

            add("<div class='label'>How this was validated</div><ul>")
            for step in finding.validation_steps:
                add(f"<li>{_e(step)}</li>")
            add("</ul>")

            add("<div class='label'>Proof of concept</div>")
            add(f"<pre>{_e(finding.poc)}</pre>")

            if finding.evidence:
                add("<details><summary>Raw HTTP evidence "
                    f"({len(finding.evidence)} exchange(s))</summary>")
                for item in finding.evidence:
                    add(
                        f"<p class='meta'><strong>{_e(item.label)}</strong> &middot; "
                        f"<code>{_e(item.method)} {_e(item.url)}</code> &rarr; "
                        f"<code>{_e(item.status_line())}</code></p>"
                    )
                    block = "\n".join(
                        f"{key}: {value}" for key, value in item.response_headers.items()
                    )
                    if item.body_snippet:
                        block += "\n\n" + item.body_snippet[:1500]
                        if item.body_truncated:
                            block += "\n... [truncated]"
                    add(f"<pre>{_e(block)}</pre>")
                    add(f"<pre>{_e(item.curl())}</pre>")
                add("</details>")

            add("<div class='label'>Remediation</div>")
            add(f"<p>{_e(finding.remediation)}</p>")
            if finding.references:
                add("<div class='label'>References</div><ul>")
                for reference in finding.references:
                    add(f"<li><a href='{_e(reference)}'>{_e(reference)}</a></li>")
                add("</ul>")
            add("</div>")

    # ---- coverage
    add("<h2>Test coverage</h2>")
    add(
        "<p class='sub'>Every probe that ran, including the ones that found nothing. "
        "A <span class='out-not-vulnerable'>not-vulnerable</span> row means the "
        "condition was actively tested and the target passed.</p>"
    )
    add("<div class='scroll'><table>")
    add("<tr><th>Address</th><th>Probe</th><th>Outcome</th><th>Detail</th></tr>")
    for report in result.reports:
        for probe in report.probes:
            add(
                f"<tr><td><code>{_e(report.resource)}</code></td>"
                f"<td>{_e(probe.probe)}</td>"
                f"<td class='out-{probe.outcome.value}'>{_e(probe.outcome.value)}</td>"
                f"<td>{_e(probe.detail)}</td></tr>"
            )
    add("</table></div>")

    suppressed = [
        (report, probe)
        for report in result.reports
        for probe in report.probes
        if probe.outcome is Outcome.SUPPRESSED
    ]
    if suppressed:
        add("<h3>Suppressed observations</h3>")
        add(
            "<p class='sub'>These produced a positive signal but failed a validation "
            "gate, so they were withheld rather than reported.</p><ul>"
        )
        for report, probe in suppressed:
            add(f"<li><code>{_e(report.resource)}</code> &mdash; <strong>{_e(probe.probe)}</strong>: {_e(probe.detail)}</li>")
        add("</ul>")

    errors = [(report.resource, error) for report in result.reports for error in report.errors]
    if errors:
        add("<h3>Errors and manual follow-up</h3><ul>")
        for resource, error in errors:
            add(f"<li><code>{_e(resource)}</code>: {_e(error)}</li>")
        add("</ul>")

    add("<h2>Methodology and false-positive control</h2><div class='panel'><ol>")
    for item in (
        "Access decisions are driven by the authoritative S3 XML error code, not by the "
        "HTTP status alone.",
        "A bucket listing is accepted only when the returned document names the bucket "
        "that was requested.",
        "Object reads are preceded by a negative control against a key that cannot "
        "exist; a catch-all endpoint invalidates the result.",
        "Positive results are reproduced through an independent request path before "
        "being reported.",
        "Where a permission can be proven safely it is exercised: the write probe "
        "performs a real PUT, verifies by read-back, and deletes the canary.",
        "Throttling and 5xx responses are retried and then recorded as errors, never "
        "read as a negative access result.",
        "Conditions that are commonly reported but not exploitable are excluded by "
        "design.",
    ):
        add(f"<li>{_e(item)}</li>")
    add("</ol></div>")

    add(
        "<footer>Only read operations were performed unless the intrusive write probe "
        "was explicitly enabled, in which case a uniquely named canary object was "
        "written, verified and deleted. No credentials were guessed and no "
        "denial-of-service condition was induced.</footer>"
    )
    add("</div></body></html>")
    return "\n".join(out)
