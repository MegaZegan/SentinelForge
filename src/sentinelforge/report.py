from __future__ import annotations

from datetime import datetime, timezone
from html import escape

from .engine import summarize_findings
from .models import Event, Finding


def render_html_report(events: list[Event], findings: list[Finding]) -> str:
    summary = summarize_findings(findings)
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    first_seen = events[0].timestamp.isoformat() if events else "n/a"
    last_seen = events[-1].timestamp.isoformat() if events else "n/a"

    finding_cards = "\n".join(_render_finding(finding) for finding in findings)
    if not finding_cards:
        finding_cards = "<p class=\"empty\">No findings generated for this dataset.</p>"

    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SentinelForge Report</title>
  <style>
    :root {{
      color-scheme: light;
      --bg: #f6f7f9;
      --panel: #ffffff;
      --ink: #1e252b;
      --muted: #62707d;
      --line: #d9e0e7;
      --high: #b42318;
      --medium: #a15c07;
      --low: #266c46;
      --accent: #2457a6;
    }}
    body {{
      margin: 0;
      background: var(--bg);
      color: var(--ink);
      font-family: Inter, Segoe UI, Arial, sans-serif;
      line-height: 1.45;
    }}
    header {{
      background: #18212a;
      color: #fff;
      padding: 28px 40px;
    }}
    main {{
      max-width: 1180px;
      margin: 0 auto;
      padding: 28px 24px 48px;
    }}
    h1, h2, h3, p {{
      margin-top: 0;
    }}
    .meta {{
      color: #c8d2dc;
      margin-bottom: 0;
    }}
    .stats {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 12px;
      margin-bottom: 24px;
    }}
    .stat, .finding {{
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 16px;
    }}
    .stat strong {{
      display: block;
      font-size: 28px;
    }}
    .finding {{
      margin-bottom: 14px;
    }}
    .finding h3 {{
      display: flex;
      justify-content: space-between;
      gap: 16px;
      margin-bottom: 8px;
    }}
    .badge {{
      border-radius: 999px;
      color: #fff;
      font-size: 12px;
      padding: 4px 9px;
      text-transform: uppercase;
      white-space: nowrap;
    }}
    .high {{ background: var(--high); }}
    .medium {{ background: var(--medium); }}
    .low, .info {{ background: var(--low); }}
    .critical {{ background: #7f1d1d; }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
      gap: 12px;
      margin: 12px 0;
    }}
    .box {{
      border-left: 3px solid var(--accent);
      background: #f9fbfd;
      padding: 10px 12px;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      margin-top: 10px;
      font-size: 14px;
    }}
    th, td {{
      border-bottom: 1px solid var(--line);
      padding: 8px;
      text-align: left;
      vertical-align: top;
    }}
    th {{
      color: var(--muted);
      font-weight: 600;
    }}
    code {{
      background: #edf1f5;
      border-radius: 5px;
      padding: 2px 5px;
    }}
    .empty {{
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 8px;
      padding: 18px;
    }}
  </style>
</head>
<body>
  <header>
    <h1>SentinelForge SOC Report</h1>
    <p class="meta">Generated {generated_at} from {len(events)} events spanning {escape(first_seen)} to {escape(last_seen)}.</p>
  </header>
  <main>
    <section class="stats">
      <div class="stat"><strong>{summary["total"]}</strong>Total Findings</div>
      <div class="stat"><strong>{summary["critical"]}</strong>Critical</div>
      <div class="stat"><strong>{summary["high"]}</strong>High</div>
      <div class="stat"><strong>{summary["medium"]}</strong>Medium</div>
      <div class="stat"><strong>{summary["low"]}</strong>Low</div>
    </section>
    <section>
      <h2>Findings</h2>
      {finding_cards}
    </section>
  </main>
</body>
</html>"""


def _render_finding(finding: Finding) -> str:
    entities = "".join(
        f"<tr><th>{escape(key)}</th><td><code>{escape(value)}</code></td></tr>"
        for key, value in finding.entities.items()
        if value
    )
    evidence = "".join(
        "<tr>"
        f"<td>{escape(item.timestamp.isoformat())}</td>"
        f"<td>{escape(item.summary)}</td>"
        f"<td><code>{escape(str(item.fields))}</code></td>"
        "</tr>"
        for item in finding.evidence
    )
    mitre = ", ".join(f"<code>{escape(item)}</code>" for item in finding.mitre)
    return f"""
<article class="finding">
  <h3>
    <span>{escape(finding.title)}</span>
    <span class="badge {escape(finding.severity)}">{escape(finding.severity)}</span>
  </h3>
  <p>{escape(finding.description)}</p>
  <div class="grid">
    <div class="box"><strong>Rule</strong><br>{escape(finding.rule_id)}</div>
    <div class="box"><strong>Risk Score</strong><br>{finding.risk_score}/100</div>
    <div class="box"><strong>Confidence</strong><br>{finding.confidence}%</div>
    <div class="box"><strong>MITRE</strong><br>{mitre}</div>
  </div>
  <p><strong>Recommendation:</strong> {escape(finding.recommendation)}</p>
  <table>
    <thead><tr><th>Entity</th><th>Value</th></tr></thead>
    <tbody>{entities}</tbody>
  </table>
  <table>
    <thead><tr><th>Time</th><th>Evidence</th><th>Fields</th></tr></thead>
    <tbody>{evidence}</tbody>
  </table>
</article>"""
