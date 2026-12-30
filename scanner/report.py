import html
import json

from .models import SEVERITY_ORDER

SEVERITY_COLORS = {
    "Critical": "#dc2626",
    "High": "#ea580c",
    "Medium": "#d97706",
    "Low": "#2563eb",
    "Info": "#64748b",
}


def result_payload(result):
    return result.to_dict()


def to_json(result):
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def _escape(value):
    return html.escape(str(value or ""), quote=True)


def _severity_badge(severity):
    color = SEVERITY_COLORS.get(severity, "#64748b")
    return (
        f'<span class="badge" style="background:{color};color:#ffffff">{_escape(severity)}</span>'
    )


def _finding_block(finding):
    color = SEVERITY_COLORS.get(finding.severity, "#64748b")
    return f"""
    <article class="finding" style="border-left-color:{color}">
      <header class="finding-head">
        {_severity_badge(finding.severity)}
        <span class="tag">{_escape(finding.check)}</span>
        <span class="confidence">{_escape(finding.confidence)} confidence</span>
      </header>
      <h3>{_escape(finding.title)}</h3>
      <dl class="meta">
        <dt>Request</dt><dd><code>{_escape(finding.method)} {_escape(finding.url)}</code></dd>
        <dt>Parameter</dt><dd><code>{_escape(finding.parameter)}</code></dd>
      </dl>
      <p class="body">{_escape(finding.description)}</p>
      <div class="evidence">
        <div>
          <h4>Payload</h4>
          <pre>{_escape(finding.payload) or "n/a"}</pre>
        </div>
        <div>
          <h4>Evidence</h4>
          <pre>{_escape(finding.evidence)}</pre>
        </div>
      </div>
      <h4>Remediation</h4>
      <p class="body">{_escape(finding.remediation)}</p>
    </article>
    """


def _chart(counts):
    top = max(counts.values()) if counts else 0
    rows = []
    for name in SEVERITY_ORDER:
        count = counts.get(name, 0)
        width = round(count / top * 100, 1) if top else 0
        color = SEVERITY_COLORS.get(name, "#64748b")
        rows.append(
            f'<div class="chart-row"><span class="chart-label">{_escape(name)}</span>'
            f'<span class="chart-track"><span class="chart-fill" style="width:{width}%;background:{color}"></span></span>'
            f'<span class="chart-count">{count}</span></div>'
        )
    return "".join(rows)


def render_html(result):
    counts = result.counts()
    findings = result.sorted_findings()
    body = "".join(_finding_block(item) for item in findings) or (
        '<article class="finding empty"><strong>No confirmed findings.</strong>'
        "<p>None of the selected checks produced a confirmed vulnerability on the crawled surface.</p></article>"
    )
    passive = result.passive
    total = len(findings)
    coverage_rows = "".join(
        f'<tr><td>{_escape(name)}</td><td class="num">{values.get("checks", 0)}</td>'
        f'<td class="num">{values.get("payloads", 0)}</td><td class="num">{values.get("findings", 0)}</td></tr>'
        for name, values in (result.stats or {}).items()
    )
    coverage = (
        '<table class="table"><thead><tr><th>Class</th><th class="num">Checks</th>'
        '<th class="num">Payloads</th><th class="num">Findings</th></tr></thead><tbody>'
        + coverage_rows
        + "</tbody></table>"
    )
    high_plus = counts.get("Critical", 0) + counts.get("High", 0)
    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Scan report - {_escape(result.target)}</title>
<style>
  :root {{ color-scheme: light; }}
  * {{ box-sizing: border-box; }}
  body {{ margin:0; padding:36px 24px 48px; background:#f5f7fa; color:#101828;
         font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
         font-size:14px; line-height:1.55; }}
  .wrap {{ max-width:1080px; margin:0 auto; }}
  .brand {{ display:flex; align-items:center; gap:10px; padding-bottom:18px; border-bottom:1px solid #e2e8f0; }}
  .mark {{ width:30px; height:30px; border-radius:8px; display:grid; place-items:center;
          background:linear-gradient(140deg,#14b8a6,#0f766e); color:#ffffff; font-weight:700; font-size:13px;
          box-shadow:0 1px 2px rgba(16,24,40,.08); }}
  .brand strong {{ font-size:14px; display:block; }}
  .brand small {{ color:#5f6b7d; font-size:11.5px; }}
  h1 {{ font-size:22px; margin:22px 0 4px; letter-spacing:-0.01em; }}
  h2 {{ font-size:15px; margin:30px 0 12px; }}
  h4 {{ margin:14px 0 5px; font-size:10.5px; color:#8a95a5; letter-spacing:.09em; text-transform:uppercase; }}
  .muted {{ color:#5f6b7d; font-size:12.5px; margin:0; }}
  .target {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; color:#344054; font-size:13px; word-break:break-all; }}
  .kpis {{ display:grid; grid-template-columns:repeat(5,minmax(0,1fr)); gap:12px; margin:22px 0; }}
  .kpi {{ background:#ffffff; border:1px solid #e2e8f0; border-radius:11px; padding:14px 16px;
         box-shadow:0 1px 2px rgba(16,24,40,.05), 0 1px 3px rgba(16,24,40,.06); }}
  .kpi span {{ display:block; color:#5f6b7d; font-size:10.5px; text-transform:uppercase; letter-spacing:.09em; }}
  .kpi strong {{ display:block; margin-top:6px; font-size:21px; }}
  .kpi.accent strong {{ color:#0f766e; }}
  .chart {{ background:#ffffff; border:1px solid #e2e8f0; border-radius:11px; padding:16px 18px; margin-bottom:22px;
           box-shadow:0 1px 2px rgba(16,24,40,.05), 0 1px 3px rgba(16,24,40,.06); }}
  .chart-row {{ display:grid; grid-template-columns:78px 1fr 42px; gap:10px; align-items:center; margin-bottom:8px; }}
  .chart-row:last-child {{ margin-bottom:0; }}
  .chart-label {{ font-size:11px; color:#5f6b7d; text-transform:uppercase; letter-spacing:.06em; }}
  .chart-track {{ height:8px; border-radius:999px; background:#eef2f7; overflow:hidden; display:block; }}
  .chart-fill {{ height:100%; border-radius:999px; display:block; min-width:2px; }}
  .chart-count {{ text-align:right; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12.5px; color:#344054; }}
  .finding {{ background:#ffffff; border:1px solid #e2e8f0; border-left:3px solid #64748b;
             border-radius:11px; padding:16px 18px; margin-bottom:12px;
             box-shadow:0 1px 2px rgba(16,24,40,.05), 0 1px 3px rgba(16,24,40,.06); }}
  .finding-head {{ display:flex; align-items:center; gap:8px; flex-wrap:wrap; margin-bottom:6px; }}
  .finding h3 {{ margin:0 0 10px; font-size:14.5px; font-weight:600; }}
  .badge {{ font-size:10.5px; font-weight:650; letter-spacing:.06em; text-transform:uppercase;
           padding:3px 8px; border-radius:5px; color:#ffffff; }}
  .tag {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11px; color:#475467;
         border:1px solid #e2e8f0; border-radius:5px; padding:2px 7px; background:#fbfcfe; }}
  .confidence {{ color:#8a95a5; font-size:11.5px; margin-left:auto; }}
  .meta {{ display:grid; grid-template-columns:84px 1fr; gap:4px 10px; margin:0 0 12px; font-size:12px; }}
  .meta dt {{ color:#8a95a5; }}
  .meta dd {{ margin:0; word-break:break-all; }}
  code, pre {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:11.5px; }}
  code {{ color:#344054; }}
  pre {{ margin:0; padding:10px 12px; background:#f8fafc; border:1px solid #edf1f6; border-radius:8px;
        color:#344054; white-space:pre-wrap; word-break:break-word; }}
  .body {{ margin:0 0 12px; color:#475467; font-size:12.5px; }}
  .evidence {{ display:grid; grid-template-columns:1fr 1fr; gap:12px; margin-bottom:12px; }}
  .empty {{ color:#5f6b7d; }}
  .empty strong {{ color:#101828; display:block; margin-bottom:4px; }}
  .table {{ width:100%; border-collapse:collapse; font-size:12.5px; background:#ffffff;
           border:1px solid #e2e8f0; border-radius:11px; overflow:hidden;
           box-shadow:0 1px 2px rgba(16,24,40,.05), 0 1px 3px rgba(16,24,40,.06); }}
  .table th {{ text-align:left; color:#8a95a5; font-size:10.5px; text-transform:uppercase; letter-spacing:.07em;
              padding:9px 12px; border-bottom:1px solid #e2e8f0; font-weight:600; }}
  .table td {{ padding:9px 12px; border-bottom:1px solid #edf1f6; }}
  .table tr:last-child td {{ border-bottom:0; }}
  .table td.num, .table th.num {{ text-align:right; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }}
  .facts {{ display:grid; grid-template-columns:1fr 1fr; gap:12px 24px; background:#ffffff;
           border:1px solid #e2e8f0; border-radius:11px; padding:16px 18px; margin:0;
           box-shadow:0 1px 2px rgba(16,24,40,.05), 0 1px 3px rgba(16,24,40,.06); }}
  .facts div {{ border-bottom:1px solid #edf1f6; padding-bottom:8px; }}
  .facts dt {{ color:#8a95a5; font-size:10.5px; text-transform:uppercase; letter-spacing:.07em; }}
  .facts dd {{ margin:2px 0 0; font-size:12.5px; }}
  footer {{ margin-top:34px; padding-top:16px; border-top:1px solid #e2e8f0; color:#8a95a5; font-size:11.5px; }}
  footer strong {{ color:#2b3648; font-weight:600; }}
  footer a {{ color:#0f766e; text-decoration:none; }}
  @media (max-width:760px) {{
    .kpis {{ grid-template-columns:repeat(2,minmax(0,1fr)); }}
    .evidence, .facts {{ grid-template-columns:1fr; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <div class="brand">
    <span class="mark">WVS</span>
    <span>
      <strong>Web Vulnerability Scanner</strong>
      <small>Confirmed findings report &middot; SQLi &middot; XSS &middot; CSRF &middot; Open redirect</small>
    </span>
  </div>

  <h1>Scan report</h1>
  <p class="muted">Target</p>
  <p class="target">{_escape(result.final_url or result.target)}</p>

  <div class="kpis">
    <div class="kpi accent"><span>Findings</span><strong>{total}</strong></div>
    <div class="kpi"><span>Critical + high</span><strong>{high_plus}</strong></div>
    <div class="kpi"><span>Pages crawled</span><strong>{result.pages_crawled}</strong></div>
    <div class="kpi"><span>Points tested</span><strong>{result.points_tested}</strong></div>
    <div class="kpi"><span>Duration</span><strong>{round(result.duration_seconds, 1)}s</strong></div>
  </div>

  <h2>Distribution by severity</h2>
  <div class="chart">{_chart(counts)}</div>

  <h2>Coverage by class</h2>
  {coverage}

  <h2>Findings</h2>
  {body}

  <h2>Scan facts</h2>
  <dl class="facts">
    <div><dt>Started</dt><dd>{_escape(result.started_at)}</dd></div>
    <div><dt>Checks run</dt><dd>{_escape(", ".join(result.checks_run)) or "none"}</dd></div>
    <div><dt>Forms found</dt><dd>{result.forms_found}</dd></div>
    <div><dt>Crawl depth</dt><dd>{_escape(result.options.get("depth", ""))} &middot; up to {_escape(result.options.get("max_pages", ""))} pages</dd></div>
    <div><dt>Server</dt><dd>{_escape(passive.server) or "not disclosed"}</dd></div>
    <div><dt>Powered by</dt><dd>{_escape(passive.powered_by) or "not disclosed"}</dd></div>
    <div><dt>Technologies</dt><dd>{_escape(", ".join(passive.technologies)) or "none detected"}</dd></div>
    <div><dt>Missing headers</dt><dd>{_escape(", ".join(passive.missing_headers)) or "none"}</dd></div>
  </dl>

  <footer>
    <strong>Mohamed Abu Al-Saud Izzat</strong> &middot; Telegram
    <a href="https://t.me/A_Y_TR">@A_Y_TR</a><br>
    &copy; 2026 Mohamed Abu Al-Saud Izzat. All rights reserved.<br>
    Generated by Web Vulnerability Scanner. Use only against systems you own or are authorized to test.
  </footer>
</div>
</body>
</html>
"""
