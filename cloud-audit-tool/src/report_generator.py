"""
Report Generator
Produces JSON and HTML audit reports from findings.
"""

import json
import os
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ea580c",
    "MEDIUM": "#ca8a04",
    "LOW": "#16a34a",
}


class ReportGenerator:
    def __init__(self, findings, output_dir="reports", timestamp=None):
        self.findings = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.get("severity", "LOW"), 99))
        self.output_dir = output_dir
        self.timestamp = timestamp or datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        os.makedirs(output_dir, exist_ok=True)

    def to_json(self):
        path = os.path.join(self.output_dir, f"audit_report_{self.timestamp}.json")
        report = {
            "generated_at": datetime.utcnow().isoformat() + "Z",
            "summary": self._summary(),
            "findings": self.findings,
        }
        with open(path, "w") as f:
            json.dump(report, f, indent=2, default=str)
        return path

    def to_html(self):
        path = os.path.join(self.output_dir, f"audit_report_{self.timestamp}.html")
        with open(path, "w") as f:
            f.write(self._render_html())
        return path

    def _summary(self):
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for f in self.findings:
            sev = f.get("severity", "LOW")
            counts[sev] = counts.get(sev, 0) + 1
        return {"total": len(self.findings), **counts}

    def _render_html(self):
        summary = self._summary()
        rows = ""
        for f in self.findings:
            sev = f.get("severity", "LOW")
            color = SEVERITY_COLORS.get(sev, "#6b7280")
            rows += f"""
            <tr>
                <td><span class="badge" style="background:{color}">{sev}</span></td>
                <td>{f.get('source', '')}</td>
                <td>{f.get('check', '')}</td>
                <td><strong>{f.get('title', '')}</strong><br><small>{f.get('description', '')}</small></td>
                <td><code>{f.get('resource', '')}</code></td>
                <td>{f.get('recommendation', '')}</td>
            </tr>"""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Cloud Security Audit Report</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; }}
  header {{ background: #1e293b; border-bottom: 1px solid #334155; padding: 24px 40px; display: flex; justify-content: space-between; align-items: center; }}
  header h1 {{ font-size: 1.5rem; font-weight: 700; color: #f8fafc; }}
  header .meta {{ font-size: 0.8rem; color: #94a3b8; }}
  .container {{ padding: 32px 40px; }}
  .summary {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 16px; margin-bottom: 32px; }}
  .card {{ background: #1e293b; border: 1px solid #334155; border-radius: 10px; padding: 20px; text-align: center; }}
  .card .num {{ font-size: 2.2rem; font-weight: 800; }}
  .card .label {{ font-size: 0.75rem; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.05em; margin-top: 4px; }}
  table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 10px; overflow: hidden; border: 1px solid #334155; font-size: 0.85rem; }}
  th {{ background: #0f172a; padding: 12px 16px; text-align: left; color: #94a3b8; font-weight: 600; text-transform: uppercase; font-size: 0.7rem; letter-spacing: 0.05em; }}
  td {{ padding: 14px 16px; border-top: 1px solid #334155; vertical-align: top; }}
  tr:hover td {{ background: #263352; }}
  .badge {{ display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 0.7rem; font-weight: 700; color: white; }}
  code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; font-size: 0.75rem; color: #7dd3fc; word-break: break-all; }}
  small {{ color: #94a3b8; line-height: 1.5; display: block; margin-top: 4px; }}
  h2 {{ font-size: 1rem; color: #f8fafc; margin-bottom: 16px; font-weight: 600; }}
</style>
</head>
<body>
<header>
  <div>
    <h1>🛡️ Cloud Security Audit Report</h1>
    <div class="meta">Generated: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')} UTC</div>
  </div>
</header>
<div class="container">
  <div class="summary">
    <div class="card"><div class="num">{summary['total']}</div><div class="label">Total Findings</div></div>
    <div class="card"><div class="num" style="color:#dc2626">{summary['CRITICAL']}</div><div class="label">Critical</div></div>
    <div class="card"><div class="num" style="color:#ea580c">{summary['HIGH']}</div><div class="label">High</div></div>
    <div class="card"><div class="num" style="color:#ca8a04">{summary['MEDIUM']}</div><div class="label">Medium</div></div>
    <div class="card"><div class="num" style="color:#16a34a">{summary['LOW']}</div><div class="label">Low</div></div>
  </div>
  <h2>Findings</h2>
  <table>
    <thead>
      <tr>
        <th>Severity</th><th>Source</th><th>Check</th><th>Title / Description</th><th>Resource</th><th>Recommendation</th>
      </tr>
    </thead>
    <tbody>{rows if rows else '<tr><td colspan="6" style="text-align:center;color:#16a34a;padding:32px">✅ No findings — all checks passed!</td></tr>'}</tbody>
  </table>
</div>
</body>
</html>"""
