import datetime
import logging
import os
from typing import Dict, Optional
from apkscan.models import ScanResult, Severity

logger = logging.getLogger(__name__)


class HtmlReporter:
    """Generates a standalone interactive HTML analysis report with inline styles."""

    def __init__(self, output_path: Optional[str] = None):
        self.output_path = output_path

    def render(self, result: ScanResult):
        """Generates the HTML report and writes it to the output path or stdout."""
        html_content = self._generate_html(result)

        output_path = self.output_path or self._get_default_output_path(result)

        if output_path:
            try:
                with open(output_path, "w", encoding="utf-8") as f:
                    f.write(html_content)
                logger.info("Report successfully saved to %s", output_path)
            except Exception:
                logger.exception("Failed to write HTML report to %s", output_path)
        else:
            print(html_content)

    def _generate_html(self, result: ScanResult) -> str:
        findings_html = self._get_findings_html(result)
        summary = self._get_summary_counts(result)
        now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>APK Security Report - {result.package_name}</title>
    <style>
        body {{ font-family: system-ui, -apple-system, sans-serif; line-height: 1.5; color: #1f2937; background: #f9fafb; margin: 0; padding: 2rem; }}
        .container {{ max-width: 1100px; margin: 0 auto; }}
        .header {{ display: flex; justify-content: space-between; align-items: flex-end; margin-bottom: 2rem; }}
        .card {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 0.75rem; padding: 1.5rem; margin-bottom: 1.5rem; box-shadow: 0 1px 2px rgba(0,0,0,0.05); }}
        .summary-grid {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 1rem; margin-bottom: 2rem; }}
        .summary-card {{ background: #fff; border: 1px solid #e5e7eb; border-radius: 0.75rem; padding: 1.25rem; text-align: center; }}
        .summary-card p:first-child {{ font-size: 0.75rem; font-weight: 700; text-transform: uppercase; color: #6b7280; margin: 0 0 0.5rem; }}
        .summary-card p:last-child {{ font-size: 1.875rem; font-weight: 700; margin: 0; }}
        .finding {{ border-left-width: 6px; border-left-style: solid; }}
        .critical {{ border-left-color: #ef4444; }}
        .high {{ border-left-color: #f97316; }}
        .medium {{ border-left-color: #facc15; }}
        .low {{ border-left-color: #3b82f6; }}
        .info {{ border-left-color: #6b7280; }}
        .badge {{ display: inline-block; padding: 0.25rem 0.75rem; border-radius: 9999px; font-size: 0.75rem; font-weight: 700; text-transform: uppercase; }}
        .badge-critical {{ background: #fee2e2; color: #991b1b; }}
        .badge-high {{ background: #ffedd5; color: #9a3412; }}
        .badge-medium {{ background: #fef9c3; color: #854d0e; }}
        .badge-low {{ background: #dbeafe; color: #1e40af; }}
        .badge-info {{ background: #f3f4f6; color: #374151; }}
        .evidence-chain {{ background: #f8f9fa; border: 1px solid #e5e7eb; border-radius: 0.5rem; padding: 1rem; font-family: monospace; font-size: 0.875rem; list-style: none; }}
        .remediation {{ background: #eff6ff; border: 1px solid #dbeafe; border-radius: 0.5rem; padding: 1rem; font-weight: 500; }}
    </style>
</head>
<body>
    <div class="container">
        <header class="header">
            <div>
                <h1 style="font-size: 2.25rem; font-weight: 700; margin: 0 0 0.5rem;">APK Security Analysis</h1>
                <p style="color: #4b5563; margin: 0;">Package: <strong>{result.package_name}</strong></p>
            </div>
            <div style="text-align: right; font-size: 0.875rem; color: #6b7280;">
                <p style="margin: 0;">Scan Duration: {result.scan_duration_seconds:.2f}s</p>
                <p style="margin: 0;">Generated: {now}</p>
            </div>
        </header>

        <section class="summary-grid">
            <div class="summary-card"><p>Critical</p><p style="color: #b91c1c;">{summary.get(Severity.CRITICAL, 0)}</p></div>
            <div class="summary-card"><p>High</p><p style="color: #c2410c;">{summary.get(Severity.HIGH, 0)}</p></div>
            <div class="summary-card"><p>Medium</p><p style="color: #a16207;">{summary.get(Severity.MEDIUM, 0)}</p></div>
            <div class="summary-card"><p>Low</p><p style="color: #1d4ed8;">{summary.get(Severity.LOW, 0)}</p></div>
            <div class="summary-card"><p>Info</p><p style="color: #374151;">{summary.get(Severity.INFO, 0)}</p></div>
        </section>

        <section class="card">
            <h2 style="font-size: 1.25rem; font-weight: 700; margin: 0 0 1rem;">Application Metadata</h2>
            <div style="display: grid; grid-template-columns: repeat(4, 1fr); gap: 1.5rem;">
                <div><label style="font-size: 0.75rem; font-weight: 700; color: #9ca3af; text-transform: uppercase;">Version</p><p style="font-weight: 600; margin: 0.25rem 0;">{result.version_name} ({result.version_code})</p></div>
                <div><label style="font-size: 0.75rem; font-weight: 700; color: #9ca3af; text-transform: uppercase;">Min SDK</p><p style="font-weight: 600; margin: 0.25rem 0;">{result.min_sdk}</p></div>
                <div><label style="font-size: 0.75rem; font-weight: 700; color: #9ca3af; text-transform: uppercase;">Target SDK</p><p style="font-weight: 600; margin: 0.25rem 0;">{result.target_sdk}</p></div>
                <div><label style="font-size: 0.75rem; font-weight: 700; color: #9ca3af; text-transform: uppercase;">Rules Run</p><p style="font-weight: 600; margin: 0.25rem 0;">{result.rules_executed}</p></div>
            </div>
        </section>

        <h2 style="font-size: 1.5rem; font-weight: 700; margin: 2rem 0 1rem;">Security Findings</h2>
        {findings_html}

        <footer style="margin-top: 5rem; padding: 2rem 0; border-top: 1px solid #e5e7eb; text-align: center; color: #9ca3af; font-size: 0.875rem;">
            Generated by apkscan v{result.apkscan_version} — Evidence-Based Static Analysis
        </footer>
    </div>
</body>
</html>"""

    def _get_findings_html(self, result: ScanResult) -> str:
        if not result.findings:
            return """<div style="background: #f0fdf4; border: 1px solid #dcfce7; color: #166534; padding: 2rem; border-radius: 0.75rem; text-align: center; font-weight: 500;">No vulnerabilities detected.</div>"""

        html_parts = []
        for f in result.findings:
            evidence_html = "".join([f"""<li style="margin-bottom: 0.75rem;">
                <div style="display: flex; align-items: center; margin-bottom: 0.25rem;">
                    <span style="background: #f3f4f6; color: #6b7280; font-size: 0.75rem; font-weight: 700; text-transform: uppercase; padding: 0.125rem 0.5rem; border-radius: 0.25rem; margin-right: 0.5rem;">{node.node_type}</span>
                    <span style="font-size: 0.875rem; color: #374151; word-break: break-all;">{node.location}</span>
                </div>
                <div style="font-size: 0.875rem; color: #6b7280; margin-left: 4rem; font-style: italic;">→ {node.detail}</div>
            </li>""" for node in f.evidence])
            
            html_parts.append(f"""
                <div class="card finding {f.severity.lower()}">
                    <div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 1rem;">
                        <h3 style="font-size: 1.25rem; font-weight: 700; margin: 0;">{f.title}</h3>
                        <span class="badge badge-{f.severity.lower()}">{f.severity.upper()}</span>
                    </div>
                    <p style="color: #4b5563; margin-bottom: 1.5rem;">{f.description}</p>
                    
                    <h4 style="font-size: 0.75rem; font-weight: 700; color: #9ca3af; text-transform: uppercase; margin-bottom: 0.75rem;">Evidence Chain</h4>
                    <ul class="evidence-chain">{evidence_html}</ul>

                    <div style="margin-top: 1.5rem; display: grid; grid-template-columns: 2fr 1fr; gap: 2rem;">
                        <div class="remediation">
                            <p style="font-size: 0.75rem; font-weight: 700; color: #1d4ed8; text-transform: uppercase; margin: 0 0 0.25rem;">Remediation</p>
                            {f.remediation}
                        </div>
                        <div style="display: flex; gap: 1.5rem;">
                            {f'<div><label style="font-size: 0.75rem; font-weight: 700; color: #9ca3af; text-transform: uppercase;">CWE</label><p style="font-size: 0.875rem; color: #2563eb; font-weight: 600; margin: 0.25rem 0;">{f.cwe_id}</p></div>' if f.cwe_id else ''}
                            {f'<div><label style="font-size: 0.75rem; font-weight: 700; color: #9ca3af; text-transform: uppercase;">MASVS</label><p style="font-size: 0.875rem; color: #2563eb; font-weight: 600; margin: 0.25rem 0;">{f.masvs_id}</p></div>' if f.masvs_id else ''}
                        </div>
                    </div>
                </div>
            """)
        return "".join(html_parts)

    def _get_summary_counts(self, result: ScanResult) -> Dict[Severity, int]:
        counts = {sev: 0 for sev in Severity}
        for finding in result.findings:
            counts[finding.severity] += 1
        return counts

    def _get_default_output_path(self, result: ScanResult) -> str:
        """Return auto-generated output path for HTML report"""
        apk_root, _ = os.path.splitext(result.apk_path)
        return apk_root + ".html"
