from typing import Dict
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.text import Text
from rich.tree import Tree
from rich.columns import Columns

from apkscan.models import ScanResult, Severity, Confidence

class ConsoleReporter:
    """Provides high-fidelity terminal output for APK analysis results."""

    def __init__(self):
        self.console = Console()

    def render(self, result: ScanResult):
        """Renders the comprehensive scan result to the console."""
        self._render_header(result)
        self._render_summary_stats(result)
        
        if not result.findings:
            self.console.print("\n[bold green]PASSED:[/bold green] No security vulnerabilities detected.")
            return

        # Sort findings by severity
        severity_order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFO: 4,
        }
        sorted_findings = sorted(
            result.findings, 
            key=lambda f: severity_order.get(f.severity, 99)
        )

        for finding in sorted_findings:
            self._render_finding(finding)

        self.console.print("\n[dim]Scan completed. Use --format html for a detailed interactive report.[/dim]")

    def _render_header(self, result: ScanResult):
        """Renders the application metadata header."""
        header = Table.grid(expand=True)
        header.add_column(style="cyan")
        header.add_column(justify="right", style="dim")
        
        header.add_row(
            f"[bold cyan]APKSCAN v{result.apkscan_version}[/bold cyan] — Evidence-Based Static Analysis",
            f"Duration: {result.scan_duration_seconds:.2f}s"
        )
        
        self.console.print(header)
        self.console.print("[dim]" + "━" * self.console.width + "[/dim]")
        
        meta_table = Table.grid(padding=(0, 2))
        meta_table.add_column(style="bold gray70")
        meta_table.add_column()
        
        meta_table.add_row("Package", f"[white]{result.package_name}[/white]")
        meta_table.add_row("Version", f"{result.version_name} ({result.version_code})")
        meta_table.add_row("SDK", f"Min: {result.min_sdk} | Target: {result.target_sdk}")
        
        self.console.print(meta_table)
        self.console.print()

    def _render_summary_stats(self, result: ScanResult):
        """Renders a quick summary table of findings."""
        counts = self._get_summary_counts(result)
        
        severity_colors = {
            Severity.CRITICAL: "bold red",
            Severity.HIGH: "red",
            Severity.MEDIUM: "yellow",
            Severity.LOW: "blue",
            Severity.INFO: "dim",
        }
        
        panels = []
        for sev in Severity:
            count = counts.get(sev, 0)
            color = severity_colors.get(sev, "white")
            panels.append(
                Panel(
                    Text(f"{count}", style=f"bold {color}", justify="center"),
                    title=f"[xs]{sev.value.upper()}[/xs]",
                    border_style=color,
                    width=15
                )
            )
            
        self.console.print(Columns(panels))

    def _render_finding(self, finding):
        """Renders an individual security finding with its evidence tree."""
        severity_styles = {
            Severity.CRITICAL: "bold red",
            Severity.HIGH: "red",
            Severity.MEDIUM: "yellow",
            Severity.LOW: "blue",
            Severity.INFO: "gray70",
        }
        
        style = severity_styles.get(finding.severity, "white")
        
        # Build the title line
        title = Text()
        title.append(f" {finding.severity.upper()} ", style=f"reverse {style}")
        title.append(f" {finding.rule_id}", style=f"bold {style}")
        title.append(f" — {finding.title}", style="white")
        
        self.console.print(f"\n{title}")
        self.console.print(f"  [dim]{finding.description}[/dim]")
        
        # Visualize the Evidence Chain using a Tree
        tree = Tree(
            f"[bold]Evidence Chain[/bold] ([italic]{finding.confidence.value}[/italic])",
            guide_style="dim"
        )
        
        for i, node in enumerate(finding.evidence):
            node_text = Text()
            node_text.append(f"{node.node_type}://", style="cyan")
            node_text.append(node.location, style="white")
            
            branch = tree.add(node_text)
            if node.detail:
                branch.add(f"[dim italic]→ {node.detail}[/dim italic]")
        
        self.console.print(tree)
        
        # Remediation
        self.console.print(f"  [bold cyan]Remediation:[/bold cyan] {finding.remediation}")
        
        # Metadata
        meta = []
        if finding.cwe_id: meta.append(f"CWE: [blue]{finding.cwe_id}[/blue]")
        if finding.masvs_id: meta.append(f"MASVS: [blue]{finding.masvs_id}[/blue]")
        if meta:
            self.console.print(f"  {' | '.join(meta)}")

    def _get_summary_counts(self, result: ScanResult) -> Dict[Severity, int]:
        """Returns the summary counts of findings per severity."""
        counts = {sev: 0 for sev in Severity}
        for finding in result.findings:
            counts[finding.severity] += 1
        return counts
