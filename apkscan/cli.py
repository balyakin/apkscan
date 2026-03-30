import typer
import time
import logging
import os
from typing import List, Optional
from rich.console import Console
from rich.logging import RichHandler
from rich.table import Table

from apkscan.config import ScanConfig
from apkscan.models import Severity, ScanResult
from apkscan.core.apk_context import ApkContext
from apkscan.rules.engine import RuleEngine
from apkscan.reporters import get_reporter
from apkscan.rules import discover_rules
from apkscan.analysis.reachability import ReachabilityAnalyzer

logging.basicConfig(
    level="INFO",
    format="%(message)s",
    datefmt="[%X]",
    handlers=[RichHandler(rich_tracebacks=True)]
)
logger = logging.getLogger("apkscan")

app = typer.Typer(
    name="apkscan",
    help="Evidence-based Android APK static analyzer",
    no_args_is_help=True,
)

console = Console()

VERSION = "0.1.0"


@app.command()
def scan(
    apk_path: str = typer.Argument(..., help="Path to APK file"),
    format: str = typer.Option(
        "console",
        "--format", "-f",
        help="Output format: console, json, sarif, html",
    ),
    output: Optional[str] = typer.Option(
        None,
        "--output", "-o",
        help="Output file path (default: stdout for console/json)",
    ),
    severity: Severity = typer.Option(
        Severity.INFO,
        "--severity", "-s",
        help="Minimum severity threshold: critical, high, medium, low, info",
    ),
    disable_rule: List[str] = typer.Option(
        [],
        "--disable-rule",
        help="Rule IDs to skip (repeatable)",
    ),
    jadx_path: str = typer.Option(
        "jadx",
        "--jadx-path",
        help="Path to jadx binary",
    ),
    enable_jadx: bool = typer.Option(
        False,
        "--enable-jadx",
        help="Enable jadx decompilation for enriched analysis",
    ),
) -> None:
    """Scan an APK file for security vulnerabilities"""
    start_time = time.time()
    
    config = ScanConfig(
        jadx_path=jadx_path,
        enable_jadx=enable_jadx,
        severity_threshold=severity,
        disabled_rules=disable_rule,
        output_format=format,
        output_path=output
    )
    
    if not os.path.exists(apk_path):
        console.print(f"[red]Error:[/red] File not found: {apk_path}")
        raise typer.Exit(code=2)

    # Basic APK validation
    if not apk_path.lower().endswith(".apk"):
        console.print(f"[red]Error:[/red] File is not an APK: {apk_path}")
        raise typer.Exit(code=2)

    try:
        ctx = ApkContext(apk_path, config)
        
        # Verify it's a valid APK by attempting to access a property
        try:
            _ = ctx.package_name
        except Exception as e:
            console.print(f"[red]Error:[/red] Failed to parse APK: {e}")
            raise typer.Exit(code=2)

        engine = RuleEngine(ctx)
        findings = engine.run()
        
        analyzer = ReachabilityAnalyzer(ctx)
        findings = analyzer.enrich(findings)
        
        duration = time.time() - start_time
        
        result = ScanResult(
            apk_path=apk_path,
            package_name=ctx.package_name,
            version_name=ctx.version_name,
            version_code=ctx.version_code,
            min_sdk=ctx.min_sdk,
            target_sdk=ctx.target_sdk,
            findings=findings,
            scan_duration_seconds=duration,
            rules_executed=len(engine.rules),
            apkscan_version=VERSION
        )
        
        reporter = get_reporter(format, output_path=output)
        reporter.render(result)
        
        # Exit with code 1 if any findings meet or exceed the user-configured severity threshold
        if any(f.severity.priority >= config.severity_threshold.priority for f in findings):
            raise typer.Exit(code=1)
            
    except typer.Exit:
        raise
    except Exception:
        logger.exception("Scan failed")
        raise typer.Exit(code=2)


@app.command()
def rules() -> None:
    """List all available analysis rules"""
    rule_classes = discover_rules()
    
    table = Table(title="Available Analysis Rules")
    table.add_column("Rule ID", style="cyan")
    table.add_column("Severity", style="magenta")
    table.add_column("Title")
    
    for rule_cls in rule_classes:
        rule = rule_cls()
        table.add_row(rule.rule_id, rule.severity.value, rule.title)
    
    console.print(table)


@app.command()
def version() -> None:
    """Display the application version"""
    console.print(f"apkscan version {VERSION}")


if __name__ == "__main__":
    app()
