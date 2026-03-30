from typing import List, Optional
from pydantic import BaseModel
from apkscan.models import Severity


class ScanConfig(BaseModel):
    """Configuration settings for the APK analysis scan."""
    jadx_path: str = "jadx"
    # Optional jadx-based decompilation for code-level evidence
    enable_jadx: bool = False
    # Threshold to filter findings by their severity
    severity_threshold: Severity = Severity.INFO
    # Rule IDs to be skipped during the scan
    disabled_rules: List[str] = []
    # Output formats: console, json, sarif, html
    output_format: str = "console"
    # Target file path for the report (None for stdout)
    output_path: Optional[str] = None
