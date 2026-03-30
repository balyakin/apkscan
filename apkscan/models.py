from enum import Enum
from typing import List, Optional
from pydantic import BaseModel


class Severity(str, Enum):
    """Vulnerability severity levels based on impact and likelihood."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def priority(self) -> int:
        """Returns the numeric priority of the severity for comparison."""
        mapping = {
            Severity.CRITICAL: 5,
            Severity.HIGH: 4,
            Severity.MEDIUM: 3,
            Severity.LOW: 2,
            Severity.INFO: 1,
        }
        return mapping.get(self, 0)


class Confidence(str, Enum):
    """Confidence levels for the findings based on reachability analysis."""
    CONFIRMED = "confirmed"  # Reachability proven via call chain
    FIRM = "firm"  # Strong evidence, but incomplete call chain
    TENTATIVE = "tentative"  # Signal found in strings or manifest only


class EvidenceNode(BaseModel):
    """A single node in the evidence chain."""
    node_type: str
    # Supported node types:
    #   "manifest"   - AndroidManifest.xml element
    #   "class"      - Java/Kotlin class
    #   "method"     - Method within a class
    #   "string"     - String literal
    #   "intent"     - Intent action or category
    #   "permission" - Android permission
    location: str
    # Location format varies by node_type:
    #   manifest   -> XPath ("//activity[@name='...']")
    #   class      -> Fully qualified name ("com.example.MyActivity")
    #   method     -> "com.example.MyActivity.onCreate"
    #   string     -> "res/values/strings.xml:line:42"
    #   intent     -> "android.intent.action.VIEW"
    #   permission -> "android.permission.CAMERA"
    detail: str


class Finding(BaseModel):
    """A security finding containing description, metadata, and evidence."""
    rule_id: str
    title: str
    description: str
    severity: Severity
    confidence: Confidence
    evidence: List[EvidenceNode]
    remediation: str
    masvs_id: Optional[str] = None
    cwe_id: Optional[str] = None


class ScanResult(BaseModel):
    """Comprehensive result of the APK analysis."""
    apk_path: str
    package_name: str
    version_name: str
    version_code: int
    min_sdk: int
    target_sdk: int
    findings: List[Finding]
    scan_duration_seconds: float
    rules_executed: int
    apkscan_version: str
