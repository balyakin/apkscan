import re
import logging
from typing import List
from apkscan.rules.base import Rule
from apkscan.core.apk_context import ApkContext
from apkscan.models import Finding, Severity, Confidence, EvidenceNode

logger = logging.getLogger(__name__)


class DevArtifactsRule(Rule):
    """Scans for development artifacts and debug configurations left in the APK"""

    @property
    def rule_id(self) -> str:
        return "dev_artifacts"

    @property
    def title(self) -> str:
        return "Development artifacts found"

    @property
    def severity(self) -> Severity:
        return Severity.LOW

    def run(self, ctx: ApkContext) -> List[Finding]:
        findings = []
        evidence = []
        
        dev_file_patterns = [
            (r"\.git/", "Git metadata folder"),
            (r"proguard-(rules\.pro|mapping\.txt)", "ProGuard configuration/mapping"),
            (r".*\.(log|bak|tmp|swp)$", "Log, backup, or temporary file"),
            (r"\.env(\..+)?$", "Environment variables file"),
            (r"google-services\.json$", "Firebase configuration (google-services.json)"),
        ]
        
        for file_path in ctx.files_in_apk:
            for pattern, detail in dev_file_patterns:
                if re.search(pattern, file_path, re.IGNORECASE):
                    evidence.append(
                        EvidenceNode(
                            node_type="string", # Valid node type
                            location=file_path,
                            detail=detail
                        )
                    )
        
        # Check for BuildConfig.DEBUG = true in DEX
        for cls in ctx.dex_analysis.get_classes():
            if "BuildConfig" in cls.name:
                # To truly check the value, we'd need to parse the static initializer <clinit>
                # For MVP, we look for classes that have been compiled with debug flags
                # or have specific debug-only strings.
                for method in cls.get_methods():
                    if method.name == "<clinit>":
                        # If we find a 'const/4 v0, 1' followed by 'sput-boolean v0, L...;->DEBUG:Z'
                        # it strongly indicates DEBUG = true.
                        for ins in method.get_instructions():
                            output = ins.get_output()
                            if "DEBUG" in output and "true" in output:
                                evidence.append(
                                    EvidenceNode(
                                        node_type="class",
                                        location=cls.name,
                                        detail="BuildConfig.DEBUG is explicitly set to true"
                                    )
                                )
                                break

        if evidence:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description="The APK contains development artifacts or debug configurations.",
                    severity=self.severity,
                    confidence=Confidence.TENTATIVE,
                    evidence=evidence,
                    remediation="Remove development files and ensure that BuildConfig.DEBUG is set to false in release builds."
                )
            )
            
        return findings
