from typing import List
from apkscan.rules.base import Rule
from apkscan.core.apk_context import ApkContext
from apkscan.models import Finding, Severity, Confidence, EvidenceNode


class DebuggableEnabledRule(Rule):
    """Checks if the debuggable flag is enabled in the application manifest"""

    @property
    def rule_id(self) -> str:
        return "debuggable_enabled"

    @property
    def title(self) -> str:
        return "Debuggable mode enabled"

    @property
    def severity(self) -> Severity:
        return Severity.CRITICAL

    def run(self, ctx: ApkContext) -> List[Finding]:
        """Verify the debuggable attribute in the AndroidManifest.xml

        Args:
            ctx: The APK analysis context

        Returns:
            A list containing a finding if debuggable is enabled
        """
        findings = []
        
        is_debuggable = ctx.apk.get_element('application', 'debuggable')
        
        if is_debuggable == 'true':
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description="The application has android:debuggable='true' enabled in AndroidManifest.xml, which allows anyone to attach a debugger to the process.",
                    severity=self.severity,
                    confidence=Confidence.TENTATIVE,
                    evidence=[
                        EvidenceNode(
                            node_type="manifest",
                            location="//application[@debuggable='true']",
                            detail="android:debuggable is set to true"
                        )
                    ],
                    remediation="Set android:debuggable='false' in your release build configuration.",
                    masvs_id="MASVS-RESILIENCE-2",
                    cwe_id="CWE-489"
                )
            )
            
        return findings
