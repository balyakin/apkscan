import logging
from typing import List
from apkscan.rules.base import Rule
from apkscan.core.apk_context import ApkContext
from apkscan.models import Finding, Severity, Confidence, EvidenceNode

logger = logging.getLogger(__name__)


class BackupEnabledRule(Rule):
    """Checks if the application allows insecure backups via ADB"""

    @property
    def rule_id(self) -> str:
        return "backup_enabled"

    @property
    def title(self) -> str:
        return "Application backup enabled"

    @property
    def severity(self) -> Severity:
        return Severity.MEDIUM

    def run(self, ctx: ApkContext) -> List[Finding]:
        findings = []
        
        allow_backup = ctx.apk.get_element('application', 'allowBackup')
        target_sdk = ctx.target_sdk
        
        full_backup_content = ctx.apk.get_element('application', 'fullBackupContent')
        data_extraction_rules = ctx.apk.get_element('application', 'dataExtractionRules')
        
        # Logic: 
        # 1. Finding if allowBackup=true and no restrictions are defined
        # 2. Finding if no allowBackup is specified, targetSdk < 31, and no restrictions are defined
        
        is_potentially_vulnerable = False
        detail = ""
        
        if allow_backup == 'true':
            is_potentially_vulnerable = True
            detail = "android:allowBackup is explicitly set to true"
        elif allow_backup is None and target_sdk < 31:
            is_potentially_vulnerable = True
            detail = f"android:allowBackup is not specified and targetSdkVersion is {target_sdk} (< 31)"
            
        if is_potentially_vulnerable:
            # Check for restrictions as per spec
            if full_backup_content or data_extraction_rules:
                logger.info("Backup enabled but restricted via fullBackupContent or dataExtractionRules. Skipping finding.")
                return []

            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description="The application allows data backups via ADB with no content restrictions. This could expose sensitive local data.",
                    severity=self.severity,
                    confidence=Confidence.TENTATIVE,
                    evidence=[
                        EvidenceNode(
                            node_type="manifest",
                            location="//application",
                            detail=f"{detail} with no android:fullBackupContent or android:dataExtractionRules"
                        )
                    ],
                    remediation="Set android:allowBackup='false' if backups are not needed, or use a backup configuration file to exclude sensitive files.",
                    masvs_id="MASVS-STORAGE-2",
                    cwe_id="CWE-530"
                )
            )
            
        return findings
