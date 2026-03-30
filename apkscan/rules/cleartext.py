import xml.etree.ElementTree as ET
import logging
from typing import List, Optional
from apkscan.rules.base import Rule
from apkscan.core.apk_context import ApkContext
from apkscan.models import Finding, Severity, Confidence, EvidenceNode

logger = logging.getLogger(__name__)


class CleartextTrafficRule(Rule):
    """Checks for unencrypted HTTP traffic permissions in the manifest and NSC"""

    @property
    def rule_id(self) -> str:
        return "cleartext_traffic"

    @property
    def title(self) -> str:
        return "Cleartext HTTP traffic permitted"

    @property
    def severity(self) -> Severity:
        return Severity.HIGH

    def run(self, ctx: ApkContext) -> List[Finding]:
        findings = []
        apk = ctx.apk
        target_sdk = ctx.target_sdk
        nsc_res = apk.get_element('application', 'networkSecurityConfig')

        uses_cleartext = apk.get_element('application', 'usesCleartextTraffic')
        if uses_cleartext == 'true':
            findings.append(
                self._create_manifest_finding(
                    "//application[@usesCleartextTraffic='true']",
                    "android:usesCleartextTraffic is explicitly enabled"
                )
            )
        elif uses_cleartext is None and target_sdk < 28 and not nsc_res:
            findings.append(
                self._create_manifest_finding(
                    "//application",
                    "Cleartext is enabled by default because targetSdkVersion is below 28 and no "
                    "networkSecurityConfig is defined"
                )
            )

        if nsc_res:
            nsc_path = self._resolve_res_path(nsc_res)
            if nsc_path:
                nsc_xml = apk.get_file(nsc_path)
                if nsc_xml:
                    findings.extend(self._parse_nsc(nsc_xml, nsc_path))
            
        return findings

    def _create_manifest_finding(self, location: str, detail: str) -> Finding:
        return Finding(
            rule_id=self.rule_id,
            title=self.title,
            description="The application allows unencrypted HTTP traffic, which is vulnerable to Man-in-the-Middle (MITM) attacks.",
            severity=self.severity,
            confidence=Confidence.TENTATIVE,
            evidence=[
                EvidenceNode(
                    node_type="manifest",
                    location=location,
                    detail=detail
                )
            ],
            remediation="Set android:usesCleartextTraffic='false' in the manifest or use a Network Security Configuration to enforce HTTPS.",
            masvs_id="MASVS-NETWORK-1",
            cwe_id="CWE-319"
        )

    def _resolve_res_path(self, res_id: str) -> Optional[str]:
        if res_id.startswith('@xml/'):
            name = res_id[5:]
            return f"res/xml/{name}.xml"
        return None

    def _parse_nsc(self, xml_data: bytes, path: str) -> List[Finding]:
        nsc_findings = []
        try:
            root = ET.fromstring(xml_data)
            
            base_config = root.find('base-config')
            if base_config is not None and base_config.get('cleartextTrafficPermitted') == 'true':
                nsc_findings.append(self._create_nsc_finding(path, "base-config", "all domains"))
                
            for domain_config in root.findall('domain-config'):
                if domain_config.get('cleartextTrafficPermitted') == 'true':
                    domains = [d.text for d in domain_config.findall('domain')]
                    nsc_findings.append(self._create_nsc_finding(path, "domain-config", ", ".join(domains)))
                    
        except Exception:
            logger.debug("Failed to parse network security config at %s", path)
        return nsc_findings

    def _create_nsc_finding(self, path: str, config_type: str, scope: str) -> Finding:
        return Finding(
            rule_id=self.rule_id,
            title=f"{self.title} (Network Security Config)",
            description=f"Cleartext traffic is explicitly permitted in the network security configuration for: {scope}.",
            severity=self.severity,
            confidence=Confidence.TENTATIVE,
            evidence=[
                EvidenceNode(
                    node_type="string",
                    location=path,
                    detail=f"<{config_type} cleartextTrafficPermitted='true'> for {scope}"
                )
            ],
            remediation="Update your Network Security Configuration to set cleartextTrafficPermitted='false'.",
            masvs_id="MASVS-NETWORK-1",
            cwe_id="CWE-319"
        )
