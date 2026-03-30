import re
import logging
from typing import List
from apkscan.rules.base import Rule
from apkscan.core.apk_context import ApkContext
from apkscan.models import Finding, Severity, Confidence, EvidenceNode

logger = logging.getLogger(__name__)


class HardcodedUrlsRule(Rule):
    """Scans DEX string constants for suspicious or insecure hardcoded URLs"""

    @property
    def rule_id(self) -> str:
        return "hardcoded_urls"

    @property
    def title(self) -> str:
        return "Hardcoded suspicious URLs found"

    @property
    def severity(self) -> Severity:
        return Severity.MEDIUM

    def run(self, ctx: ApkContext) -> List[Finding]:
        findings = []
        url_pattern = re.compile(r'https?://[^\s<>"]+|www\.[^\s<>"]+')
        
        ignore_patterns = [
            r"schemas\.android\.com",
            r"schemas\.xmlsoap\.org",
            r"www\.w3\.org",
            r"ns\.adobe\.com",
            r"localhost",
            r"127\.0\.0\.1",
            r"10\.0\.2\.2",
        ]
        
        suspicious_keywords = ["dev", "staging", "test", "debug", "local", "sandbox", "internal", "preprod", "uat"]
        
        found_urls = set()

        for string_value in ctx.dex_strings:
            match = url_pattern.search(string_value)
            if not match:
                continue
                
            url = match.group(0)
            if url in found_urls:
                continue

            if any(re.search(p, url, re.IGNORECASE) for p in ignore_patterns):
                continue
            
            reasons = []
            if url.startswith("http://"):
                reasons.append("Insecure HTTP protocol")
            
            hostname = url.split("//")[-1].split("/")[0]
            if any(k in hostname.lower() for k in suspicious_keywords):
                reasons.append("Development/Staging environment keyword")
            
            if re.search(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", hostname):
                reasons.append("Hardcoded IP address")

            if ":" in hostname and not (hostname.endswith(":80") or hostname.endswith(":443")):
                reasons.append("Non-standard port")

            if reasons:
                found_urls.add(url)
                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=f"Suspicious URL found: {url}. Issues identified: {', '.join(reasons)}.",
                        severity=self.severity,
                        confidence=Confidence.TENTATIVE,
                        evidence=[
                            EvidenceNode(
                                node_type="string",
                                location=url,
                                detail=f"Issues: {', '.join(reasons)}"
                            )
                        ],
                        remediation="Use secure HTTPS connections and move server URLs to an encrypted configuration or environment-specific build variables."
                    )
                )

        return findings[:20]
