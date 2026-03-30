from typing import List
from apkscan.rules.base import Rule
from apkscan.core.apk_context import ApkContext
from apkscan.models import Finding, Severity, Confidence, EvidenceNode


class SignatureMetadataRule(Rule):
    """Extracts and analyzes APK signature metadata and certificate information."""

    @property
    def rule_id(self) -> str:
        return "signature_metadata"

    @property
    def title(self) -> str:
        return "APK Signature Metadata"

    @property
    def severity(self) -> Severity:
        return Severity.INFO

    def run(self, ctx: ApkContext) -> List[Finding]:
        findings = []
        evidence = []
        apk = ctx.apk
        
        certs = apk.get_certificates()
        max_severity = self.severity
        
        for i, cert in enumerate(certs):
            subject = cert.subject.human_friendly
            issuer = cert.issuer.human_friendly
            serial = hex(cert.serial_number)
            valid_from = cert.not_before.isoformat()
            valid_until = cert.not_after.isoformat()
            fingerprint = cert.sha256_hp
            sig_algo = cert.signature_algo
            
            is_self_signed = issuer == subject
            
            detail = (
                f"Subject: {subject}\n"
                f"Issuer: {issuer}\n"
                f"Self-signed: {is_self_signed}\n"
                f"Algorithm: {sig_algo}\n"
                f"Serial: {serial}\n"
                f"Validity: {valid_from} to {valid_until}\n"
                f"SHA256: {fingerprint}"
            )
            
            # Severity HIGH only if self-signed AND contains "Android Debug"
            if is_self_signed and "CN=Android Debug" in subject:
                max_severity = Severity.HIGH
                detail += "\n\n!!! WARNING: Application is signed with a SELF-SIGNED DEBUG certificate !!!"
            
            evidence.append(
                EvidenceNode(
                    node_type="manifest", # Use "manifest" instead of "certificate" to comply with spec
                    location=f"META-INF/CERTIFICATE_{i+1}",
                    detail=detail
                )
            )
            
        v1 = apk.is_signed_v1()
        v2 = apk.is_signed_v2()
        v3 = apk.is_signed_v3()
        v4 = getattr(apk, 'is_signed_v4', lambda: False)()
        
        schemes = []
        if v1: schemes.append("v1")
        if v2: schemes.append("v2")
        if v3: schemes.append("v3")
        if v4: schemes.append("v4")
        
        evidence.append(
            EvidenceNode(
                node_type="manifest", # Use "manifest" instead of "signature_scheme" to comply with spec
                location="APK Signature Schemes",
                detail=f"Signed with: {', '.join(schemes)}"
            )
        )

        if evidence:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description="Metadata information about the APK signature schemes, certificates, and algorithms.",
                    severity=max_severity,
                    confidence=Confidence.CONFIRMED,
                    evidence=evidence,
                    remediation="Use a valid production certificate and ensure the APK is signed with modern schemes (V2 or later)."
                )
            )
            
        return findings
