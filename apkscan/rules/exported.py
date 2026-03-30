import logging
from typing import List
from xml.etree import ElementTree

from apkscan.rules.base import Rule
from apkscan.core.apk_context import ApkContext
from apkscan.models import Finding, Severity, Confidence, EvidenceNode

logger = logging.getLogger(__name__)

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"


class ExportedNoProtectionRule(Rule):
    """Checks for exported components that lack proper permission protection."""

    @property
    def rule_id(self) -> str:
        return "exported_no_protection"

    @property
    def title(self) -> str:
        return "Exported component with no protection"

    @property
    def severity(self) -> Severity:
        return Severity.HIGH

    def run(self, ctx: ApkContext) -> List[Finding]:
        findings = []
        apk = ctx.apk
        target_sdk = ctx.target_sdk
        
        component_types = [
            ("activity", ctx.activities),
            ("service", ctx.services),
            ("receiver", ctx.receivers),
            ("provider", ctx.providers),
        ]
        
        for comp_type, components in component_types:
            for name in components:
                exported_attr = apk.get_element(comp_type, 'exported', name)
                permission = apk.get_element(comp_type, 'permission', name)
                
                is_exported = False
                if exported_attr == 'true':
                    is_exported = True
                elif exported_attr is None:
                    # In Android 12 (API 31)+, exported must be explicit if there's an intent filter.
                    # For older versions, it defaults to true if there's an intent filter.
                    intent_filters = apk.get_intent_filters(comp_type, name)
                    if intent_filters and target_sdk < 31:
                        is_exported = True
                
                if not is_exported:
                    continue

                if permission:
                    continue

                if comp_type == "receiver" and self._has_receiver_priority_protection(ctx, name):
                    continue

                findings.append(
                    Finding(
                        rule_id=self.rule_id,
                        title=self.title,
                        description=f"The {comp_type} '{name}' is exported but lacks an android:permission attribute.",
                        severity=self.severity,
                        confidence=Confidence.TENTATIVE,
                        evidence=[
                            EvidenceNode(
                                node_type="manifest",
                                location=f"//{comp_type}[@name='{name}']",
                                detail=f"exported='true', android:permission is missing"
                            )
                        ],
                        remediation=f"Set android:exported='false' for {comp_type} '{name}' if possible, or protect it with a permission.",
                        masvs_id="MASVS-PLATFORM-1",
                        cwe_id="CWE-926"
                    )
                )
            
        return findings

    def _has_receiver_priority_protection(self, ctx: ApkContext, receiver_name: str) -> bool:
        """Return True when receiver has priority intent-filter and custom permission"""
        manifest_xml = ctx.apk.get_android_manifest_xml()
        if manifest_xml is None:
            return False

        for receiver_element in manifest_xml.findall(".//receiver"):
            current_name = receiver_element.get(ANDROID_NS + "name")
            normalized_name = self._normalize_component_name(ctx.package_name, current_name)
            if normalized_name != receiver_name:
                continue

            permission = receiver_element.get(ANDROID_NS + "permission")
            if not permission or permission.startswith("android.permission."):
                return False

            for intent_filter in receiver_element.findall("intent-filter"):
                priority = intent_filter.get(ANDROID_NS + "priority")
                if priority not in (None, "", "0"):
                    return True

            return False

        return False

    def _normalize_component_name(self, package_name: str, component_name: str) -> str:
        """Return fully-qualified component name"""
        if not component_name:
            return ""

        if component_name.startswith("."):
            return package_name + component_name

        if "." not in component_name:
            return package_name + "." + component_name

        return component_name
