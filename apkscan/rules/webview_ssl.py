import os
import logging
import re
from typing import List
from apkscan.rules.base import Rule
from apkscan.core.apk_context import ApkContext
from apkscan.models import Finding, Severity, Confidence, EvidenceNode

logger = logging.getLogger(__name__)


class UnsafeSslErrorRule(Rule):
    """Scans for WebView implementations that bypass SSL certificate validation"""

    @property
    def rule_id(self) -> str:
        return "unsafe_ssl_error"

    @property
    def title(self) -> str:
        return "Insecure SSL error handling in WebView"

    @property
    def severity(self) -> Severity:
        return Severity.CRITICAL

    def run(self, ctx: ApkContext) -> List[Finding]:
        findings = []
        dx = ctx.dex_analysis
        
        target_class = "Landroid/webkit/SslErrorHandler;"
        target_method = "proceed"
        target_descriptor = "()V"
        
        method_analysis = dx.get_method_analysis_by_name(target_class, target_method, target_descriptor)
        if not method_analysis:
            return []

        for class_obj, method_obj, offset in method_analysis.get_xref_from():
            # Check if the method is onReceivedSslError
            if "onReceivedSslError" not in method_obj.name:
                continue

            is_webview_client = False
            cls_analysis = dx.get_class_analysis(class_obj.name)
            if cls_analysis:
                if cls_analysis.extends == "Landroid/webkit/WebViewClient;":
                    is_webview_client = True
                elif "WebViewClient" in class_obj.name:
                    is_webview_client = True

            if not is_webview_client:
                continue

            current_severity = self.severity
            detail = f"Calls SslErrorHandler.proceed() at offset {hex(offset)}"

            if ctx.config.enable_jadx:
                out_dir = ctx.jadx_output_dir
                if out_dir:
                    rel_path = class_obj.name[1:-1].replace('/', os.path.sep) + ".java"
                    java_file = os.path.join(out_dir, "sources", rel_path)
                    if os.path.exists(java_file):
                        try:
                            with open(java_file, 'r', encoding="utf-8") as f:
                                code = f.read()
                                if self._is_debug_guarded_proceed(code):
                                    current_severity = Severity.MEDIUM
                                    detail += " (Potential debug-only guard detected in source)"
                        except Exception:
                            logger.debug("Failed to read decompiled source for %s", class_obj.name)

            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=self.title,
                    description="The application overrides onReceivedSslError and unconditionally calls handler.proceed(), disabling SSL validation.",
                    severity=current_severity,
                    confidence=Confidence.TENTATIVE,
                    evidence=[
                        EvidenceNode(
                            node_type="method",
                            location=f"{class_obj.name}->{method_obj.name}{method_obj.descriptor}",
                            detail=detail
                        )
                    ],
                    remediation="Remove the call to handler.proceed(). Ensure that SSL errors are handled by canceling the request or prompting the user.",
                    masvs_id="MASVS-NETWORK-1",
                    cwe_id="CWE-295"
                )
            )
            
        return findings

    def _is_debug_guarded_proceed(self, java_code: str) -> bool:
        """Return True when proceed() is guarded by a debug-only condition"""
        method_body = self._extract_method_body(java_code, "onReceivedSslError")
        if not method_body:
            return False

        block_pattern = re.compile(
            r"if\s*\([^)]*(?:BuildConfig\.DEBUG|debuggable)[^)]*\)\s*\{.*?\.proceed\s*\(",
            re.DOTALL
        )
        single_line_pattern = re.compile(
            r"if\s*\([^)]*(?:BuildConfig\.DEBUG|debuggable)[^)]*\)\s*[^;\n]*\.proceed\s*\(",
            re.DOTALL
        )

        return bool(block_pattern.search(method_body) or single_line_pattern.search(method_body))

    def _extract_method_body(self, java_code: str, method_name: str) -> str:
        """Return source code for a method body"""
        method_pattern = re.compile(r"\b" + re.escape(method_name) + r"\s*\(")
        match = method_pattern.search(java_code)
        if not match:
            return ""

        brace_start = java_code.find("{", match.end())
        if brace_start == -1:
            return ""

        depth = 0
        index = brace_start
        while index < len(java_code):
            char = java_code[index]
            if char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    return java_code[match.start():index + 1]
            index += 1

        return ""
