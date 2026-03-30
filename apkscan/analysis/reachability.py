import logging
from typing import List, Set, Optional, Tuple
from collections import deque

from androguard.core.analysis.analysis import MethodAnalysis, Analysis

from apkscan.models import Finding, Confidence, EvidenceNode
from apkscan.core.apk_context import ApkContext

logger = logging.getLogger(__name__)


class ReachabilityAnalyzer:
    """Engine for determining if a vulnerability is reachable from application entry points"""
    
    MAX_DEPTH = 10
    MAX_NODES = 5000

    def __init__(self, ctx: ApkContext):
        """Initialize the reachability analyzer"""
        self.ctx = ctx
        self.dx: Analysis = ctx.dex_analysis
        self._entry_points_methods: Set[str] = set()
        self._entry_points_classes: Set[str] = set()
        self._collect_entry_points()

    def _collect_entry_points(self) -> None:
        """Identify potential entry points from the manifest and DEX code"""
        component_map = {
            "activity": "activities",
            "service": "services",
            "receiver": "receivers",
            "provider": "providers"
        }

        for comp_type, attr_name in component_map.items():
            components = getattr(self.ctx, attr_name)
            for name in components:
                exported = self.ctx.apk.get_element(comp_type, 'exported', name)
                is_exported = False
                if exported == 'true':
                    is_exported = True
                elif exported is None:
                    # Implicit export only applies when targetSdk < 31.
                    # Android 12 (API 31)+ requires explicit exported attribute.
                    if self.ctx.apk.get_intent_filters(comp_type, name) and self.ctx.target_sdk < 31:
                        is_exported = True
                
                if is_exported:
                    class_name = f"L{name.replace('.', '/')};"
                    self._entry_points_classes.add(class_name)

                    for method in self.dx.get_methods():
                        if method.class_name == class_name:
                            if method.name in ('onCreate', 'onStart', 'onReceive', 'onBind', 'onStartCommand', 'query', 'insert', 'update', 'delete'):
                                self._entry_points_methods.add(method.full_name)

        # Securely collect @JavascriptInterface methods
        for method in self.dx.get_methods():
            try:
                # get_annotations() might not be available on all Method objects or have different signatures
                annotations = getattr(method, "get_annotations", lambda: [])()
                for _, name in annotations:
                    if 'JavascriptInterface' in name:
                        self._entry_points_methods.add(method.full_name)
                        break
            except Exception:
                continue

        logger.info("Collected %d entry point methods and %d entry point classes", 
                    len(self._entry_points_methods), len(self._entry_points_classes))

    def enrich(self, findings: List[Finding]) -> List[Finding]:
        """Attempt to construct a call chain from entry points to the discovered findings"""
        for finding in findings:
            if not finding.evidence:
                continue

            sink_node = finding.evidence[-1]
            if sink_node.node_type not in ("method", "class", "string"):
                continue

            path: Optional[List[str]] = None
            reached_entry_point = False

            if sink_node.node_type == "method":
                path, reached_entry_point = self._trace_back_method(sink_node.location)
            elif sink_node.node_type == "string":
                path, reached_entry_point = self._trace_back_string(sink_node.location)

            if path:
                path.reverse()

                new_evidence = []
                for node in finding.evidence:
                    if node.node_type == "manifest":
                        new_evidence.append(node)

                for step in path:
                    new_evidence.append(
                        EvidenceNode(
                            node_type="method",
                            location=step,
                            detail="Intermediate call"
                        )
                    )

                if new_evidence:
                    new_evidence[-1].detail = "Vulnerability Sink"

                finding.evidence = new_evidence
                finding.confidence = Confidence.CONFIRMED if reached_entry_point else Confidence.FIRM
                logger.debug("Finding %s enriched via reachability (Confidence: %s)", finding.rule_id, finding.confidence)

        return findings

    _SYSTEM_PREFIXES = (
        "Landroid/", "Ljava/", "Ljavax/", "Lkotlin/", "Lkotlinx/",
        "Lcom/google/android/", "Ldalvik/", "Lsun/",
    )

    def _is_app_class(self, class_name: str) -> bool:
        """Return True if the class belongs to the app"""
        return not any(class_name.startswith(p) for p in self._SYSTEM_PREFIXES)

    def _is_public_app_method(self, class_name: str, method_analysis: MethodAnalysis) -> bool:
        """Return True if method belongs to app code and is public"""
        if not self._is_app_class(class_name):
            return False

        access_flags = ""
        try:
            access_flags = method_analysis.get_access_flags_string()
        except Exception:
            access_flags = ""

        if not access_flags:
            try:
                access_flags = method_analysis.get_method().get_access_flags_string()
            except Exception:
                access_flags = ""

        return "public" in access_flags.split()

    def _trace_back_method(self, method_full_name: str) -> Tuple[Optional[List[str]], bool]:
        """BFS from sink back toward an entry point.

        Returns:
            (path, reached_entry_point) where:
            - path is the call chain [sink, ..., nearest_found_node] or None
            - reached_entry_point is True when path ends at a known entry point (CONFIRMED),
              False when path ends at a public app method that is not a registered entry point (FIRM)
        """
        queue = deque([(method_full_name, [method_full_name])])
        visited = {method_full_name}
        nodes_count = 0
        best_firm_path: Optional[List[str]] = None

        while queue and nodes_count < self.MAX_NODES:
            curr_name, path = queue.popleft()
            nodes_count += 1

            if len(path) > self.MAX_DEPTH:
                continue

            if curr_name in self._entry_points_methods:
                return path, True

            class_name = curr_name.split("->")[0]
            if class_name in self._entry_points_classes:
                return path, True

            try:
                parts = curr_name.split("->")
                cls_n = parts[0]
                m_parts = parts[1].split("(")
                m_n = m_parts[0]
                m_desc = "(" + m_parts[1]

                ma = self.dx.get_method_analysis_by_name(cls_n, m_n, m_desc)
                if not ma:
                    continue

                if best_firm_path is None and self._is_public_app_method(cls_n, ma):
                    best_firm_path = path

                callers = list(ma.get_xref_from())
                if not callers:
                    continue

                for caller_class, caller_method, _ in callers:
                    caller_full_name = f"{caller_class.name}->{caller_method.name}{caller_method.descriptor}"
                    if caller_full_name not in visited:
                        visited.add(caller_full_name)
                        queue.append((caller_full_name, path + [caller_full_name]))
            except Exception:
                continue

        return best_firm_path, False

    def _trace_back_string(self, string_value: str) -> Tuple[Optional[List[str]], bool]:
        """Find methods using a string and trace back."""
        for s_analysis in self.dx.get_strings():
            if s_analysis.get_value() == string_value:
                for _, method in s_analysis.get_xref_from():
                    m_full_name = f"{method.class_name}->{method.name}{method.descriptor}"
                    path, confirmed = self._trace_back_method(m_full_name)
                    if path:
                        return path, confirmed
        return None, False
