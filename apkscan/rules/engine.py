import logging
from typing import List
from apkscan.rules import discover_rules
from apkscan.rules.base import Rule
from apkscan.core.apk_context import ApkContext
from apkscan.models import Finding, Severity

logger = logging.getLogger(__name__)


class RuleEngine:
    """Manages the discovery and execution of analysis rules"""

    def __init__(self, ctx: ApkContext):
        """Initialize the rule engine

        Args:
            ctx: The APK analysis context
        """
        self.ctx = ctx
        self.config = ctx.config
        self.rules: List[Rule] = self._load_rules()

    def _load_rules(self) -> List[Rule]:
        """Load and initialize rules based on the configuration

        Returns:
            A list of enabled rule instances
        """
        all_rule_classes = discover_rules()
        enabled_rules = []

        for rule_cls in all_rule_classes:
            rule = rule_cls()
            
            if rule.rule_id in self.config.disabled_rules:
                logger.debug("Rule %s is disabled", rule.rule_id)
                continue
            
            enabled_rules.append(rule)

        logger.info("Loaded %d rules", len(enabled_rules))
        return enabled_rules

    def run(self) -> List[Finding]:
        """Execute all loaded rules sequentially

        Returns:
            A consolidated list of findings from all rules
        """
        all_findings = []
        for rule in self.rules:
            try:
                logger.info("Running rule: %s", rule.rule_id)
                findings = rule.run(self.ctx)
                
                filtered_findings = [
                    f for f in findings 
                    if self._is_severity_above_threshold(f.severity)
                ]
                all_findings.extend(filtered_findings)
            except Exception:
                logger.exception("Rule %s failed", rule.rule_id)
        
        return all_findings

    def _is_severity_above_threshold(self, severity: Severity) -> bool:
        """Verify if the finding severity meets or exceeds the minimum threshold

        Args:
            severity: The severity level to check

        Returns:
            True if above or at the threshold level, False otherwise
        """
        return severity.priority >= self.config.severity_threshold.priority
