import json
import logging
import os
from typing import Dict, Any, List, Optional
from apkscan.models import ScanResult, Severity

logger = logging.getLogger(__name__)


class SarifReporter:
    """Generates a SARIF v2.1.0 analysis report for IDE and CI/CD integration."""

    def __init__(self, output_path: Optional[str] = None):
        self.output_path = output_path

    def render(self, result: ScanResult):
        """Generates the SARIF report and writes it to the output path or stdout."""
        sarif = {
            "$schema": "https://schemastore.azurewebsites.net/schemas/json/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "apkscan",
                            "version": result.apkscan_version,
                            "informationUri": "https://github.com/apkscan/apkscan",
                            "rules": self._get_rules(result)
                        }
                    },
                    "results": self._get_results(result)
                }
            ]
        }
        
        output_json = json.dumps(sarif, indent=2)
        
        output_path = self.output_path or self._get_default_output_path(result)

        if output_path:
            try:
                with open(output_path, "w", encoding="utf-8") as f:
                    f.write(output_json)
                logger.info("SARIF report successfully saved to %s", output_path)
            except Exception:
                logger.exception("Failed to write SARIF report to %s", output_path)
        else:
            print(output_json)

    def _get_rules(self, result: ScanResult) -> List[Dict[str, Any]]:
        rules = {}
        for finding in result.findings:
            if finding.rule_id not in rules:
                rules[finding.rule_id] = {
                    "id": finding.rule_id,
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.description},
                    "helpUri": f"https://cwe.mitre.org/data/definitions/{finding.cwe_id.split('-')[1]}.html" if finding.cwe_id else None,
                    "properties": {
                        "precision": "very-high" if finding.confidence == "confirmed" else "medium"
                    }
                }
        return list(rules.values())

    def _get_results(self, result: ScanResult) -> List[Dict[str, Any]]:
        results = []
        severity_map = {
            Severity.CRITICAL: "error",
            Severity.HIGH: "error",
            Severity.MEDIUM: "warning",
            Severity.LOW: "note",
            Severity.INFO: "note"
        }

        for finding in result.findings:
            res = {
                "ruleId": finding.rule_id,
                "level": severity_map.get(finding.severity, "warning"),
                "message": {"text": finding.description},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.evidence[0].location},
                            "region": {"startLine": 1}
                        }
                    }
                ],
                "properties": {
                    "confidence": finding.confidence,
                    "remediation": finding.remediation
                }
            }
            
            if len(finding.evidence) > 1:
                res["codeFlows"] = [
                    {
                        "threadFlows": [
                            {
                                "locations": [
                                    {
                                        "location": {
                                            "physicalLocation": {
                                                "artifactLocation": {"uri": node.location}
                                            },
                                            "message": {"text": node.detail}
                                        }
                                    } for node in finding.evidence
                                ]
                            }
                        ]
                    }
                ]
            
            results.append(res)
        return results

    def _get_default_output_path(self, result: ScanResult) -> str:
        """Return auto-generated output path for SARIF report"""
        apk_root, _ = os.path.splitext(result.apk_path)
        return apk_root + ".sarif"
