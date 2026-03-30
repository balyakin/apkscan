import json
import logging
from typing import Optional
from apkscan.models import ScanResult

logger = logging.getLogger(__name__)


class JsonReporter:
    """Generates a JSON analysis report."""

    def __init__(self, output_path: Optional[str] = None):
        self.output_path = output_path

    def render(self, result: ScanResult):
        """Generates the JSON report and writes it to the output path or stdout."""
        json_data = result.model_dump_json(indent=2)
        
        if self.output_path:
            try:
                with open(self.output_path, "w", encoding="utf-8") as f:
                    f.write(json_data)
                logger.info("JSON report successfully saved to %s", self.output_path)
            except Exception:
                logger.exception("Failed to write JSON report to %s", self.output_path)
        else:
            print(json_data)
