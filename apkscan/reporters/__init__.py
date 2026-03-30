from typing import Dict, Any, Optional
from apkscan.reporters.console_reporter import ConsoleReporter
from apkscan.reporters.json_reporter import JsonReporter
from apkscan.reporters.sarif_reporter import SarifReporter
from apkscan.reporters.html_reporter import HtmlReporter

def get_reporter(format: str, output_path: Optional[str] = None):
    """Factory to retrieve a reporter instance based on the desired format."""
    reporters = {
        "console": ConsoleReporter,
        "json": JsonReporter,
        "sarif": SarifReporter,
        "html": HtmlReporter,
    }
    
    reporter_cls = reporters.get(format, ConsoleReporter)
    
    if reporter_cls == ConsoleReporter:
        return reporter_cls()
        
    return reporter_cls(output_path=output_path)
