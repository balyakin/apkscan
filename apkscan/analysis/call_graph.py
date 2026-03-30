import logging
from typing import Set, Dict, List, Optional
from androguard.core.analysis.analysis import Analysis

logger = logging.getLogger(__name__)


class CallGraph:
    """Provides utility methods for navigating the application call graph"""

    def __init__(self, analysis: Analysis):
        """Initialize the call graph with Androguard analysis

        Args:
            analysis: The DEX analysis object
        """
        self.dx = analysis

    def get_callers(self, class_name: str, method_name: str, descriptor: str) -> List[tuple]:
        """Retrieve all methods that call the specified target method

        Args:
            class_name: The internal name of the target class
            method_name: The name of the target method
            descriptor: The method descriptor (signature)

        Returns:
            A list of cross-references from the target method
        """
        method_analysis = self.dx.get_method_analysis_by_name(class_name, method_name, descriptor)
        if not method_analysis:
            return []
            
        return method_analysis.get_xref_from()

    def get_callees(self, class_name: str, method_name: str, descriptor: str) -> List[tuple]:
        """Retrieve all methods called by the specified target method

        Args:
            class_name: The internal name of the caller class
            method_name: The name of the caller method
            descriptor: The method descriptor (signature)

        Returns:
            A list of cross-references to other methods
        """
        method_analysis = self.dx.get_method_analysis_by_name(class_name, method_name, descriptor)
        if not method_analysis:
            return []
            
        return method_analysis.get_xref_to()
