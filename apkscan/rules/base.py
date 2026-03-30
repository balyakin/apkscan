from abc import ABC, abstractmethod
from typing import List, TYPE_CHECKING
from apkscan.models import Severity, Finding

if TYPE_CHECKING:
    from apkscan.core.apk_context import ApkContext


class Rule(ABC):
    """Base class for all analysis rules"""

    @property
    @abstractmethod
    def rule_id(self) -> str:
        """Unique snake_case identifier for the rule"""
        pass

    @property
    @abstractmethod
    def title(self) -> str:
        """Descriptive title of the rule"""
        pass

    @property
    @abstractmethod
    def severity(self) -> Severity:
        """Default severity level of the rule"""
        pass

    @abstractmethod
    def run(self, ctx: "ApkContext") -> List[Finding]:
        """Execute the rule analysis

        Args:
            ctx: The APK analysis context

        Returns:
            A list of findings discovered by the rule
        """
        pass
