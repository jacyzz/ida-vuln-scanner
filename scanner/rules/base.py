from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List

from ..models import Finding, ScanContext


class Rule(ABC):
    rule_id = "base"
    title = "Base Rule"
    family = "generic"

    @abstractmethod
    def evaluate(self, context: ScanContext) -> List[Finding]:
        """Run the rule against the normalized scan context."""
