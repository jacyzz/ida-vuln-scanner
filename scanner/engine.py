from __future__ import annotations

from typing import List, Sequence

from .collectors import collect_scan_context
from .config import ScanConfig
from .ida_compat import ida_available, log_message
from .models import Finding, Severity
from .reporters import Reporter
from .rules.builtin import build_default_rules

SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class ScanEngine:
    def __init__(self, config: ScanConfig, reporters: Sequence[Reporter]):
        self.config = config
        self.reporters = list(reporters)

    def run(self) -> List[Finding]:
        if not ida_available():
            log_message("This script must be executed inside IDA Pro 9.3.")
            return []

        log_message("Collecting metadata, imports, strings, and functions.")
        context = collect_scan_context(self.config)

        findings = []
        for rule in build_default_rules(self.config):
            findings.extend(rule.evaluate(context))

        findings = self._deduplicate(findings)
        findings.sort(key=self._sort_key)

        for reporter in self.reporters:
            reporter.emit(context, findings)

        return findings

    @staticmethod
    def _deduplicate(findings: Sequence[Finding]) -> List[Finding]:
        unique = []
        seen = set()
        for finding in findings:
            key = (
                finding.rule_id,
                finding.kind.value if finding.kind else "",
                finding.title,
                finding.outer_function or "",
                finding.primary_address,
                finding.secondary_address,
                tuple(sorted(finding.addresses)),
                finding.api_name or "",
                finding.summary,
            )
            if key in seen:
                continue
            seen.add(key)
            unique.append(finding)
        return unique

    @staticmethod
    def _sort_key(finding: Finding):
        return (
            -SEVERITY_ORDER[finding.severity],
            -finding.confidence,
            finding.rule_id,
        )
