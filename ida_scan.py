"""IDA 9.3 entry script for binary vulnerability and malware triage."""

from __future__ import annotations

import sys
from pathlib import Path


PROJECT_ROOT = Path(globals().get("__file__", "ida_scan.py")).resolve().parent


def _is_local_module(module_file: str) -> bool:
    try:
        Path(module_file).resolve().relative_to(PROJECT_ROOT)
        return True
    except Exception:
        return False


def _bootstrap_imports() -> None:
    root = str(PROJECT_ROOT)
    if root not in sys.path:
        sys.path.insert(0, root)

    # IDA keeps imported modules alive across repeated script runs.
    # Purge our local package so edits are picked up without restarting IDA.
    for name, module in list(sys.modules.items()):
        if name != "scanner" and not name.startswith("scanner."):
            continue
        module_file = getattr(module, "__file__", "")
        if module_file and _is_local_module(module_file):
            sys.modules.pop(name, None)


_bootstrap_imports()

from scanner.config import ScanConfig
from scanner.engine import ScanEngine
from scanner.reporters import ConsoleReporter, JsonReporter


def build_reporters(config: ScanConfig):
    reporters = [ConsoleReporter()]
    if config.json_output:
        reporters.append(JsonReporter(config.json_output))
    return reporters


def main() -> int:
    config = ScanConfig()
    engine = ScanEngine(config=config, reporters=build_reporters(config))
    findings = engine.run()
    return len(findings)


if __name__ == "__main__":
    main()
