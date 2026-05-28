from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass
class ScanConfig:
    min_string_length: int = 4
    max_strings: int = 5000
    max_functions: Optional[int] = None
    include_library_functions: bool = False
    enable_vulnerability_rules: bool = True
    enable_malware_rules: bool = True
    enable_correlation_rules: bool = True
    json_output: Optional[str] = None
