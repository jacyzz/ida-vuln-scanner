from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, List, Optional


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingKind(str, Enum):
    MALICIOUS_BEHAVIOR = "malicious_behavior"
    BUFFER_OVERFLOW = "buffer_overflow"
    LIFETIME_ISSUE = "lifetime_issue"
    INTEGER_OVERFLOW = "integer_overflow"


class MaliciousBehaviorCategory(str, Enum):
    FILE_DELETE_OR_MODIFY = "系统文件删除与修改"
    OPEN_BACKDOOR = "开启后门"
    ZOMBIE_PROCESS = "僵尸进程"
    DISABLE_PROTECTION = "禁用保护"


class OverflowKind(str, Enum):
    STACK = "栈溢出"
    HEAP = "堆溢出"


class LifetimeIssueKind(str, Enum):
    DOUBLE_FREE = "Double Free"
    UAF = "UAF"


@dataclass
class Evidence:
    kind: str
    message: str
    address: Optional[int] = None


@dataclass
class ImportSymbol:
    module: str
    name: str
    address: Optional[int] = None


@dataclass
class StringReference:
    value: str
    address: Optional[int] = None


@dataclass
class FunctionSummary:
    name: str
    start_ea: int
    end_ea: int
    size: int


@dataclass
class BinaryMetadata:
    file_name: str
    image_base: int
    is_64bit: bool
    function_count: int
    import_count: int
    string_count: int


@dataclass
class ApiCallSite:
    module: str
    api_name: str
    import_address: Optional[int]
    call_ea: int
    function_name: str
    function_start_ea: int
    related_strings: List[str] = field(default_factory=list)


@dataclass
class Finding:
    rule_id: str
    title: str
    family: str
    severity: Severity
    confidence: int
    summary: str = ""
    tags: List[str] = field(default_factory=list)
    addresses: List[int] = field(default_factory=list)
    evidence: List[Evidence] = field(default_factory=list)
    kind: Optional[FindingKind] = None
    malicious_category: Optional[MaliciousBehaviorCategory] = None
    overflow_kind: Optional[OverflowKind] = None
    lifetime_kind: Optional[LifetimeIssueKind] = None
    outer_function: Optional[str] = None
    primary_address: Optional[int] = None
    secondary_address: Optional[int] = None
    api_name: Optional[str] = None
    argument_text: Optional[str] = None
    behavior_description: Optional[str] = None
    memory_object_size: Optional[str] = None
    memory_region: Optional[str] = None
    lifetime_action: Optional[str] = None
    lifetime_description: Optional[str] = None
    overflow_expression: Optional[str] = None
    overflow_actual_size: Optional[str] = None


@dataclass
class ScanContext:
    metadata: BinaryMetadata
    imports: List[ImportSymbol] = field(default_factory=list)
    strings: List[StringReference] = field(default_factory=list)
    functions: List[FunctionSummary] = field(default_factory=list)
    api_calls: List[ApiCallSite] = field(default_factory=list)
    analysis: Optional[Any] = None
