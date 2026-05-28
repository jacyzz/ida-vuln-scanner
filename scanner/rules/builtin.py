from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Sequence, Set

from ..analysis import (
    BACKDOOR_PATTERNS,
    BUFFER_DEST_INDEX,
    BUFFER_LENGTH_INDEX,
    CRITICAL_PATH_PREFIXES,
    PROTECTION_PATHS,
    PROTECTION_PATTERNS,
    BinaryAnalysis,
    IntegerOverflowEvent,
    ResolvedValue,
    SinkCall,
)
from ..config import ScanConfig
from ..models import (
    Evidence,
    Finding,
    FindingKind,
    LifetimeIssueKind,
    MaliciousBehaviorCategory,
    OverflowKind,
    ScanContext,
    Severity,
)
from .base import Rule


WAIT_CALLS = {"wait", "waitpid", "waitid", "wait3", "wait4"}


def _analysis(context: ScanContext) -> Optional[BinaryAnalysis]:
    analysis = context.analysis
    if analysis is None or not getattr(analysis, "supported", False):
        return None
    return analysis


def _iter_texts(call: SinkCall) -> Iterable[str]:
    for argument in call.arguments:
        if argument.text:
            yield argument.text
    for value in call.related_strings:
        if value:
            yield value


def _match_prefix(texts: Iterable[str], prefixes: Sequence[str]) -> Optional[str]:
    lowered_prefixes = tuple(prefix.lower() for prefix in prefixes)
    for text in texts:
        lowered = text.lower()
        if any(prefix in lowered for prefix in lowered_prefixes):
            return text
    return None


def _match_pattern(texts: Iterable[str], patterns) -> Optional[str]:
    for text in texts:
        for pattern in patterns:
            if pattern.search(text):
                return text
    return None


def _basename(text: str) -> str:
    normalized = text.strip().strip("\"'")
    if not normalized:
        return ""
    return normalized.rstrip("/").split("/")[-1]


def _is_script_path(text: str) -> bool:
    lowered = text.strip().strip("\"'").lower()
    return lowered.endswith(".sh") or lowered.startswith("./") and ".sh" in lowered


def _function_calls(analysis: BinaryAnalysis, function_start_ea: int):
    return [call for call in analysis.direct_calls if call.function_start_ea == function_start_ea]


def _int_from_text(text: Optional[str]) -> Optional[int]:
    if not text:
        return None
    normalized = text.strip().lower()
    normalized = normalized.rstrip("u").rstrip("l")
    if normalized.endswith("h"):
        try:
            return int(normalized[:-1], 16)
        except Exception:
            return None
    try:
        return int(normalized, 0)
    except Exception:
        return None


def _first_stack_or_heap(argument: ResolvedValue) -> Optional[OverflowKind]:
    if argument.memory_region == "栈" or argument.kind == "stack_buffer":
        return OverflowKind.STACK
    if argument.memory_region == "堆" or argument.kind == "heap_allocation":
        return OverflowKind.HEAP
    return None


def _format_size(argument: ResolvedValue) -> str:
    if argument.stack_member_size not in (None, 0, -1):
        return str(argument.stack_member_size)
    if argument.alloc_size_text:
        return argument.alloc_size_text
    return "未知"


def _make_malicious_finding(
    rule_id: str,
    call: SinkCall,
    category: MaliciousBehaviorCategory,
    severity: Severity,
    confidence: int,
    matched_text: str,
    description: str,
) -> Finding:
    evidence = [Evidence(kind="api_call", message=call.api_name, address=call.call_ea)]
    if matched_text:
        evidence.append(Evidence(kind="string", message=matched_text))
    return Finding(
        rule_id=rule_id,
        title=category.value,
        family="malware",
        severity=severity,
        confidence=confidence,
        tags=["linux-elf", "x86", "32-bit"],
        addresses=[call.call_ea],
        evidence=evidence,
        kind=FindingKind.MALICIOUS_BEHAVIOR,
        malicious_category=category,
        outer_function=call.outer_function_name,
        primary_address=call.call_ea,
        api_name=call.api_name,
        argument_text=matched_text or "未静态恢复参数",
        behavior_description=description,
    )


def _make_overflow_finding(
    rule_id: str,
    call: SinkCall,
    overflow_kind: OverflowKind,
    argument: ResolvedValue,
) -> Finding:
    return Finding(
        rule_id=rule_id,
        title=overflow_kind.value,
        family="vulnerability",
        severity=Severity.HIGH,
        confidence=75,
        tags=["linux-elf", "x86", "32-bit", "memory-corruption"],
        addresses=[call.call_ea],
        evidence=[Evidence(kind="api_call", message=call.api_name, address=call.call_ea)],
        kind=FindingKind.BUFFER_OVERFLOW,
        overflow_kind=overflow_kind,
        outer_function=call.outer_function_name,
        primary_address=call.call_ea,
        api_name=call.api_name,
        memory_object_size=_format_size(argument),
        memory_region="栈" if overflow_kind == OverflowKind.STACK else "堆",
    )


class SystemFileRule(Rule):
    rule_id = "mal.system_path_operation"
    title = "System file deletion or modification"
    family = "malware"

    apis = {"remove", "unlink", "unlinkat", "fopen", "fwrite", "open", "openat", "rename", "chmod", "execve", "execl"}

    def evaluate(self, context: ScanContext) -> List[Finding]:
        analysis = _analysis(context)
        if analysis is None:
            return []

        findings = []
        emitted: Set[tuple] = set()
        for call in analysis.iter_sink_calls(self.apis):
            matched = _match_prefix(_iter_texts(call), CRITICAL_PATH_PREFIXES)
            if not matched:
                continue
            emitted.add((call.outer_function_start_ea, call.call_ea, matched))
            findings.append(
                _make_malicious_finding(
                    self.rule_id,
                    call,
                    MaliciousBehaviorCategory.FILE_DELETE_OR_MODIFY,
                    Severity.HIGH,
                    80,
                    matched,
                    "对系统关键路径下的文件执行删除、修改或执行操作",
                )
            )
        findings.extend(self._detect_script_execution_chains(analysis, emitted))
        return findings

    def _detect_script_execution_chains(
        self,
        analysis: BinaryAnalysis,
        emitted: Set[tuple],
    ) -> List[Finding]:
        findings: List[Finding] = []
        grouped: Dict[int, List[SinkCall]] = {}
        for call in analysis.sink_calls:
            grouped.setdefault(call.outer_function_start_ea, []).append(call)

        for calls in grouped.values():
            renamed_scripts = {
                _basename(call.arguments[1].text): call.arguments[1].text
                for call in calls
                if call.api_name == "rename"
                and len(call.arguments) >= 2
                and _is_script_path(call.arguments[1].text)
            }
            chmod_scripts = {
                _basename(call.arguments[0].text): call.arguments[0].text
                for call in calls
                if call.api_name == "chmod"
                and call.arguments
                and _is_script_path(call.arguments[0].text)
            }
            if not renamed_scripts and not chmod_scripts:
                continue

            exec_calls = [
                call
                for call in calls
                if call.api_name in {"system", "popen", "execve", "execl"}
                and call.arguments
                and _is_script_path(call.arguments[0].text)
            ]
            for exec_call in exec_calls:
                exec_name = _basename(exec_call.arguments[0].text)
                if exec_name not in renamed_scripts and exec_name not in chmod_scripts:
                    continue
                identity = (exec_call.outer_function_start_ea, exec_call.call_ea, exec_call.arguments[0].text)
                if identity in emitted:
                    continue
                findings.append(
                    _make_malicious_finding(
                        self.rule_id,
                        exec_call,
                        MaliciousBehaviorCategory.FILE_DELETE_OR_MODIFY,
                        Severity.HIGH,
                        82,
                        exec_call.arguments[0].text,
                        "对目标文件完成重命名或权限修改后继续执行脚本，形成文件修改与执行链路",
                    )
                )
                emitted.add(identity)
        return findings


class BackdoorRule(Rule):
    rule_id = "mal.backdoor_listener"
    title = "Backdoor enablement"
    family = "malware"

    apis = {"system", "popen", "execve", "execl"}

    def evaluate(self, context: ScanContext) -> List[Finding]:
        analysis = _analysis(context)
        if analysis is None:
            return []

        findings = []
        for call in analysis.iter_sink_calls(self.apis):
            matched = _match_pattern(_iter_texts(call), BACKDOOR_PATTERNS)
            if not matched:
                continue
            findings.append(
                _make_malicious_finding(
                    self.rule_id,
                    call,
                    MaliciousBehaviorCategory.OPEN_BACKDOOR,
                    Severity.HIGH,
                    85,
                    matched,
                    "通过监听端口命令建立本地监听或反弹通道，形成后门入口",
                )
            )
        return findings


class ZombieRule(Rule):
    rule_id = "mal.zombie_process"
    title = "Zombie process creation"
    family = "malware"

    apis = {"fork", "vfork", "clone"}

    def evaluate(self, context: ScanContext) -> List[Finding]:
        analysis = _analysis(context)
        if analysis is None:
            return []

        findings = []
        for call in analysis.iter_sink_calls(self.apis):
            if not (call.in_loop or call.call_count_in_function > 10):
                continue
            if not (call.child_exits_quickly or self._looks_like_zombie_loop(analysis, call)):
                continue
            findings.append(
                _make_malicious_finding(
                    self.rule_id,
                    call,
                    MaliciousBehaviorCategory.ZOMBIE_PROCESS,
                    Severity.MEDIUM,
                    70,
                    "fork/vfork/clone",
                    "在循环或高频分支中反复派生子进程，且子进程分支快速退出而无实体逻辑，具备制造僵尸进程特征",
                )
            )
        return findings

    def _looks_like_zombie_loop(self, analysis: BinaryAnalysis, call: SinkCall) -> bool:
        direct_calls = _function_calls(analysis, call.sink_function_start_ea)
        later_calls = [item for item in direct_calls if item.call_ea > call.call_ea]
        if not later_calls:
            return False
        if any(item.normalized_target in WAIT_CALLS for item in direct_calls):
            return False
        if not any(item.normalized_target in {"exit", "_exit"} for item in later_calls):
            return False
        non_trivial_calls = [
            item
            for item in later_calls
            if item.normalized_target not in {"exit", "_exit", "getpid"}
        ]
        return len(non_trivial_calls) <= 2


class DisableProtectionRule(Rule):
    rule_id = "mal.disable_protection"
    title = "Disable system protection"
    family = "malware"

    apis = {"system", "popen", "open", "openat", "fopen", "fwrite"}

    def evaluate(self, context: ScanContext) -> List[Finding]:
        analysis = _analysis(context)
        if analysis is None:
            return []

        findings = []
        for call in analysis.iter_sink_calls(self.apis):
            matched = _match_pattern(_iter_texts(call), PROTECTION_PATTERNS)
            if matched is None:
                matched = _match_prefix(_iter_texts(call), PROTECTION_PATHS)
            if matched is None:
                continue
            findings.append(
                _make_malicious_finding(
                    self.rule_id,
                    call,
                    MaliciousBehaviorCategory.DISABLE_PROTECTION,
                    Severity.HIGH,
                    85,
                    matched,
                    "关闭 SELinux、关闭地址随机化或禁用本机防火墙等系统保护机制",
                )
            )
        return findings


class BufferOverflowRule(Rule):
    rule_id = "vul.buffer_overflow"
    title = "Buffer overflow"
    family = "vulnerability"

    apis = {"strcpy", "strncpy", "sprintf", "strcat", "memcpy", "gets", "read", "recv"}
    unbounded = {"strcpy", "sprintf", "strcat", "gets"}

    def evaluate(self, context: ScanContext) -> List[Finding]:
        analysis = _analysis(context)
        if analysis is None:
            return []

        findings = []
        for call in analysis.iter_sink_calls(self.apis):
            dest_index = BUFFER_DEST_INDEX.get(call.api_name)
            if dest_index is None or dest_index >= len(call.arguments):
                continue
            dest = call.arguments[dest_index]
            overflow_kind = _first_stack_or_heap(dest)
            if overflow_kind is None:
                continue
            if not self._is_overflow_candidate(call, dest):
                continue
            findings.append(_make_overflow_finding(self.rule_id, call, overflow_kind, dest))
        for event in analysis.raw_heap_writes:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title=OverflowKind.HEAP.value,
                    family="vulnerability",
                    severity=Severity.HIGH,
                    confidence=88,
                    tags=["linux-elf", "x86", "32-bit", "memory-corruption"],
                    addresses=[event.write_ea],
                    evidence=[
                        Evidence(kind="instruction", message=event.write_description, address=event.write_ea),
                    ],
                    kind=FindingKind.BUFFER_OVERFLOW,
                    overflow_kind=OverflowKind.HEAP,
                    outer_function=event.function_name,
                    primary_address=event.write_ea,
                    api_name="直接内存写入",
                    memory_object_size=event.alloc_size_text or "未知",
                    memory_region="堆",
                )
            )
        return findings

    def _is_overflow_candidate(self, call: SinkCall, dest: ResolvedValue) -> bool:
        if call.api_name in self.unbounded:
            return True

        length_index = BUFFER_LENGTH_INDEX.get(call.api_name)
        if length_index is None or length_index >= len(call.arguments):
            return False
        length_value = call.arguments[length_index]
        dest_size = _int_from_text(_format_size(dest))
        transfer_size = _int_from_text(length_value.text)
        if dest_size is None or transfer_size is None:
            return self._is_unbounded_length_candidate(call, dest, length_value, dest_size)
        return transfer_size > dest_size

    def _is_unbounded_length_candidate(
        self,
        call: SinkCall,
        dest: ResolvedValue,
        length_value: ResolvedValue,
        dest_size: Optional[int],
    ) -> bool:
        if call.api_name in {"read", "recv"}:
            return True
        if dest_size is None:
            return False
        if length_value.kind in {"unknown", "computed", "memory", "function_arg", "local_slot"}:
            return dest.memory_region == "栈" or dest_size <= 128
        return False


class DoubleFreeRule(Rule):
    rule_id = "vul.double_free"
    title = "Double Free"
    family = "vulnerability"

    def evaluate(self, context: ScanContext) -> List[Finding]:
        analysis = _analysis(context)
        if analysis is None:
            return []

        findings = []
        for event in analysis.double_frees:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="Double Free",
                    family="vulnerability",
                    severity=Severity.HIGH,
                    confidence=85,
                    tags=["linux-elf", "x86", "32-bit", "double-free"],
                    addresses=[event.first_free_ea, event.second_free_ea],
                    evidence=[
                        Evidence(kind="free", message="first free", address=event.first_free_ea),
                        Evidence(kind="free", message="second free", address=event.second_free_ea),
                    ],
                    kind=FindingKind.LIFETIME_ISSUE,
                    lifetime_kind=LifetimeIssueKind.DOUBLE_FREE,
                    outer_function=event.function_name,
                    primary_address=event.first_free_ea,
                    secondary_address=event.second_free_ea,
                    lifetime_action="二次释放",
                    lifetime_description="针对同一内存进行了两次释放",
                )
            )
        return findings


class UafRule(Rule):
    rule_id = "vul.use_after_free"
    title = "Use After Free"
    family = "vulnerability"

    def evaluate(self, context: ScanContext) -> List[Finding]:
        analysis = _analysis(context)
        if analysis is None:
            return []

        findings = []
        for event in analysis.uaf_events:
            if event.alloc_ea is not None:
                description = "指针最初分配于 {0}，释放后再次被API调用或解引用".format(hex(event.alloc_ea))
            else:
                description = event.use_description
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="UAF",
                    family="vulnerability",
                    severity=Severity.HIGH,
                    confidence=80,
                    tags=["linux-elf", "x86", "32-bit", "uaf"],
                    addresses=[event.free_ea, event.use_ea],
                    evidence=[
                        Evidence(kind="free", message="free", address=event.free_ea),
                        Evidence(kind="use", message=event.use_description, address=event.use_ea),
                    ],
                    kind=FindingKind.LIFETIME_ISSUE,
                    lifetime_kind=LifetimeIssueKind.UAF,
                    outer_function=event.function_name,
                    primary_address=event.free_ea,
                    secondary_address=event.use_ea,
                    lifetime_action="违规使用",
                    lifetime_description=description,
                )
            )
        return findings


class IntegerOverflowRule(Rule):
    rule_id = "vul.integer_overflow"
    title = "Integer overflow in allocation size"
    family = "vulnerability"

    def evaluate(self, context: ScanContext) -> List[Finding]:
        analysis = _analysis(context)
        if analysis is None:
            return []

        findings = []
        for event in analysis.integer_overflows:
            findings.append(
                Finding(
                    rule_id=self.rule_id,
                    title="整数溢出",
                    family="vulnerability",
                    severity=Severity.HIGH,
                    confidence=85,
                    tags=["linux-elf", "x86", "32-bit", "integer-overflow"],
                    addresses=[event.operation_ea, event.alloc_ea],
                    evidence=[
                        Evidence(
                            kind="overflow",
                            message="表达式 {0} 在32位下溢出".format(event.expression_text),
                            address=event.operation_ea,
                        ),
                        Evidence(
                            kind="allocation",
                            message="{0} 实际分配 {1} 字节".format(event.api_name, event.actual_size_text),
                            address=event.alloc_ea,
                        ),
                    ],
                    kind=FindingKind.INTEGER_OVERFLOW,
                    outer_function=event.function_name,
                    primary_address=event.operation_ea,
                    secondary_address=event.alloc_ea,
                    api_name=event.api_name,
                    overflow_expression=event.expression_text,
                    overflow_actual_size=event.actual_size_text,
                )
            )
        return findings


def build_default_rules(config: ScanConfig) -> List[Rule]:
    rules: List[Rule] = []

    if config.enable_malware_rules:
        rules.extend(
            [
                SystemFileRule(),
                BackdoorRule(),
                ZombieRule(),
                DisableProtectionRule(),
            ]
        )

    if config.enable_vulnerability_rules:
        rules.extend(
            [
                BufferOverflowRule(),
                DoubleFreeRule(),
                UafRule(),
                IntegerOverflowRule(),
            ]
        )

    return rules
