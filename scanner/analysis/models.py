from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Set


@dataclass
class ResolvedValue:
    kind: str
    text: str
    value: Optional[int] = None
    data_ea: Optional[int] = None
    source_ea: Optional[int] = None
    function_arg_index: Optional[int] = None
    stack_member_name: Optional[str] = None
    stack_member_offset: Optional[int] = None
    stack_member_size: Optional[int] = None
    memory_region: Optional[str] = None
    pointer_key: Optional[str] = None
    pointer_offset: int = 0
    alloc_ea: Optional[int] = None
    alloc_size_text: Optional[str] = None

    def copy_with(self, **updates) -> "ResolvedValue":
        payload = {
            "kind": self.kind,
            "text": self.text,
            "value": self.value,
            "data_ea": self.data_ea,
            "source_ea": self.source_ea,
            "function_arg_index": self.function_arg_index,
            "stack_member_name": self.stack_member_name,
            "stack_member_offset": self.stack_member_offset,
            "stack_member_size": self.stack_member_size,
            "memory_region": self.memory_region,
            "pointer_key": self.pointer_key,
            "pointer_offset": self.pointer_offset,
            "alloc_ea": self.alloc_ea,
            "alloc_size_text": self.alloc_size_text,
        }
        payload.update(updates)
        return ResolvedValue(**payload)


@dataclass
class DirectCall:
    call_ea: int
    function_name: str
    function_start_ea: int
    target_name: str
    normalized_target: str
    target_ea: Optional[int] = None
    in_loop: bool = False
    call_count_in_function: int = 0
    related_strings: List[str] = field(default_factory=list)


@dataclass
class HeapAllocation:
    alloc_ea: int
    api_name: str
    size_text: str
    store_ea: Optional[int]
    pointer_key: str


@dataclass
class IntegerOverflowEvent:
    function_name: str
    function_start_ea: int
    operation_ea: int
    alloc_ea: int
    api_name: str
    expression_text: str
    actual_size_text: str


@dataclass
class SinkCall:
    api_name: str
    call_ea: int
    sink_function_name: str
    sink_function_start_ea: int
    outer_function_name: str
    outer_function_start_ea: int
    arguments: List[ResolvedValue] = field(default_factory=list)
    related_strings: List[str] = field(default_factory=list)
    in_loop: bool = False
    call_count_in_function: int = 0
    child_exits_quickly: bool = False


@dataclass
class DoubleFreeEvent:
    function_name: str
    function_start_ea: int
    first_free_ea: int
    second_free_ea: int
    pointer_key: str


@dataclass
class UafEvent:
    function_name: str
    function_start_ea: int
    alloc_ea: Optional[int]
    free_ea: int
    use_ea: int
    pointer_key: str
    use_description: str


@dataclass
class RawHeapWriteEvent:
    function_name: str
    function_start_ea: int
    write_ea: int
    alloc_ea: Optional[int]
    alloc_size_text: Optional[str]
    pointer_key: str
    write_description: str


@dataclass
class BlockInfo:
    start_ea: int
    end_ea: int
    succs: Set[int] = field(default_factory=set)
    preds: Set[int] = field(default_factory=set)


@dataclass
class FunctionInfo:
    function_name: str
    function_start_ea: int
    instructions: List[int] = field(default_factory=list)
    blocks: List[BlockInfo] = field(default_factory=list)
    loop_block_starts: Set[int] = field(default_factory=set)

    def block_instructions(self, block: BlockInfo) -> List[int]:
        return [ea for ea in self.instructions if block.start_ea <= ea < block.end_ea]


@dataclass
class BinaryAnalysis:
    supported: bool
    reason: str = ""
    sink_calls: List[SinkCall] = field(default_factory=list)
    direct_calls: List[DirectCall] = field(default_factory=list)
    double_frees: List[DoubleFreeEvent] = field(default_factory=list)
    uaf_events: List[UafEvent] = field(default_factory=list)
    raw_heap_writes: List[RawHeapWriteEvent] = field(default_factory=list)
    integer_overflows: List[IntegerOverflowEvent] = field(default_factory=list)

    def iter_sink_calls(self, api_names: Iterable[str]) -> List[SinkCall]:
        wanted = {name.lower() for name in api_names}
        return [item for item in self.sink_calls if item.api_name.lower() in wanted]


