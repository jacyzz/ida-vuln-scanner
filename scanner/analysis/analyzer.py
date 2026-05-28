from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Set, Tuple

from ..ida_compat import log_message
from ..models import StringReference
from .constants import *
from .heap import HeapAnalysisMixin
from .lifetime import LifetimeAnalysisMixin
from .models import BinaryAnalysis, BlockInfo, DirectCall, FunctionInfo, HeapAllocation, ResolvedValue, SinkCall
from .resolver import ResolverMixin


class BinaryAnalyzer(HeapAnalysisMixin, LifetimeAnalysisMixin, ResolverMixin):
    def __init__(self, strings: Sequence[StringReference]):
        self.strings = list(strings)
        self.string_by_ea = {
            int(item.address): item.value
            for item in strings
            if item.address is not None
        }
        self.function_strings = self._build_function_string_index()
        self.function_info_cache: Dict[int, FunctionInfo] = {}
        self.direct_calls: List[DirectCall] = []
        self.calls_by_function: Dict[int, List[DirectCall]] = {}
        self.calls_by_target: Dict[int, List[DirectCall]] = {}
        self.heap_allocations_by_pointer: Dict[str, HeapAllocation] = {}
        self.heap_allocations_by_call: Dict[int, HeapAllocation] = {}

    def analyze(self) -> BinaryAnalysis:
        supported, reason = self._is_supported_environment()
        if not supported:
            log_message(reason)
            return BinaryAnalysis(supported=False, reason=reason)

        self._collect_direct_calls()
        self._collect_heap_allocations()
        sink_calls = self._collect_sink_calls()
        double_frees, uaf_events = self._detect_lifetime_issues()
        raw_heap_writes = self._detect_raw_heap_writes()
        integer_overflows = self._detect_integer_overflows()
        return BinaryAnalysis(
            supported=True,
            sink_calls=sink_calls,
            direct_calls=self.direct_calls,
            double_frees=double_frees,
            uaf_events=uaf_events,
            raw_heap_writes=raw_heap_writes,
            integer_overflows=integer_overflows,
        )

    def _is_supported_environment(self) -> Tuple[bool, str]:
        if not ANALYSIS_AVAILABLE:
            return False, "The advanced analysis layer is only available inside IDA."
        if not ida_ida.inf_is_32bit_exactly():
            return False, "This scanner currently targets 32-bit ELF binaries only."
        if ida_ida.inf_is_64bit():
            return False, "This scanner currently targets 32-bit ELF binaries only."
        if ida_ida.inf_get_filetype() != ida_ida.f_ELF:
            return False, "This scanner currently targets Linux ELF binaries only."
        if ida_ida.inf_get_procname().lower() != "metapc":
            return False, "This scanner currently targets 32-bit x86 ELF binaries only."
        return True, ""

    def _build_function_string_index(self) -> Dict[int, List[str]]:
        if not ANALYSIS_AVAILABLE:
            return {}

        index: Dict[int, List[str]] = {}
        seen = set()
        for item in self.strings:
            if item.address is None:
                continue
            for xref in idautils.XrefsTo(item.address, 0):
                func = ida_funcs.get_func(xref.frm)
                if func is None:
                    continue
                key = (int(func.start_ea), item.value)
                if key in seen:
                    continue
                seen.add(key)
                index.setdefault(int(func.start_ea), []).append(item.value[:160])
        return index

    def _collect_direct_calls(self) -> None:
        direct_calls: List[DirectCall] = []

        for func_start in idautils.Functions():
            func = ida_funcs.get_func(func_start)
            if func is None or (func.flags & ida_funcs.FUNC_LIB):
                continue

            info = self._get_function_info(int(func.start_ea))
            function_calls: List[DirectCall] = []
            for ea in info.instructions:
                call = self._resolve_direct_call(ea, info)
                if call is None:
                    continue
                function_calls.append(call)
                if call.target_ea is not None:
                    self.calls_by_target.setdefault(call.target_ea, []).append(call)

            counts: Dict[str, int] = {}
            for call in function_calls:
                counts[call.normalized_target] = counts.get(call.normalized_target, 0) + 1
            for call in function_calls:
                call.call_count_in_function = counts.get(call.normalized_target, 0)

            self.calls_by_function[info.function_start_ea] = function_calls
            direct_calls.extend(function_calls)

        self.direct_calls = direct_calls

    def _collect_sink_calls(self) -> List[SinkCall]:
        results: List[SinkCall] = []
        for call in self.direct_calls:
            if call.normalized_target not in MONITORED_APIS:
                continue
            results.extend(self._expand_sink_call(call))
        return results

    def _expand_sink_call(self, call: DirectCall) -> List[SinkCall]:
        arg_count = CALL_ARG_COUNTS.get(call.normalized_target, 0)
        local_args = self._recover_call_arguments(call.function_start_ea, call.call_ea, arg_count)
        local_context = SinkCall(
            api_name=call.normalized_target,
            call_ea=call.call_ea,
            sink_function_name=call.function_name,
            sink_function_start_ea=call.function_start_ea,
            outer_function_name=call.function_name,
            outer_function_start_ea=call.function_start_ea,
            arguments=local_args,
            related_strings=list(call.related_strings),
            in_loop=call.in_loop,
            call_count_in_function=call.call_count_in_function,
            child_exits_quickly=self._child_exits_quickly(call.function_start_ea, call.call_ea),
        )

        arg_indexes = {
            value.function_arg_index
            for value in local_args
            if value.kind == "function_arg" and value.function_arg_index is not None
        }
        if not arg_indexes:
            return [local_context]

        caller_contexts: List[SinkCall] = []
        for caller in self.calls_by_target.get(call.function_start_ea, [])[:MAX_WRAPPER_CALLERS]:
            caller_arg_count = max(arg_indexes) + 1
            caller_args = self._recover_call_arguments(
                caller.function_start_ea,
                caller.call_ea,
                caller_arg_count,
            )
            substituted = []
            improved = False
            for value in local_args:
                if value.kind == "function_arg" and value.function_arg_index is not None:
                    index = value.function_arg_index
                    if index < len(caller_args):
                        replacement = caller_args[index]
                        substituted.append(replacement)
                        if replacement.kind != "unknown":
                            improved = True
                        continue
                substituted.append(value)
            if not improved:
                continue
            caller_contexts.append(
                SinkCall(
                    api_name=call.normalized_target,
                    call_ea=call.call_ea,
                    sink_function_name=call.function_name,
                    sink_function_start_ea=call.function_start_ea,
                    outer_function_name=caller.function_name,
                    outer_function_start_ea=caller.function_start_ea,
                    arguments=substituted,
                    related_strings=list(dict.fromkeys(call.related_strings + caller.related_strings))[:8],
                    in_loop=call.in_loop,
                    call_count_in_function=call.call_count_in_function,
                    child_exits_quickly=self._child_exits_quickly(call.function_start_ea, call.call_ea),
                )
            )

        return caller_contexts or [local_context]

    def _get_function_info(self, function_start_ea: int) -> FunctionInfo:
        cached = self.function_info_cache.get(function_start_ea)
        if cached is not None:
            return cached

        func = ida_funcs.get_func(function_start_ea)
        if func is None:
            info = FunctionInfo(
                function_name="sub_{0:x}".format(function_start_ea),
                function_start_ea=function_start_ea,
            )
            self.function_info_cache[function_start_ea] = info
            return info

        instructions = [
            int(ea)
            for ea in idautils.FuncItems(function_start_ea)
            if ida_bytes.is_code(ida_bytes.get_flags(ea))
        ]
        blocks: List[BlockInfo] = []
        loop_block_starts: Set[int] = set()
        try:
            flowchart = ida_gdl.FlowChart(func)
            for block in flowchart:
                block_info = BlockInfo(
                    start_ea=int(block.start_ea),
                    end_ea=int(block.end_ea),
                    succs={int(succ.start_ea) for succ in block.succs()},
                    preds={int(pred.start_ea) for pred in block.preds()},
                )
                for succ in block.succs():
                    if int(succ.start_ea) <= int(block.start_ea):
                        loop_block_starts.add(int(block.start_ea))
                        loop_block_starts.add(int(succ.start_ea))
                blocks.append(block_info)
        except Exception:
            blocks = []
            loop_block_starts = set()

        info = FunctionInfo(
            function_name=ida_name.get_short_name(function_start_ea) or "sub_{0:x}".format(function_start_ea),
            function_start_ea=function_start_ea,
            instructions=instructions,
            blocks=blocks,
            loop_block_starts=loop_block_starts,
        )
        self.function_info_cache[function_start_ea] = info
        return info

    def _resolve_direct_call(self, ea: int, info: FunctionInfo) -> Optional[DirectCall]:
        if idc.print_insn_mnem(ea).lower() != "call":
            return None

        target_ea = None
        refs = [int(ref) for ref in idautils.CodeRefsFrom(ea, 0)]
        if refs:
            target_ea = refs[0]
        if target_ea is None:
            return None

        target_name = ida_name.get_short_name(target_ea) or ida_funcs.get_func_name(target_ea)
        if not target_name:
            target_name = "sub_{0:x}".format(target_ea)
        normalized = self._normalize_api_name(target_name)
        return DirectCall(
            call_ea=ea,
            function_name=info.function_name,
            function_start_ea=info.function_start_ea,
            target_name=target_name,
            normalized_target=normalized,
            target_ea=target_ea,
            in_loop=self._is_ea_in_loop_block(info, ea),
            related_strings=self.function_strings.get(info.function_start_ea, [])[:8],
        )

    def _normalize_api_name(self, name: str) -> str:
        normalized = name.strip()
        if "@plt" in normalized:
            normalized = normalized.split("@plt", 1)[0]
        if "@@" in normalized:
            normalized = normalized.split("@@", 1)[0]
        for prefix in ("j_", "__imp_", "sym.imp.", "imp.", ".", "_"):
            while normalized.startswith(prefix):
                normalized = normalized[len(prefix):]
        for prefix in ("__isoc99_", "__libc_"):
            if normalized.startswith(prefix):
                normalized = normalized[len(prefix):]
        if normalized.endswith("_chk"):
            normalized = normalized[:-4]
        if normalized.endswith("_plt"):
            normalized = normalized[:-4]
        return normalized.lower()

    def _is_ea_in_loop_block(self, info: FunctionInfo, ea: int) -> bool:
        for block in info.blocks:
            if block.start_ea <= ea < block.end_ea:
                return block.start_ea in info.loop_block_starts
        return False

    def _child_exits_quickly(self, function_start_ea: int, call_ea: int) -> bool:
        info = self._get_function_info(function_start_ea)
        instructions = info.instructions
        if call_ea not in instructions:
            return False
        index = instructions.index(call_ea)
        if self._sequence_has_fast_exit(instructions[index + 1 : index + 13], info):
            return True
        if self._has_exit_without_wait(function_start_ea, call_ea):
            return True

        for block in info.blocks:
            if not (block.start_ea <= call_ea < block.end_ea):
                continue
            for succ_start in block.succs:
                succ_insns = [
                    ea
                    for ea in instructions
                    if succ_start <= ea < self._block_end(info, succ_start)
                ][:8]
                if self._sequence_has_fast_exit(succ_insns, info):
                    return True
        return False

    def _has_exit_without_wait(self, function_start_ea: int, call_ea: int) -> bool:
        later_calls = [
            call
            for call in self.calls_by_function.get(function_start_ea, [])
            if call.call_ea > call_ea
        ]
        if not later_calls:
            return False
        if any(call.normalized_target in WAIT_APIS for call in later_calls):
            return False
        exit_calls = [call for call in later_calls if call.normalized_target in EXIT_APIS]
        if not exit_calls:
            return False
        substantive_calls = [
            call
            for call in later_calls
            if call.normalized_target not in EXIT_APIS and call.normalized_target not in WAIT_APIS
        ]
        return len(substantive_calls) <= 2

    def _block_end(self, info: FunctionInfo, block_start: int) -> int:
        for block in info.blocks:
            if block.start_ea == block_start:
                return block.end_ea
        return block_start

    def _sequence_has_fast_exit(self, eas: Sequence[int], info: FunctionInfo) -> bool:
        substantial = 0
        for ea in eas:
            call = self._resolve_direct_call(ea, info)
            if call is not None and call.normalized_target in EXIT_APIS:
                return substantial <= 4
            if idc.print_insn_mnem(ea).lower() not in NON_SUBSTANTIVE_MNEMONICS:
                substantial += 1
        return False

    def _call_by_ea(self, calls: Sequence[DirectCall], ea: int) -> Optional[DirectCall]:
        for call in calls:
            if call.call_ea == ea:
                return call
        return None

    def _value_pointer_key(self, value: ResolvedValue) -> Optional[str]:
        if value.pointer_key:
            return value.pointer_key
        if value.alloc_ea is not None:
            return "alloc:{0:x}".format(value.alloc_ea)
        return None



def analyze_binary(strings: Sequence[StringReference]) -> BinaryAnalysis:
    analyzer = BinaryAnalyzer(strings)
    return analyzer.analyze()
