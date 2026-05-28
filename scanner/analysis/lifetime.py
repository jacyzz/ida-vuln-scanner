from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Set, Tuple

from .constants import *
from .models import BlockInfo, DirectCall, DoubleFreeEvent, FunctionInfo, ResolvedValue, UafEvent


class LifetimeAnalysisMixin:
    def _detect_lifetime_issues(self) -> Tuple[List[DoubleFreeEvent], List[UafEvent]]:
        double_frees: List[DoubleFreeEvent] = []
        uaf_events: List[UafEvent] = []

        for func_start, calls in self.calls_by_function.items():
            info = self._get_function_info(func_start)
            if not info.blocks:
                self._detect_lifetime_linear(func_start, calls, info, double_frees, uaf_events)
                continue

            self._detect_lifetime_cfg(func_start, calls, info, double_frees, uaf_events)

        return double_frees, uaf_events

    def _detect_lifetime_linear(
        self,
        func_start: int,
        calls: Sequence[DirectCall],
        info: FunctionInfo,
        double_frees: List[DoubleFreeEvent],
        uaf_events: List[UafEvent],
    ) -> None:
        freed: Dict[str, Tuple[int, Optional[int]]] = {}
        seen_uaf: Set[Tuple[str, int]] = set()

        for ea in info.instructions:
            self._scan_lifetime_instruction(
                func_start,
                calls,
                info,
                ea,
                freed,
                seen_uaf,
                double_frees,
                uaf_events,
                emit=True,
            )

    def _detect_lifetime_cfg(
        self,
        func_start: int,
        calls: Sequence[DirectCall],
        info: FunctionInfo,
        double_frees: List[DoubleFreeEvent],
        uaf_events: List[UafEvent],
    ) -> None:
        block_map = {block.start_ea: block for block in info.blocks}
        if not block_map:
            self._detect_lifetime_linear(func_start, calls, info, double_frees, uaf_events)
            return

        block_in: Dict[int, Dict[str, Tuple[int, Optional[int]]]] = {}
        block_out: Dict[int, Dict[str, Tuple[int, Optional[int]]]] = {}
        entry_block = min(block_map.keys())
        worklist: List[int] = [entry_block]
        visited_count: Dict[int, int] = {}
        processed_blocks: Set[int] = set()
        max_visits = 3

        while worklist:
            block_start = worklist.pop(0)
            block = block_map.get(block_start)
            if block is None:
                continue

            visited_count[block_start] = visited_count.get(block_start, 0) + 1
            if visited_count[block_start] > max_visits:
                continue

            processed_blocks.add(block_start)
            entry_freed = self._merge_lifetime_predecessors(block, block_out)
            old_in = block_in.get(block_start)
            if old_in != entry_freed:
                block_in[block_start] = dict(entry_freed)

            freed = dict(entry_freed)
            for ea in info.block_instructions(block):
                self._scan_lifetime_instruction(
                    func_start,
                    calls,
                    info,
                    ea,
                    freed,
                    set(),
                    double_frees,
                    uaf_events,
                    emit=False,
                )

            old_out = block_out.get(block_start)
            if old_out == freed:
                continue

            block_out[block_start] = dict(freed)
            for succ in block.succs:
                if succ in block_map:
                    worklist.append(succ)

        seen_uaf: Set[Tuple[str, int]] = set()
        for block in info.blocks:
            if block.start_ea not in processed_blocks:
                continue
            freed = dict(block_in.get(block.start_ea, {}))
            for ea in info.block_instructions(block):
                self._scan_lifetime_instruction(
                    func_start,
                    calls,
                    info,
                    ea,
                    freed,
                    seen_uaf,
                    double_frees,
                    uaf_events,
                    emit=True,
                )

    def _merge_lifetime_predecessors(
        self,
        block: BlockInfo,
        block_out: Dict[int, Dict[str, Tuple[int, Optional[int]]]],
    ) -> Dict[str, Tuple[int, Optional[int]]]:
        if not block.preds:
            return {}

        pred_outs = [block_out[pred] for pred in block.preds if pred in block_out]
        if not pred_outs:
            return {}
        if len(pred_outs) == 1:
            return dict(pred_outs[0])

        common_keys = set(pred_outs[0].keys())
        for pred_out in pred_outs[1:]:
            common_keys &= set(pred_out.keys())
        return {key: pred_outs[0][key] for key in common_keys}

    def _scan_lifetime_instruction(
        self,
        func_start: int,
        calls: Sequence[DirectCall],
        info: FunctionInfo,
        ea: int,
        freed: Dict[str, Tuple[int, Optional[int]]],
        seen_uaf: Set[Tuple[str, int]],
        double_frees: List[DoubleFreeEvent],
        uaf_events: List[UafEvent],
        emit: bool,
    ) -> None:
        for key in self._written_local_keys(func_start, ea):
            freed.pop(key, None)

        call = self._call_by_ea(calls, ea)
        if call is not None:
            if call.normalized_target == "free":
                args = self._recover_call_arguments(func_start, call.call_ea, 1)
                value = args[0] if args else ResolvedValue(kind="unknown", text="unknown")
                key = self._value_pointer_key(value)
                if key:
                    previous = freed.get(key)
                    if previous is not None and emit:
                        double_frees.append(
                            DoubleFreeEvent(
                                function_name=info.function_name,
                                function_start_ea=func_start,
                                first_free_ea=previous[0],
                                second_free_ea=call.call_ea,
                                pointer_key=key,
                            )
                        )
                    freed[key] = (call.call_ea, value.alloc_ea)
                return

            if call.normalized_target in ALLOC_APIS:
                allocation = self.heap_allocations_by_call.get(call.call_ea)
                if allocation is not None:
                    freed.pop(allocation.pointer_key, None)
                return

            if emit:
                arg_count = CALL_ARG_COUNTS.get(call.normalized_target, 4)
                args = self._recover_call_arguments(func_start, call.call_ea, arg_count)
                for value in args:
                    key = self._value_pointer_key(value)
                    if key is None or key not in freed:
                        continue
                    identity = (key, call.call_ea)
                    if identity in seen_uaf:
                        continue
                    free_ea, alloc_ea = freed[key]
                    uaf_events.append(
                        UafEvent(
                            function_name=info.function_name,
                            function_start_ea=func_start,
                            alloc_ea=alloc_ea,
                            free_ea=free_ea,
                            use_ea=call.call_ea,
                            pointer_key=key,
                            use_description="指针释放后再次被作为API参数传递",
                        )
                    )
                    seen_uaf.add(identity)

        if not emit:
            return

        for key, use_description in self._detect_pointer_dereferences(func_start, ea):
            if key not in freed:
                continue
            identity = (key, ea)
            if identity in seen_uaf:
                continue
            free_ea, alloc_ea = freed[key]
            uaf_events.append(
                UafEvent(
                    function_name=info.function_name,
                    function_start_ea=func_start,
                    alloc_ea=alloc_ea,
                    free_ea=free_ea,
                    use_ea=ea,
                    pointer_key=key,
                    use_description=use_description,
                )
            )
            seen_uaf.add(identity)

    def _detect_pointer_dereferences(self, function_start_ea: int, ea: int) -> List[Tuple[str, str]]:
        results: List[Tuple[str, str]] = []
        if idc.print_insn_mnem(ea).lower() == "call":
            return results

        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, ea):
            return results

        func = ida_funcs.get_func(function_start_ea)
        if func is None:
            return results

        for opnum in range(2):
            op = insn.ops[opnum]
            if op.type not in {ida_ua.o_phrase, ida_ua.o_displ}:
                continue
            if self._stack_operand_info(func, ea, opnum) is not None:
                continue
            reg_name = self._base_register_from_operand(ea, opnum)
            if not reg_name:
                continue
            value = self._resolve_register_value(function_start_ea, ea, reg_name, 1)
            key = self._value_pointer_key(value)
            if key is None:
                continue
            results.append((key, "指针释放后再次被解引用或写入"))
        return results

