from __future__ import annotations

from typing import Dict, List, Optional, Sequence, Set, Tuple

from .constants import *
from .models import DirectCall, FunctionInfo, HeapAllocation, IntegerOverflowEvent, RawHeapWriteEvent, ResolvedValue


class HeapAnalysisMixin:
    def _collect_heap_allocations(self) -> None:
        self.heap_allocations_by_pointer = {}
        self.heap_allocations_by_call = {}

        for call in self.direct_calls:
            if call.normalized_target not in ALLOC_APIS:
                continue

            args = self._recover_call_arguments(
                call.function_start_ea,
                call.call_ea,
                CALL_ARG_COUNTS.get(call.normalized_target, 1),
            )
            size_text = self._format_allocation_size(call.normalized_target, args)
            fallback_key = "heap:{0:x}:{1:x}".format(call.function_start_ea, call.call_ea)
            fallback = HeapAllocation(
                alloc_ea=call.call_ea,
                api_name=call.normalized_target,
                size_text=size_text,
                store_ea=None,
                pointer_key=fallback_key,
            )
            self.heap_allocations_by_call[call.call_ea] = fallback

            info = self._get_function_info(call.function_start_ea)
            for store_ea, pointer_key in self._find_allocation_stores(call, info):
                self.heap_allocations_by_pointer[pointer_key] = HeapAllocation(
                    alloc_ea=call.call_ea,
                    api_name=call.normalized_target,
                    size_text=size_text,
                    store_ea=store_ea,
                    pointer_key=pointer_key,
                )

    def _find_allocation_stores(
        self,
        call: DirectCall,
        info: FunctionInfo,
    ) -> List[Tuple[int, str]]:
        if call.call_ea not in info.instructions:
            return []

        func = ida_funcs.get_func(call.function_start_ea)
        if func is None:
            return []

        stores: List[Tuple[int, str]] = []
        tracked_regs: Set[str] = {"eax"}
        start_index = info.instructions.index(call.call_ea) + 1

        for ea in info.instructions[start_index : start_index + 16]:
            mnem = idc.print_insn_mnem(ea).lower()
            if mnem == "call":
                break

            stack_info = self._stack_operand_info(func, ea, 0)
            source_reg = self._operand_register_family_from_text(ea, 1)
            if stack_info is not None and not stack_info["is_arg"] and source_reg in tracked_regs:
                stores.append((ea, str(stack_info["pointer_key"])))

            dest_reg = self._operand_register_family_from_text(ea, 0)
            if dest_reg is None:
                continue
            if mnem == "mov" and source_reg in tracked_regs:
                tracked_regs.add(dest_reg)
            elif self._instruction_writes_register(ea, dest_reg):
                tracked_regs.discard(dest_reg)
            if not tracked_regs:
                break

        return stores

    def _allocation_value(self, allocation: HeapAllocation, source_ea: int) -> ResolvedValue:
        return ResolvedValue(
            kind="heap_allocation",
            text="{0}({1})".format(allocation.api_name, allocation.size_text),
            source_ea=source_ea,
            pointer_key=allocation.pointer_key,
            alloc_ea=allocation.alloc_ea,
            alloc_size_text=allocation.size_text,
            memory_region="堆",
        )

    def _heap_allocation_for_pointer(
        self,
        pointer_key: Optional[str],
        before_ea: int,
    ) -> Optional[HeapAllocation]:
        if pointer_key is None:
            return None
        allocation = self.heap_allocations_by_pointer.get(pointer_key)
        if allocation is None or allocation.store_ea is None:
            return allocation
        if allocation.store_ea >= before_ea:
            return None
        return allocation

    def _stack_slot_overwritten_after(
        self,
        function_start_ea: int,
        pointer_key: str,
        after_ea: int,
        before_ea: int,
    ) -> bool:
        info = self._get_function_info(function_start_ea)
        for ea in info.instructions:
            if ea <= after_ea or ea >= before_ea:
                continue
            if pointer_key in self._written_local_keys(function_start_ea, ea):
                return True
        return False

    def _format_allocation_size(
        self,
        api_name: str,
        args: Sequence[ResolvedValue],
    ) -> str:
        if api_name == "malloc" and args:
            return args[0].text
        if api_name == "calloc" and len(args) >= 2:
            return "{0}*{1}".format(args[0].text, args[1].text)
        if api_name == "aligned_alloc" and len(args) >= 2:
            return args[1].text
        return "未知"

    def _detect_integer_overflows(self) -> List[IntegerOverflowEvent]:
        results: List[IntegerOverflowEvent] = []
        seen: Set[Tuple[int, int]] = set()

        for call in self.direct_calls:
            if call.normalized_target not in ALLOC_APIS:
                continue
            if call.normalized_target == "malloc":
                argument_indexes = [0]
            elif call.normalized_target == "calloc":
                argument_indexes = [0, 1]
            else:
                argument_indexes = [1]

            for arg_index in argument_indexes:
                overflow = self._trace_allocation_argument_overflow(call, arg_index)
                if overflow is None:
                    continue
                operation_ea, expression_text = overflow
                identity = (call.call_ea, operation_ea)
                if identity in seen:
                    continue
                seen.add(identity)
                allocation = self.heap_allocations_by_call.get(call.call_ea)
                results.append(
                    IntegerOverflowEvent(
                        function_name=call.function_name,
                        function_start_ea=call.function_start_ea,
                        operation_ea=operation_ea,
                        alloc_ea=call.call_ea,
                        api_name=call.normalized_target,
                        expression_text=expression_text,
                        actual_size_text=allocation.size_text if allocation is not None else "未知",
                    )
                )

        return results

    def _trace_allocation_argument_overflow(
        self,
        call: DirectCall,
        arg_index: int,
    ) -> Optional[Tuple[int, str]]:
        push_index = 0
        for ea in self._iter_backward(call.function_start_ea, call.call_ea):
            mnem = idc.print_insn_mnem(ea).lower()
            if mnem == "call":
                break
            if mnem != "push":
                continue
            if push_index == arg_index:
                reg_name = self._operand_register_family_from_text(ea, 0)
                if reg_name is not None:
                    return self._trace_register_overflow_expression(
                        call.function_start_ea, ea, reg_name, 0,
                    )
                # push operand is a stack variable (e.g. push [ebp+size]):
                # back-trace through the stack slot to find the source register
                # that was stored into it, then follow that register.
                return self._trace_stack_argument_overflow(
                    call.function_start_ea, ea,
                )
            push_index += 1
        return None

    def _trace_stack_argument_overflow(
        self,
        function_start_ea: int,
        push_ea: int,
    ) -> Optional[Tuple[int, str]]:
        """Back-trace a push [ebp+var] through the stack slot to the overflow op."""
        func = ida_funcs.get_func(function_start_ea)
        if func is None:
            return None

        stack_info = self._stack_operand_info(func, push_ea, 0)
        if stack_info is None:
            return None

        frame_offset = stack_info["frame_offset"]
        pointer_key = stack_info["pointer_key"]

        # Walk backward from the push to find the mov that wrote to this slot
        for ea in self._iter_backward(function_start_ea, push_ea):
            if not self._instruction_writes_stack_member(
                function_start_ea, ea, frame_offset, pointer_key,
            ):
                continue
            mnem = idc.print_insn_mnem(ea).lower()
            if mnem not in {"mov", "lea"}:
                break
            # Found "mov [ebp+size], reg" – get the source register
            source_reg = self._operand_register_family_from_text(ea, 1)
            if source_reg is not None:
                return self._trace_register_overflow_expression(
                    function_start_ea, ea, source_reg, 0,
                )
            break

        return None

    def _trace_register_overflow_expression(
        self,
        function_start_ea: int,
        before_ea: int,
        reg_name: str,
        depth: int,
    ) -> Optional[Tuple[int, str]]:
        if depth >= MAX_TRACE_DEPTH:
            return None

        for ea in self._iter_backward(function_start_ea, before_ea):
            mnem = idc.print_insn_mnem(ea).lower()
            if not self._instruction_writes_register(ea, reg_name):
                continue

            if mnem in {"shl", "sal"}:
                base = self._resolve_register_value(function_start_ea, ea, reg_name, depth + 1)
                shift = self._resolve_operand_value(function_start_ea, ea, 1, depth + 1)
                if shift.value is None:
                    return None
                if base.value is None:
                    base = self._resolve_arg_from_callers(function_start_ea, base)
                if base.value is None:
                    return None
                multiplier = 1 << int(shift.value)
                return self._overflow_from_product(ea, base.value, multiplier, "{0}<<{1}".format(base.text, shift.text))

            if mnem == "imul":
                immediate_values = []
                for opnum in range(1, 3):
                    value = self._resolve_operand_value(function_start_ea, ea, opnum, depth + 1)
                    if value.value is not None:
                        immediate_values.append(value.value)
                if immediate_values:
                    multiplier = immediate_values[-1]
                    base = self._resolve_register_value(function_start_ea, ea, reg_name, depth + 1)
                    if base.value is None:
                        base = self._resolve_arg_from_callers(function_start_ea, base)
                    if base.value is not None:
                        return self._overflow_from_product(
                            ea,
                            base.value,
                            multiplier,
                            "{0}*{1}".format(base.text, hex(multiplier)),
                        )
                return None

            if mnem == "mov":
                source_reg = self._operand_register_family_from_text(ea, 1)
                if source_reg is not None:
                    return self._trace_register_overflow_expression(function_start_ea, ea, source_reg, depth + 1)
                return None

            return None

        return None

    def _overflow_from_product(
        self,
        ea: int,
        left: int,
        right: int,
        expression_text: str,
    ) -> Optional[Tuple[int, str]]:
        signed_limit = POINTER_SIGN_BIT - 1
        unsigned_limit = POINTER_MASK
        logical = int(left) * int(right)
        if logical <= signed_limit and logical <= unsigned_limit:
            return None
        wrapped = logical & POINTER_MASK
        return ea, "{0} -> {1}".format(expression_text, hex(wrapped))

    def _resolve_arg_from_callers(
        self,
        function_start_ea: int,
        value: ResolvedValue,
    ) -> ResolvedValue:
        if value.kind != "function_arg" or value.function_arg_index is None:
            return value
        arg_index = value.function_arg_index
        for caller in self.calls_by_target.get(function_start_ea, [])[:MAX_WRAPPER_CALLERS]:
            caller_args = self._recover_call_arguments(
                caller.function_start_ea, caller.call_ea, arg_index + 1,
            )
            if arg_index < len(caller_args) and caller_args[arg_index].value is not None:
                return caller_args[arg_index]
        return value

    def _detect_raw_heap_writes(self) -> List[RawHeapWriteEvent]:
        results: List[RawHeapWriteEvent] = []
        seen: Set[Tuple[int, str, int]] = set()

        for func_start in idautils.Functions():
            info = self._get_function_info(int(func_start))
            for ea in info.instructions:
                if not self._instruction_writes_memory(int(func_start), ea):
                    continue
                reg_name = self._base_register_from_operand(ea, 0)
                if not reg_name:
                    continue
                value = self._resolve_register_value(int(func_start), ea, reg_name, 1)
                if value.memory_region != "堆":
                    continue
                pointer_key = self._value_pointer_key(value)
                if pointer_key is None:
                    continue
                total_offset = value.pointer_offset + self._operand_displacement(ea, 0)
                alloc_size = self._parse_numeric_text(value.alloc_size_text)
                write_size = self._memory_write_size(ea)
                if total_offset >= 0 and (alloc_size is None or total_offset + write_size <= alloc_size):
                    continue
                identity = (ea, pointer_key, total_offset)
                if identity in seen:
                    continue
                seen.add(identity)
                results.append(
                    RawHeapWriteEvent(
                        function_name=info.function_name,
                        function_start_ea=int(func_start),
                        write_ea=ea,
                        alloc_ea=value.alloc_ea,
                        alloc_size_text=value.alloc_size_text,
                        pointer_key=pointer_key,
                        write_description="直接写入堆指针偏移 {0}，写入大小 {1}".format(total_offset, write_size),
                    )
                )

        return results

    def _instruction_writes_memory(self, function_start_ea: int, ea: int) -> bool:
        if idc.print_insn_mnem(ea).lower() not in MEMORY_WRITE_MNEMONICS:
            return False
        func = ida_funcs.get_func(function_start_ea)
        if func is None:
            return False
        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, ea):
            return False
        op = insn.ops[0]
        if op.type not in {ida_ua.o_mem, ida_ua.o_displ, ida_ua.o_phrase}:
            return False
        return self._stack_operand_info(func, ea, 0) is None

    def _operand_displacement(self, ea: int, opnum: int) -> int:
        operand = self._normalize_operand_text(idc.print_operand(ea, opnum))
        match = re.search(r"\[(.*)\]", operand)
        if not match:
            return 0
        expr = re.sub(r"\*[0-9a-fx]+", "", match.group(1))
        total = 0
        for sign, raw_value in re.findall(r"([+-]?)(0x[0-9a-f]+|[0-9a-f]+h|\d+)", expr):
            value = self._parse_numeric_text(raw_value)
            if value is None:
                continue
            value = self._signed_pointer_offset(value)
            if sign == "-":
                total -= value
            else:
                total += value
        return total

    def _memory_write_size(self, ea: int) -> int:
        operand = self._normalize_operand_text(idc.print_operand(ea, 0))
        if operand.startswith("byteptr"):
            return 1
        if operand.startswith("wordptr"):
            return 2
        if operand.startswith("dwordptr"):
            return 4
        if operand.startswith("qwordptr"):
            return 8

        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, ea):
            return 1
        dtype = insn.ops[0].dtype
        if dtype == ida_ua.dt_byte:
            return 1
        if dtype == ida_ua.dt_word:
            return 2
        if dtype == ida_ua.dt_dword:
            return 4
        if dtype == ida_ua.dt_qword:
            return 8
        return 1

    def _parse_numeric_text(self, text: Optional[str]) -> Optional[int]:
        if text is None:
            return None
        normalized = text.strip().lower()
        if not normalized:
            return None
        sign = 1
        if normalized.startswith("-"):
            sign = -1
            normalized = normalized[1:]
        normalized = re.sub(r"(ull|llu|ul|lu|ll|u|l)$", "", normalized)
        if normalized.endswith("h") and re.fullmatch(r"[0-9a-f]+h", normalized):
            return sign * int(normalized[:-1], 16)
        try:
            return sign * int(normalized, 0)
        except Exception:
            return None

    def _signed_pointer_offset(self, value: int) -> int:
        masked = value & POINTER_MASK
        if masked & POINTER_SIGN_BIT:
            return masked - (POINTER_MASK + 1)
        return masked

    def _compose_address_text(self, base_text: str, displacement: int) -> str:
        if displacement == 0:
            return base_text
        if displacement > 0:
            return "{0}+{1}".format(base_text, hex(displacement))
        return "{0}-{1}".format(base_text, hex(abs(displacement)))

