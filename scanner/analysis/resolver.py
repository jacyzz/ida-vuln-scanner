from __future__ import annotations

import re
from typing import Dict, List, Optional

from .constants import *
from .models import HeapAllocation, ResolvedValue


class ResolverMixin:
    def _recover_call_arguments(
        self,
        function_start_ea: int,
        call_ea: int,
        arg_count: int,
    ) -> List[ResolvedValue]:
        if arg_count <= 0:
            return []

        args: Dict[int, ResolvedValue] = {}
        push_index = 0
        for ea in self._iter_backward(function_start_ea, call_ea):
            mnem = idc.print_insn_mnem(ea).lower()
            if mnem == "call":
                break

            if mnem == "push":
                if push_index < arg_count and push_index not in args:
                    args[push_index] = self._resolve_operand_value(
                        function_start_ea,
                        ea,
                        0,
                        0,
                    )
                push_index += 1
            elif mnem in {"mov", "lea"}:
                slot_index = self._esp_argument_slot(ea, 0)
                if slot_index is not None and slot_index < arg_count and slot_index not in args:
                    args[slot_index] = self._resolve_operand_value(
                        function_start_ea,
                        ea,
                        1,
                        0,
                        force_address=(mnem == "lea"),
                    )

            if len(args) >= arg_count:
                break

        return [args.get(index, ResolvedValue(kind="unknown", text="未静态恢复参数")) for index in range(arg_count)]

    def _resolve_operand_value(
        self,
        function_start_ea: int,
        ea: int,
        opnum: int,
        depth: int,
        force_address: bool = False,
    ) -> ResolvedValue:
        if depth >= MAX_TRACE_DEPTH:
            return ResolvedValue(kind="unknown", text="未静态恢复参数", source_ea=ea)

        string_value = self._resolve_data_reference(ea)
        if string_value is not None:
            return string_value.copy_with(source_ea=ea)

        func = ida_funcs.get_func(function_start_ea)
        if func is None:
            return ResolvedValue(kind="unknown", text="未静态恢复参数", source_ea=ea)

        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, ea):
            return ResolvedValue(kind="unknown", text="未静态恢复参数", source_ea=ea)

        op = insn.ops[opnum]
        if op.type == ida_ua.o_reg:
            reg_name = self._operand_register_name(op.reg, op.dtype)
            return self._resolve_register_value(function_start_ea, ea, reg_name, depth + 1)

        stack_info = self._stack_operand_info(func, ea, opnum)
        if stack_info is not None:
            if stack_info["is_arg"]:
                return ResolvedValue(
                    kind="function_arg",
                    text=stack_info["member_name"] or "arg",
                    source_ea=ea,
                    function_arg_index=stack_info["arg_index"],
                    stack_member_name=stack_info["member_name"],
                    stack_member_offset=stack_info["frame_offset"],
                    stack_member_size=stack_info["member_size"],
                    pointer_key=stack_info["pointer_key"],
                )
            if force_address:
                return ResolvedValue(
                    kind="stack_buffer",
                    text=stack_info["member_name"] or "stack_buffer",
                    source_ea=ea,
                    stack_member_name=stack_info["member_name"],
                    stack_member_offset=stack_info["frame_offset"],
                    stack_member_size=stack_info["member_size"],
                    memory_region="栈",
                    pointer_key=stack_info["pointer_key"],
                )
            return self._resolve_local_slot_value(function_start_ea, ea, stack_info, depth + 1)

        text = idc.print_operand(ea, opnum)
        if op.type == ida_ua.o_imm:
            return ResolvedValue(
                kind="immediate",
                text=text or hex(int(op.value)),
                value=int(op.value),
                source_ea=ea,
            )

        if op.type in {ida_ua.o_mem, ida_ua.o_displ, ida_ua.o_phrase}:
            return ResolvedValue(kind="memory", text=text or "memory", source_ea=ea)

        return ResolvedValue(kind="unknown", text=text or "未静态恢复参数", source_ea=ea)

    def _resolve_local_slot_value(
        self,
        function_start_ea: int,
        before_ea: int,
        stack_info: Dict[str, Optional[int]],
        depth: int,
    ) -> ResolvedValue:
        if depth >= MAX_TRACE_DEPTH:
            return ResolvedValue(
                kind="local_slot",
                text=stack_info["member_name"] or "local_slot",
                source_ea=before_ea,
                pointer_key=stack_info["pointer_key"],
            )

        frame_offset = stack_info["frame_offset"]
        pointer_key = stack_info["pointer_key"]
        allocation = self._heap_allocation_for_pointer(pointer_key, before_ea)
        if (
            allocation is not None
            and allocation.store_ea is not None
            and not self._stack_slot_overwritten_after(function_start_ea, str(pointer_key), allocation.store_ea, before_ea)
        ):
            return self._allocation_value(allocation, allocation.store_ea)

        for ea in self._iter_backward(function_start_ea, before_ea):
            if not self._instruction_writes_stack_member(function_start_ea, ea, frame_offset, pointer_key):
                continue
            mnem = idc.print_insn_mnem(ea).lower()
            allocation = self.heap_allocations_by_pointer.get(str(pointer_key))
            if allocation is not None and allocation.store_ea == ea:
                return self._allocation_value(allocation, ea)
            if mnem in {"mov", "lea"}:
                return self._resolve_operand_value(
                    function_start_ea,
                    ea,
                    1,
                    depth + 1,
                    force_address=(mnem == "lea"),
                )
            if mnem in {"xor", "sub"} and self._same_register_operands(ea):
                return ResolvedValue(
                    kind="immediate",
                    text="0",
                    value=0,
                    source_ea=ea,
                    pointer_key=stack_info["pointer_key"],
                )
            break

        return ResolvedValue(
            kind="local_slot",
            text=stack_info["member_name"] or "local_slot",
            source_ea=before_ea,
            stack_member_name=stack_info["member_name"],
            stack_member_offset=stack_info["frame_offset"],
            stack_member_size=stack_info["member_size"],
            pointer_key=stack_info["pointer_key"],
        )

    def _resolve_register_value(
        self,
        function_start_ea: int,
        before_ea: int,
        reg_name: str,
        depth: int,
    ) -> ResolvedValue:
        if depth >= MAX_TRACE_DEPTH:
            return ResolvedValue(kind="unknown", text=reg_name or "reg", source_ea=before_ea)

        if not reg_name:
            return ResolvedValue(kind="unknown", text="reg", source_ea=before_ea)

        for ea in self._iter_backward(function_start_ea, before_ea):
            mnem = idc.print_insn_mnem(ea).lower()
            if self._instruction_writes_register(ea, reg_name):
                if mnem in {"mov", "movzx", "movsx"}:
                    return self._resolve_operand_value(
                        function_start_ea,
                        ea,
                        1,
                        depth + 1,
                    )
                if mnem == "lea":
                    return self._resolve_address_operand(
                        function_start_ea,
                        ea,
                        1,
                        depth + 1,
                    )
                if mnem in {"xor", "sub"} and self._same_register_operands(ea):
                    return ResolvedValue(kind="immediate", text="0", value=0, source_ea=ea)
                if mnem in {"add", "sub", "and", "or", "xor", "adc", "sbb"}:
                    return self._combine_register_arithmetic(
                        function_start_ea,
                        ea,
                        reg_name,
                        mnem,
                        depth + 1,
                    )
                return ResolvedValue(kind="unknown", text=reg_name, source_ea=ea)

            if mnem == "call" and reg_name == "eax":
                call = self._resolve_direct_call(ea, self._get_function_info(function_start_ea))
                if call is not None and call.normalized_target in ALLOC_APIS:
                    allocation = self.heap_allocations_by_call.get(call.call_ea)
                    if allocation is None:
                        args = self._recover_call_arguments(
                            function_start_ea,
                            call.call_ea,
                            CALL_ARG_COUNTS[call.normalized_target],
                        )
                        allocation = HeapAllocation(
                            alloc_ea=call.call_ea,
                            api_name=call.normalized_target,
                            size_text=self._format_allocation_size(call.normalized_target, args),
                            store_ea=None,
                            pointer_key="heap:{0:x}:{1:x}".format(function_start_ea, call.call_ea),
                        )
                    return self._allocation_value(allocation, ea)

        return ResolvedValue(kind="unknown", text=reg_name, source_ea=before_ea)

    def _resolve_address_operand(
        self,
        function_start_ea: int,
        ea: int,
        opnum: int,
        depth: int,
    ) -> ResolvedValue:
        if depth >= MAX_TRACE_DEPTH:
            return ResolvedValue(kind="unknown", text=idc.print_operand(ea, opnum) or "addr", source_ea=ea)

        string_value = self._resolve_data_reference(ea)
        if string_value is not None:
            return string_value.copy_with(source_ea=ea)

        func = ida_funcs.get_func(function_start_ea)
        if func is None:
            return ResolvedValue(kind="unknown", text=idc.print_operand(ea, opnum) or "addr", source_ea=ea)

        stack_info = self._stack_operand_info(func, ea, opnum)
        if stack_info is not None:
            if stack_info["is_arg"]:
                return ResolvedValue(
                    kind="function_arg",
                    text=stack_info["member_name"] or "arg",
                    source_ea=ea,
                    function_arg_index=stack_info["arg_index"],
                    stack_member_name=stack_info["member_name"],
                    stack_member_offset=stack_info["frame_offset"],
                    stack_member_size=stack_info["member_size"],
                    pointer_key=stack_info["pointer_key"],
                )
            return ResolvedValue(
                kind="stack_buffer",
                text=stack_info["member_name"] or "stack_buffer",
                source_ea=ea,
                stack_member_name=stack_info["member_name"],
                stack_member_offset=stack_info["frame_offset"],
                stack_member_size=stack_info["member_size"],
                memory_region="栈",
                pointer_key=stack_info["pointer_key"],
            )

        base_reg = self._base_register_from_operand(ea, opnum)
        displacement = self._operand_displacement(ea, opnum)
        if base_reg:
            base_value = self._resolve_register_value(
                function_start_ea,
                ea,
                base_reg,
                depth + 1,
            )
            if base_value.kind != "unknown":
                return base_value.copy_with(
                    kind=base_value.kind if base_value.kind != "immediate" else "computed",
                    text=self._compose_address_text(base_value.text, displacement),
                    source_ea=ea,
                    pointer_offset=base_value.pointer_offset + displacement,
                )

        return ResolvedValue(
            kind="memory",
            text=idc.print_operand(ea, opnum) or "memory",
            source_ea=ea,
        )

    def _combine_register_arithmetic(
        self,
        function_start_ea: int,
        ea: int,
        reg_name: str,
        mnem: str,
        depth: int,
    ) -> ResolvedValue:
        base_value = self._resolve_register_value(function_start_ea, ea, reg_name, depth + 1)
        right_value = self._resolve_operand_value(function_start_ea, ea, 1, depth + 1)
        operator = "+" if mnem in {"add", "or", "adc"} else "-"

        if base_value.value is not None and right_value.value is not None and mnem in {"add", "sub"}:
            value = base_value.value + right_value.value if mnem == "add" else base_value.value - right_value.value
            return ResolvedValue(
                kind="immediate",
                text=str(value),
                value=value,
                source_ea=ea,
            )

        pointer_offset = base_value.pointer_offset
        if mnem == "add" and right_value.value is not None:
            pointer_offset += self._signed_pointer_offset(right_value.value)
        elif mnem == "sub" and right_value.value is not None:
            pointer_offset -= self._signed_pointer_offset(right_value.value)

        if base_value.kind != "unknown":
            return base_value.copy_with(
                kind="computed",
                text="{0}{1}{2}".format(base_value.text, operator, right_value.text),
                source_ea=ea,
                pointer_offset=pointer_offset,
            )

        return ResolvedValue(
            kind="computed",
            text="{0}{1}{2}".format(reg_name, operator, right_value.text),
            source_ea=ea,
        )

    def _resolve_data_reference(self, ea: int) -> Optional[ResolvedValue]:
        refs = [int(ref) for ref in idautils.DataRefsFrom(ea)]
        for ref in refs:
            text = self.string_by_ea.get(ref) or self._read_string(ref)
            if text:
                return ResolvedValue(
                    kind="string",
                    text=text[:160],
                    data_ea=ref,
                )
        return None

    def _read_string(self, ea: int) -> Optional[str]:
        try:
            raw = idc.get_strlit_contents(ea, -1, idc.STRTYPE_C)
        except Exception:
            raw = None
        if raw is None:
            return None
        if isinstance(raw, bytes):
            return raw.decode("utf-8", errors="ignore")
        return str(raw)

    def _stack_operand_info(
        self,
        func,
        ea: int,
        opnum: int,
    ) -> Optional[Dict[str, Optional[int]]]:
        flags = ida_bytes.get_flags(ea)
        if not ida_bytes.is_stkvar(flags, opnum):
            return self._stack_operand_info_from_text(func, ea, opnum)

        insn = ida_ua.insn_t()
        if not ida_ua.decode_insn(insn, ea):
            return self._stack_operand_info_from_text(func, ea, opnum)

        frame_offset = int(ida_frame.calc_stkvar_struc_offset(func, insn, opnum))
        frame_id = idc.get_frame_id(int(func.start_ea))
        member_name = idc.get_member_name(frame_id, frame_offset) if frame_id else None
        is_arg = bool(ida_frame.is_funcarg_off(func, frame_offset))
        member_size = self._effective_stack_member_size(frame_id, frame_offset, is_arg) if frame_id else None
        arg_index = self._member_name_to_arg_index(member_name)
        if arg_index is None and is_arg:
            arg_index = self._operand_text_to_arg_index(idc.print_operand(ea, opnum))
        stack_displacement = self._stack_displacement_from_text(ea, opnum)
        pointer_key = self._stack_pointer_key(func, frame_offset, is_arg, arg_index, member_name, stack_displacement)
        return {
            "frame_offset": frame_offset,
            "member_name": member_name,
            "member_size": member_size if member_size not in (-1, None) else None,
            "is_arg": is_arg,
            "arg_index": arg_index,
            "pointer_key": pointer_key,
        }

    def _stack_operand_info_from_text(
        self,
        func,
        ea: int,
        opnum: int,
    ) -> Optional[Dict[str, Optional[int]]]:
        operand = self._normalize_operand_text(idc.print_operand(ea, opnum))
        match = re.fullmatch(r"\[ebp([+-])((?:0x[0-9a-f]+)|(?:[0-9a-f]+h)|(?:\d+))\]", operand)
        if not match:
            return None

        value = self._parse_numeric_text(match.group(2))
        if value is None:
            return None

        displacement = value if match.group(1) == "+" else -value
        is_arg = displacement >= 8
        arg_index = (displacement - 8) // 4 if is_arg else None
        member_name = "arg_{0:x}".format(displacement - 8) if is_arg else "var_{0:x}".format(abs(displacement))
        pointer_key = self._stack_pointer_key(func, displacement, is_arg, arg_index, member_name, displacement)
        return {
            "frame_offset": displacement,
            "member_name": member_name,
            "member_size": None,
            "is_arg": is_arg,
            "arg_index": arg_index,
            "pointer_key": pointer_key,
        }

    def _stack_pointer_key(
        self,
        func,
        frame_offset: int,
        is_arg: bool,
        arg_index: Optional[int],
        member_name: Optional[str],
        stack_displacement: Optional[int] = None,
    ) -> str:
        if is_arg and arg_index is not None:
            return "arg:{0:x}:{1}".format(int(func.start_ea), arg_index)
        if stack_displacement is not None:
            return "local:{0:x}:ebp{1:+x}".format(int(func.start_ea), stack_displacement)
        if member_name:
            return "local:{0:x}:{1}".format(int(func.start_ea), member_name)
        return "local:{0:x}:{1:x}".format(int(func.start_ea), frame_offset)

    def _stack_displacement_from_text(self, ea: int, opnum: int) -> Optional[int]:
        operand = self._normalize_operand_text(idc.print_operand(ea, opnum))
        match = re.fullmatch(r"\[ebp([+-])((?:0x[0-9a-f]+)|(?:[0-9a-f]+h)|(?:\d+))\]", operand)
        if not match:
            return None
        value = self._parse_numeric_text(match.group(2))
        if value is None:
            return None
        return value if match.group(1) == "+" else -value

    def _effective_stack_member_size(
        self,
        frame_id: int,
        frame_offset: int,
        is_arg: bool,
    ) -> Optional[int]:
        declared_size = idc.get_member_size(frame_id, frame_offset)
        if declared_size not in (-1, None, 0):
            if declared_size > 1 or is_arg:
                return int(declared_size)

        try:
            frame_size = int(idc.get_struc_size(frame_id))
        except Exception:
            frame_size = 0

        if frame_size <= 0:
            if declared_size in (-1, None, 0):
                return None
            return int(declared_size)

        next_offset = None
        for offset in range(frame_offset + 1, frame_size):
            try:
                name = idc.get_member_name(frame_id, offset)
            except Exception:
                name = None
            if name:
                next_offset = offset
                break

        if next_offset is not None and next_offset > frame_offset:
            inferred = next_offset - frame_offset
            if inferred > 0:
                return inferred

        if declared_size in (-1, None, 0):
            return None
        return int(declared_size)

    def _member_name_to_arg_index(self, member_name: Optional[str]) -> Optional[int]:
        if not member_name:
            return None
        match = re.search(r"arg_([0-9A-Fa-f]+)", member_name)
        if not match:
            return None
        return int(match.group(1), 16) // 4

    def _operand_text_to_arg_index(self, operand_text: str) -> Optional[int]:
        match = re.search(r"arg_([0-9A-Fa-f]+)", operand_text)
        if match:
            return int(match.group(1), 16) // 4
        normalized = self._normalize_operand_text(operand_text)
        match = re.match(r"\[ebp\+([0-9a-fx]+)\]", normalized)
        if not match:
            return None
        displacement = int(match.group(1), 0)
        if displacement < 8:
            return None
        return (displacement - 8) // 4

    def _instruction_writes_stack_member(
        self,
        function_start_ea: int,
        ea: int,
        frame_offset: int,
        pointer_key: Optional[str] = None,
    ) -> bool:
        if idc.print_insn_mnem(ea).lower() not in MEMORY_WRITE_MNEMONICS:
            return False
        func = ida_funcs.get_func(function_start_ea)
        if func is None:
            return False
        info = self._stack_operand_info(func, ea, 0)
        if info is None:
            return False
        if pointer_key is not None and info["pointer_key"] == pointer_key:
            return True
        return info["frame_offset"] == frame_offset

    def _written_local_keys(self, function_start_ea: int, ea: int) -> List[str]:
        if idc.print_insn_mnem(ea).lower() not in MEMORY_WRITE_MNEMONICS:
            return []
        func = ida_funcs.get_func(function_start_ea)
        if func is None:
            return []
        info = self._stack_operand_info(func, ea, 0)
        if info is None or info["is_arg"]:
            return []
        return [str(info["pointer_key"])]

    def _same_register_operands(self, ea: int) -> bool:
        left = self._normalize_operand_text(idc.print_operand(ea, 0))
        right = self._normalize_operand_text(idc.print_operand(ea, 1))
        return left == right and bool(left)

    def _instruction_writes_register(self, ea: int, reg_name: str) -> bool:
        if idc.print_insn_mnem(ea).lower() not in REGISTER_WRITE_MNEMONICS:
            return False
        left = self._normalize_operand_text(idc.print_operand(ea, 0))
        if not left:
            return False
        return self._register_family(left) == self._register_family(reg_name)

    def _operand_register_name(self, reg: int, dtype: int) -> str:
        width = 4
        if dtype == ida_ua.dt_byte:
            width = 1
        elif dtype == ida_ua.dt_word:
            width = 2
        name = ida_idp.get_reg_name(reg, width)
        return self._register_family(name)

    def _register_family(self, name: str) -> str:
        return REGISTER_FAMILY.get(name.lower(), name.lower())

    def _operand_register_family_from_text(self, ea: int, opnum: int) -> Optional[str]:
        text = self._normalize_operand_text(idc.print_operand(ea, opnum))
        if not text or text.startswith("[") or "+" in text or "-" in text or "*" in text:
            return None
        family = self._register_family(text)
        return family if family in REGISTER_FAMILY.values() else None

    def _normalize_operand_text(self, text: str) -> str:
        normalized = text.lower().strip()
        for prefix in ("dword ptr ", "word ptr ", "byte ptr ", "qword ptr ", "offset ", "ds:"):
            normalized = normalized.replace(prefix, "")
        normalized = normalized.replace(" ", "")
        return normalized

    def _esp_argument_slot(self, ea: int, opnum: int) -> Optional[int]:
        operand = self._normalize_operand_text(idc.print_operand(ea, opnum))
        match = re.match(r"\[(esp)(?:\+([0-9a-fx]+))?\]", operand)
        if not match:
            return None
        displacement = match.group(2)
        if not displacement:
            return 0
        return int(displacement, 0) // 4

    def _iter_backward(self, function_start_ea: int, before_ea: int):
        ea = ida_bytes.prev_head(before_ea, function_start_ea)
        remaining = MAX_BACKTRACK_INSNS
        while ea != idc.BADADDR and ea >= function_start_ea and remaining > 0:
            yield int(ea)
            ea = ida_bytes.prev_head(ea, function_start_ea)
            remaining -= 1

    def _base_register_from_operand(self, ea: int, opnum: int) -> Optional[str]:
        operand = self._normalize_operand_text(idc.print_operand(ea, opnum))
        match = re.search(r"\[(.*)\]", operand)
        if not match:
            return None
        expression = match.group(1)
        registers = [
            self._register_family(name)
            for name in re.findall(r"\b(?:e?[abcd]x|e?[sd]i|e?[sb]p)\b", expression)
        ]
        for reg_name in registers:
            if reg_name not in {"esp", "ebp"}:
                return reg_name
        return registers[0] if registers else None

