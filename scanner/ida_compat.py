from __future__ import annotations

from typing import Dict, List, Optional

from .models import ApiCallSite, FunctionSummary, ImportSymbol, StringReference

try:
    import ida_ida
    import ida_funcs
    import ida_kernwin
    import ida_nalt
    import ida_name
    import idaapi
    import ida_xref
    import idautils

    IDA_AVAILABLE = True
except ImportError:
    ida_ida = None
    ida_funcs = None
    ida_kernwin = None
    ida_nalt = None
    ida_name = None
    idaapi = None
    ida_xref = None
    idautils = None
    IDA_AVAILABLE = False


def ida_available() -> bool:
    return IDA_AVAILABLE


def log_message(message: str) -> None:
    text = "[ida-scan] {0}".format(message)
    if IDA_AVAILABLE and hasattr(ida_kernwin, "msg"):
        ida_kernwin.msg(text + "\n")
        return
    print(text)


def write_output(message: str) -> None:
    if IDA_AVAILABLE and hasattr(ida_kernwin, "msg"):
        ida_kernwin.msg(message + "\n")
        return
    print(message)


def get_binary_identity() -> dict:
    if not IDA_AVAILABLE:
        return {
            "file_name": "unknown",
            "image_base": 0,
            "is_64bit": False,
        }

    if hasattr(ida_ida, "inf_is_64bit"):
        is_64bit = bool(ida_ida.inf_is_64bit())
    elif hasattr(idaapi, "get_inf_structure"):
        is_64bit = bool(idaapi.get_inf_structure().is_64bit())
    else:
        is_64bit = False

    if hasattr(ida_nalt, "get_imagebase"):
        image_base = int(ida_nalt.get_imagebase())
    elif hasattr(idaapi, "get_imagebase"):
        image_base = int(idaapi.get_imagebase())
    else:
        image_base = 0

    return {
        "file_name": ida_nalt.get_root_filename() or "unknown",
        "image_base": image_base,
        "is_64bit": is_64bit,
    }


def hexrays_available() -> bool:
    if not IDA_AVAILABLE:
        return False
    try:
        import ida_hexrays
    except ImportError:
        return False
    try:
        return bool(ida_hexrays.init_hexrays_plugin())
    except Exception:
        return False


def collect_imports() -> List[ImportSymbol]:
    if not IDA_AVAILABLE:
        return []

    imports = []
    qty = ida_nalt.get_import_module_qty()
    for index in range(qty):
        module_name = ida_nalt.get_import_module_name(index) or "unknown"

        def callback(ea, name, ordinal):
            symbol_name = name or "ordinal_{0}".format(ordinal)
            imports.append(
                ImportSymbol(
                    module=module_name,
                    name=symbol_name,
                    address=int(ea) if ea is not None else None,
                )
            )
            return True

        ida_nalt.enum_import_names(index, callback)
    return imports


def collect_strings(min_length: int, max_items: Optional[int]) -> List[StringReference]:
    if not IDA_AVAILABLE:
        return []

    results = []
    string_list = idautils.Strings()
    try:
        string_list.setup(minlen=min_length)
    except TypeError:
        string_list.setup()

    for item in string_list:
        value = str(item)
        if len(value) < min_length:
            continue
        results.append(
            StringReference(
                value=value,
                address=int(item.ea) if hasattr(item, "ea") else None,
            )
        )
        if max_items is not None and len(results) >= max_items:
            break
    return results


def collect_functions(
    max_items: Optional[int], include_library_functions: bool
) -> List[FunctionSummary]:
    if not IDA_AVAILABLE:
        return []

    functions = []
    for index, start_ea in enumerate(idautils.Functions()):
        if max_items is not None and index >= max_items:
            break

        func = ida_funcs.get_func(start_ea)
        if func is None:
            continue
        if not include_library_functions and (func.flags & ida_funcs.FUNC_LIB):
            continue

        end_ea = int(func.end_ea)
        start_ea = int(func.start_ea)
        functions.append(
            FunctionSummary(
                name=ida_name.get_short_name(start_ea) or "sub_{0:x}".format(start_ea),
                start_ea=start_ea,
                end_ea=end_ea,
                size=max(0, end_ea - start_ea),
            )
        )
    return functions


def _get_function_name(ea: int) -> str:
    return ida_name.get_short_name(ea) or "sub_{0:x}".format(ea)


def _build_function_string_index(strings: List[StringReference]) -> Dict[int, List[str]]:
    if not IDA_AVAILABLE:
        return {}

    index: Dict[int, List[str]] = {}
    seen = set()
    for item in strings:
        if item.address is None:
            continue
        for xref in idautils.XrefsTo(item.address, 0):
            func = ida_funcs.get_func(xref.frm)
            if func is None:
                continue
            func_start = int(func.start_ea)
            key = (func_start, item.value)
            if key in seen:
                continue
            seen.add(key)
            index.setdefault(func_start, []).append(item.value[:160])
    return index


def collect_api_calls(
    imports: List[ImportSymbol],
    strings: List[StringReference],
) -> List[ApiCallSite]:
    if not IDA_AVAILABLE:
        return []

    function_strings = _build_function_string_index(strings)
    callsites: List[ApiCallSite] = []
    seen = set()

    for symbol in imports:
        if symbol.address is None:
            continue

        for xref in idautils.XrefsTo(symbol.address, 0):
            if xref.type not in (
                ida_xref.fl_CF,
                ida_xref.fl_CN,
                ida_xref.fl_JF,
                ida_xref.fl_JN,
            ):
                continue
            call_ea = int(xref.frm)
            func = ida_funcs.get_func(call_ea)
            if func is None:
                continue

            func_start = int(func.start_ea)
            key = (func_start, call_ea, symbol.name.lower())
            if key in seen:
                continue
            seen.add(key)

            callsites.append(
                ApiCallSite(
                    module=symbol.module,
                    api_name=symbol.name,
                    import_address=symbol.address,
                    call_ea=call_ea,
                    function_name=_get_function_name(func_start),
                    function_start_ea=func_start,
                    related_strings=function_strings.get(func_start, [])[:6],
                )
            )

    return callsites
