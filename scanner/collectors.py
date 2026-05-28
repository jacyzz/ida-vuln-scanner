from __future__ import annotations

from .analysis import analyze_binary
from .config import ScanConfig
from .ida_compat import (
    collect_api_calls,
    collect_functions,
    collect_imports,
    collect_strings,
    get_binary_identity,
)
from .models import BinaryMetadata, ScanContext


def collect_scan_context(config: ScanConfig) -> ScanContext:
    imports = collect_imports()
    strings = collect_strings(
        min_length=config.min_string_length,
        max_items=config.max_strings,
    )
    functions = collect_functions(
        max_items=config.max_functions,
        include_library_functions=config.include_library_functions,
    )
    api_calls = collect_api_calls(imports=imports, strings=strings)
    analysis = analyze_binary(strings)
    identity = get_binary_identity()

    metadata = BinaryMetadata(
        file_name=identity["file_name"],
        image_base=identity["image_base"],
        is_64bit=identity["is_64bit"],
        function_count=len(functions),
        import_count=len(imports),
        string_count=len(strings),
    )
    return ScanContext(
        metadata=metadata,
        imports=imports,
        strings=strings,
        functions=functions,
        api_calls=api_calls,
        analysis=analysis,
    )
