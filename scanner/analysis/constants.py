from __future__ import annotations

import re

try:
    import ida_bytes
    import ida_frame
    import ida_funcs
    import ida_gdl
    import ida_ida
    import ida_idp
    import ida_name
    import ida_ua
    import ida_xref
    import idautils
    import idc

    ANALYSIS_AVAILABLE = True
except ImportError:
    ida_bytes = None
    ida_frame = None
    ida_funcs = None
    ida_gdl = None
    ida_ida = None
    ida_idp = None
    ida_name = None
    ida_ua = None
    ida_xref = None
    idautils = None
    idc = None
    ANALYSIS_AVAILABLE = False


ALLOC_APIS = {"malloc", "calloc", "aligned_alloc"}
FREE_APIS = {"free"}
EXIT_APIS = {"exit", "_exit", "__stack_chk_fail"}
MONITORED_APIS = {
    "remove",
    "unlink",
    "unlinkat",
    "fopen",
    "fwrite",
    "open",
    "openat",
    "rename",
    "chmod",
    "execve",
    "execl",
    "system",
    "popen",
    "fork",
    "vfork",
    "clone",
    "strcpy",
    "strncpy",
    "sprintf",
    "strcat",
    "memcpy",
    "gets",
    "read",
    "recv",
    "free",
    "malloc",
    "calloc",
    "aligned_alloc",
}
CALL_ARG_COUNTS = {
    "remove": 1,
    "unlink": 1,
    "unlinkat": 2,
    "fopen": 2,
    "fwrite": 4,
    "open": 3,
    "openat": 4,
    "rename": 2,
    "chmod": 2,
    "execve": 3,
    "execl": 3,
    "system": 1,
    "popen": 2,
    "fork": 0,
    "vfork": 0,
    "clone": 5,
    "strcpy": 2,
    "strncpy": 3,
    "sprintf": 2,
    "strcat": 2,
    "memcpy": 3,
    "gets": 1,
    "read": 3,
    "recv": 4,
    "free": 1,
    "malloc": 1,
    "calloc": 2,
    "aligned_alloc": 2,
}
BUFFER_DEST_INDEX = {
    "strcpy": 0,
    "strncpy": 0,
    "sprintf": 0,
    "strcat": 0,
    "memcpy": 0,
    "gets": 0,
    "read": 1,
    "recv": 1,
}
BUFFER_LENGTH_INDEX = {
    "strncpy": 2,
    "memcpy": 2,
    "read": 2,
    "recv": 2,
}
CRITICAL_PATH_PREFIXES = (
    "/etc/",
    "/var/log/",
    "/root/.ssh/",
    "/tmp/",
    "/var/run/",
)
BACKDOOR_PATTERNS = [
    re.compile(r"nc\b.*-l\b.*-p\b", re.IGNORECASE),
    re.compile(r"socat\b.*tcp-l", re.IGNORECASE),
    re.compile(r"mkfifo\b.*nc\b", re.IGNORECASE),
    re.compile(r"/dev/tcp/\d+\.\d+\.\d+\.\d+/\d+", re.IGNORECASE),
]
PROTECTION_PATTERNS = [
    re.compile(r"\bsetenforce\s+0\b", re.IGNORECASE),
    re.compile(r"randomize_va_space\s*=\s*0", re.IGNORECASE),
    re.compile(r"\bufw\s+disable\b", re.IGNORECASE),
]
PROTECTION_PATHS = (
    "/proc/sys/kernel/randomize_va_space",
    "/etc/selinux/config",
)
NON_SUBSTANTIVE_MNEMONICS = {
    "cmp",
    "test",
    "jz",
    "jnz",
    "je",
    "jne",
    "jg",
    "jge",
    "jl",
    "jle",
    "ja",
    "jae",
    "jb",
    "jbe",
    "jmp",
    "push",
    "pop",
    "mov",
    "lea",
    "xor",
    "or",
    "and",
    "sub",
    "add",
}
REGISTER_WRITE_MNEMONICS = {
    "mov",
    "movzx",
    "movsx",
    "lea",
    "xor",
    "sub",
    "add",
    "and",
    "or",
    "inc",
    "dec",
    "neg",
    "not",
    "imul",
    "shl",
    "shr",
    "sar",
    "adc",
    "sbb",
    "xchg",
}
MEMORY_WRITE_MNEMONICS = {
    "mov",
    "stos",
    "stosb",
    "stosw",
    "stosd",
    "add",
    "sub",
    "and",
    "or",
    "xor",
    "inc",
    "dec",
    "neg",
    "not",
    "xchg",
}
WAIT_APIS = {"wait", "waitpid", "waitid", "wait3", "wait4"}
MAX_BACKTRACK_INSNS = 160
MAX_TRACE_DEPTH = 8
MAX_WRAPPER_CALLERS = 32
POINTER_BITS = 32
POINTER_SIGN_BIT = 1 << (POINTER_BITS - 1)
POINTER_MASK = (1 << POINTER_BITS) - 1
REGISTER_FAMILY = {
    "al": "eax",
    "ah": "eax",
    "ax": "eax",
    "eax": "eax",
    "bl": "ebx",
    "bh": "ebx",
    "bx": "ebx",
    "ebx": "ebx",
    "cl": "ecx",
    "ch": "ecx",
    "cx": "ecx",
    "ecx": "ecx",
    "dl": "edx",
    "dh": "edx",
    "dx": "edx",
    "edx": "edx",
    "si": "esi",
    "esi": "esi",
    "di": "edi",
    "edi": "edi",
    "sp": "esp",
    "esp": "esp",
    "bp": "ebp",
    "ebp": "ebp",
}


